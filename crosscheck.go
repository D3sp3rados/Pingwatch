package main

// Gegenprüfung vor Ausfallmeldungen.
//
// Fällt ein Host aus, prüft PingWacht ihn sofort von einem zweiten Messpunkt:
//   - Host am Standort „Cloud“ (nur ICMP): ein verbundener Agent desselben Kontos
//     (der mit den meisten Hosts) pingt die Adresse an.
//   - Host an einem Agent-Standort mit öffentlicher Adresse: der Server (Cloud) prüft
//     mit derselben Methode (Ping, TCP, HTTP …).
// Erreicht der zweite Messpunkt den Host, liegt die Störung auf dem Weg vom ersten
// Messpunkt – nicht beim Kunden. Dann gibt es keine Einzelmeldung; fallen so mehrere
// Hosts eines Messpunkts gleichzeitig aus, kommt eine Sammelmeldung
// „Messpunkt X hat Verbindungsprobleme“. Dauert der Ausfall an, wird alle 2 Minuten
// erneut gegengeprüft; erreicht dann auch der zweite Messpunkt nichts mehr, wird der
// Ausfall ganz normal gemeldet.

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

const ccPrefix = "Messpunkt "

var (
	ccRecheck  = 2 * time.Minute
	ccBurstN   = 3                // ab so vielen Gegenprüfungs-Treffern je Messpunkt …
	ccBurstIn  = 3 * time.Minute  // … innerhalb dieser Zeit eine Sammelmeldung
	ccBurstGap = 30 * time.Minute // höchstens so oft je Messpunkt
)

var ccState = struct {
	sync.Mutex
	hits map[string][]time.Time // Standort → Zeitpunkte
	sent map[string]time.Time
}{hits: map[string][]time.Time{}, sent: map[string]time.Time{}}

// ccChecker wählt den zweiten Messpunkt. ok=false: keine Gegenprüfung möglich.
func (m *Monitor) ccChecker(hc HostCfg, ip string) (site SiteCfg, cloud bool, ok bool) {
	if strings.HasPrefix(hc.Addr, "unifi:") || hc.Method == "snmp" {
		return SiteCfg{}, false, false
	}
	if hc.Site != "cloud" {
		// Agent-Standort → Cloud, nur für öffentliche Ziele
		if p := net.ParseIP(ip); p == nil || p.IsPrivate() || p.IsLoopback() || p.IsLinkLocalUnicast() {
			return SiteCfg{}, false, false
		}
		return SiteCfg{ID: "cloud", Name: "Cloud", Org: hc.Org}, true, true
	}
	// Cloud-Host → Agent: Ping beweist nur Erreichbarkeit, darum nur ICMP-Hosts
	if hc.Method != "" && hc.Method != "icmp" {
		return SiteCfg{}, false, false
	}
	if p := net.ParseIP(ip).To4(); p == nil || p.IsPrivate() || p.IsLoopback() {
		return SiteCfg{}, false, false
	}
	m.mu.RLock()
	count := map[string]int{}
	for _, h := range m.cfg.Hosts {
		if h.Org == hc.Org && !h.Paused {
			count[h.Site]++
		}
	}
	var best SiteCfg
	n := -1
	for _, s := range m.cfg.Sites {
		if s.Org != hc.Org || s.ID == "cloud" || s.Kind == siteKindUniFi {
			continue
		}
		if count[s.ID] > n {
			best, n = s, count[s.ID]
		}
	}
	m.mu.RUnlock()
	if n < 0 {
		return SiteCfg{}, false, false
	}
	if on, _ := m.siteOnline(best.ID); !on {
		return SiteCfg{}, false, false
	}
	return best, false, true
}

// ccReach: erreicht der zweite Messpunkt den Host?
func (m *Monitor) ccReach(hc HostCfg, ip string, site SiteCfg, cloud bool) (bool, error) {
	if cloud {
		c := hc
		if c.TimeoutMs < 2000 {
			c.TimeoutMs = 2000
		}
		res := &resolver{addr: c.Addr}
		for i := 0; i < 3; i++ {
			if r, _, _ := probe(c, res); r >= 0 {
				return true, nil
			}
			time.Sleep(300 * time.Millisecond)
		}
		return false, nil
	}
	for i := 0; i < 2; i++ {
		raw, err := m.agentJobWait(site, "ping", map[string]string{"ips": ip}, 10*time.Second)
		if err != nil {
			return false, err
		}
		var sr scanResult
		if json.Unmarshal(raw, &sr) == nil && len(sr.Hits) > 0 {
			return true, nil
		}
	}
	return false, nil
}

// crossCheck wird in eventStarted aufgerufen (vor der Meldung). Rückgabe: Ursache für
// „nicht melden“ oder "".
func (m *Monitor) crossCheck(e *Event, h *Host) string {
	h.mu.Lock()
	hc, ip := h.cfg, h.ip
	h.mu.Unlock()
	if ip == "" {
		ip = hc.Addr
	}
	site, cloud, ok := m.ccChecker(hc, ip)
	if !ok {
		return ""
	}
	reach, err := m.ccReach(hc, ip, site, cloud)
	if err != nil || !reach {
		return ""
	}
	from := m.siteName(hc.Site)
	cause := fmt.Sprintf("%s%s erreicht den Host nicht, %s schon – Störung auf dem Weg, nicht beim Host", ccPrefix, from, site.Name)
	m.ccBurst(hc, from, site.Name)
	go m.ccFollow(e, h, site, cloud)
	return cause
}

// ccFollow: läuft der Ausfall weiter, regelmäßig erneut gegenprüfen.
func (m *Monitor) ccFollow(e *Event, h *Host, site SiteCfg, cloud bool) {
	for {
		time.Sleep(ccRecheck)
		m.evMu.Lock()
		open := e.End == 0 && strings.HasPrefix(e.Cause, ccPrefix)
		m.evMu.Unlock()
		if !open {
			return
		}
		h.mu.Lock()
		hc, ip := h.cfg, h.ip
		h.mu.Unlock()
		if ip == "" {
			ip = hc.Addr
		}
		if reach, err := m.ccReach(hc, ip, site, cloud); err == nil && reach {
			continue
		}
		// zweiter Messpunkt erreicht ihn jetzt auch nicht → echter Ausfall
		m.evMu.Lock()
		if e.End != 0 || e.Maint {
			m.evMu.Unlock()
			return
		}
		e.Cause, e.Notified = "", true
		cp := *e
		m.evMu.Unlock()
		m.notifyEventStart(cp)
		m.requestTrace(cp)
		return
	}
}

// ccBurst: mehrere Hosts eines Messpunkts gleichzeitig betroffen → eine Sammelmeldung.
func (m *Monitor) ccBurst(hc HostCfg, from, via string) {
	key := hc.Org + "|" + hc.Site
	now := time.Now()
	ccState.Lock()
	l := ccState.hits[key]
	k := 0
	for _, t := range l {
		if now.Sub(t) < ccBurstIn {
			l[k] = t
			k++
		}
	}
	l = append(l[:k], now)
	ccState.hits[key] = l
	send := len(l) >= ccBurstN && now.Sub(ccState.sent[key]) >= ccBurstGap
	if send {
		ccState.sent[key] = now
	}
	n := len(l)
	ccState.Unlock()
	if !send {
		return
	}
	m.notify(notice{"offline", "", "📡 Messpunkt " + from + " hat Verbindungsprobleme",
		fmt.Sprintf("%d Hosts sind von %s aus nicht erreichbar, über %s aber schon. Die Störung liegt auf dem Weg von %s, nicht bei den Kunden – Einzelmeldungen werden zurückgehalten.", n, from, via, from),
		hc.Org, hc.Site})
}

func (m *Monitor) siteName(id string) string {
	if id == "cloud" {
		return "Cloud"
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, s := range m.cfg.Sites {
		if s.ID == id {
			return s.Name
		}
	}
	return id
}
