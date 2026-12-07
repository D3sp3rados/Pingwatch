package main

import (
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeAgent beantwortet "ping"-Aufträge des Standorts: reach entscheidet je IP.
// ccHost legt einen Cloud-Host an und hält dessen eigene Messschleife an (Test steuert die Messwerte).
func ccHost(m *Monitor, name, addr string) *Host {
	hc := m.UpsertHost(HostCfg{Name: name, Addr: addr, Site: "cloud", Method: "icmp", Org: "default", OutageCount: 3})
	h := m.host(hc.ID)
	h.mu.Lock()
	if h.stop != nil {
		close(h.stop)
		h.stop = nil
	}
	h.mu.Unlock()
	time.Sleep(50 * time.Millisecond)
	return h
}

func drainKinds(m *Monitor) map[string]int {
	k := map[string]int{}
	for len(m.notices) > 0 {
		k[(<-m.notices).kind]++
	}
	return k
}

func fakeAgent(t *testing.T, site string, reach func(ip string) bool, stop chan struct{}) {
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(50 * time.Millisecond):
			}
			jobs.Lock()
			q := jobs.queue[site]
			jobs.queue[site] = nil
			for _, j := range q {
				st := jobs.byID[j.ID]
				if st == nil {
					continue
				}
				sr := scanResult{}
				for _, ip := range strings.Split(j.Params["ips"], ",") {
					if reach(ip) {
						sr.Hits = append(sr.Hits, scanHit{IP: ip, RTT: 5})
					}
				}
				b, _ := json.Marshal(sr)
				st.Status, st.Result = "done", b
			}
			jobs.Unlock()
		}
	}()
}

func TestCrossCheckSuppressesPathProblem(t *testing.T) {
	ccState.Lock()
	ccState.hits, ccState.sent = map[string][]time.Time{}, map[string]time.Time{}
	ccState.Unlock()
	s, _ := newTestServer(t)
	m := s.m
	m.mu.Lock()
	m.cfg.Sites = append(m.cfg.Sites, SiteCfg{ID: "ccS1x", Name: "Büro", Org: "default"})
	m.mu.Unlock()
	agentSeen(s, "ccS1x")
	stop := make(chan struct{})
	defer close(stop)
	down := map[string]bool{"198.51.100.9": true} // nur dieser ist wirklich weg
	fakeAgent(t, "ccS1x", func(ip string) bool { return !down[ip] }, stop)

	var hs []*Host
	for _, a := range []string{"198.51.100.1", "198.51.100.2", "198.51.100.3"} {
		hs = append(hs, ccHost(m, "Kunde "+a, a))
	}
	now := time.Now().UnixMilli()
	for _, h := range hs {
		for i := 0; i < 3; i++ {
			m.Ingest(h, now+int64(i)*1000, -1, "198.51.100.1", "timeout")
		}
	}
	time.Sleep(1500 * time.Millisecond)
	var kinds []string
	for len(m.notices) > 0 {
		n := <-m.notices
		kinds = append(kinds, n.kind+":"+n.title)
	}
	if len(kinds) != 1 || !strings.HasPrefix(kinds[0], "offline:📡 Messpunkt Cloud") {
		t.Fatalf("erwartet genau eine Sammelmeldung, bekommen %v", kinds)
	}
	m.evMu.Lock()
	for _, e := range m.events {
		if e.Type == "outage" && (e.Notified || !strings.HasPrefix(e.Cause, ccPrefix)) {
			m.evMu.Unlock()
			t.Fatalf("Ereignis falsch: %+v", *e)
		}
	}
	m.evMu.Unlock()

	// echter Ausfall: zweiter Messpunkt erreicht ihn auch nicht → normale Meldung
	h := ccHost(m, "Kunde weg", "198.51.100.9")
	for i := 0; i < 3; i++ {
		m.Ingest(h, time.Now().UnixMilli()+int64(i), -1, "198.51.100.9", "timeout")
	}
	time.Sleep(1500 * time.Millisecond)
	if k := drainKinds(m); k["outage"] != 1 {
		t.Fatalf("echter Ausfall nicht gemeldet: %v", k)
	}
}

func TestCrossCheckFollowUp(t *testing.T) {
	old := ccRecheck
	ccRecheck = 300 * time.Millisecond
	defer func() { ccRecheck = old }()
	s, _ := newTestServer(t)
	m := s.m
	m.mu.Lock()
	m.cfg.Sites = append(m.cfg.Sites, SiteCfg{ID: "ccS2x", Name: "Büro", Org: "default"})
	m.mu.Unlock()
	agentSeen(s, "ccS2x")
	stop := make(chan struct{})
	defer close(stop)
	var reach atomic.Bool
	reach.Store(true)
	fakeAgent(t, "ccS2x", func(string) bool { return reach.Load() }, stop)
	h := ccHost(m, "Kunde", "203.0.113.5")
	for i := 0; i < 3; i++ {
		m.Ingest(h, time.Now().UnixMilli()+int64(i), -1, "203.0.113.5", "timeout")
	}
	time.Sleep(800 * time.Millisecond)
	if k := drainKinds(m); k["outage"] != 0 {
		t.Fatalf("trotz Gegenprüfung gemeldet: %v", k)
	}
	reach.Store(false) // jetzt auch vom Büro weg
	got := map[string]int{}
	for i := 0; i < 80 && got["outage"] == 0; i++ {
		time.Sleep(100 * time.Millisecond)
		for k, v := range drainKinds(m) {
			got[k] += v
		}
	}
	if got["outage"] != 1 {
		m.evMu.Lock()
		for _, e := range m.events {
			t.Logf("%s cause=%q end=%d notified=%v late=%v", e.Type, e.Cause, e.End, e.Notified, e.Late)
		}
		m.evMu.Unlock()
		jobs.Lock()
		t.Logf("queue=%d", len(jobs.queue["ccS2x"]))
		jobs.Unlock()
		t.Fatalf("Nachmeldung fehlt: %v", got)
	}
}
