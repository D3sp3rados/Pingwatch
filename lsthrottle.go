package main

// Drossel für Paketverlust- und Latenzspitzen-Meldungen (Mail, Push, Kanäle).
// Je Host höchstens alle PW_LS_HOST_MIN Minuten (Standard 60) und je Empfänger
// über alle Hosts zusammen höchstens alle PW_LS_ALL_MIN Minuten (Standard 15).
// Ausfälle, „wieder erreichbar“ und Standort-Meldungen sind davon nicht betroffen.

import (
	"os"
	"strconv"
	"sync"
	"time"
)

func lsEnvMin(name string, def int) time.Duration {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil && v >= 0 {
		return time.Duration(v) * time.Minute
	}
	return time.Duration(def) * time.Minute
}

var lsHostGap = lsEnvMin("PW_LS_HOST_MIN", 60)
var lsAllGap = lsEnvMin("PW_LS_ALL_MIN", 15)

var lsThrottle = struct {
	sync.Mutex
	m map[string]time.Time
}{m: map[string]time.Time{}}

// lsAllow: darf an diesen Empfänger (who) eine Loss/Spike-Meldung zu hostID gehen?
func lsAllow(who, hostID, kind string, now time.Time) bool {
	kh := who + "|" + hostID + "|" + kind
	ka := who + "|*"
	lsThrottle.Lock()
	defer lsThrottle.Unlock()
	if now.Sub(lsThrottle.m[kh]) < lsHostGap || now.Sub(lsThrottle.m[ka]) < lsAllGap {
		return false
	}
	lsThrottle.m[kh] = now
	lsThrottle.m[ka] = now
	return true
}
