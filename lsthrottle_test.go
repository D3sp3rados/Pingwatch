package main

import (
	"testing"
	"time"
)

func TestLSThrottle(t *testing.T) {
	now := time.Now()
	if !lsAllow("t:x", "h1", "loss", now) {
		t.Fatal("erste Meldung blockiert")
	}
	if lsAllow("t:x", "h2", "spike", now.Add(5*time.Minute)) {
		t.Fatal("andere Host innerhalb 15 min durchgelassen")
	}
	if !lsAllow("t:x", "h2", "spike", now.Add(16*time.Minute)) {
		t.Fatal("anderer Host nach 16 min blockiert")
	}
	if lsAllow("t:x", "h1", "loss", now.Add(40*time.Minute)) {
		t.Fatal("gleicher Host innerhalb 60 min durchgelassen")
	}
	if !lsAllow("t:x", "h1", "loss", now.Add(61*time.Minute)) {
		t.Fatal("gleicher Host nach 61 min blockiert")
	}
	if !lsAllow("t:y", "h1", "loss", now) {
		t.Fatal("anderer Empfänger blockiert")
	}
}
