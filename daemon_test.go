package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func untilCancelled(ctx context.Context) error {
	<-ctx.Done()
	return nil
}

func TestFailedPartStopsTheOthers(t *testing.T) {
	failure := errors.New("failure")
	fail := func(context.Context) error { return failure }
	err := runParts(t.Context(), []func(context.Context) error{untilCancelled, fail, untilCancelled})
	if !errors.Is(err, failure) {
		t.Errorf("got error %v, want %v", err, failure)
	}
}

func TestCancelStopsAllParts(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := runParts(ctx, []func(context.Context) error{untilCancelled, untilCancelled}); err != nil {
		t.Errorf("got error %v, want none", err)
	}
}

func TestRecordingContinuesDuringCommit(t *testing.T) {
	dir := t.TempDir()
	started, release := filepath.Join(dir, "started"), filepath.Join(dir, "release")
	slow := filepath.Join(dir, "slow-sqlite3")
	script := "#!/bin/sh\ntouch " + started + "\nuntil [ -e " + release + " ]; do sleep 0.01; done\nexec " + sqliteProgram + " \"$@\"\n"
	if err := os.WriteFile(slow, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	defer func(program string) { sqliteProgram = program }(sqliteProgram)
	sqliteProgram = slow

	c := defaultConfig()
	c.Store.Dir = t.TempDir()
	d := newDaemon(&c)
	d.flows.add(drop("geoip", 0, 1, 443))
	committed := make(chan error)
	go func() { committed <- d.commit() }()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		if _, err := os.Stat(started); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the commit did not start")
		}
	}

	// These calls would block if the commit held a lock that they need.
	d.flows.add(drop("geoip", 0, 2, 443))
	render(t, append(d.stats.metrics("test"), d.stateMetrics()...))
	select {
	case err := <-committed:
		t.Fatalf("the commit ended before the packet was recorded, with error %v", err)
	default:
	}

	if err := os.WriteFile(release, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-committed; err != nil {
		t.Fatal(err)
	}
	if n := totalPackets(d.flows.take()); n != 1 {
		t.Errorf("got %d packets in memory, want the 1 that arrived during the commit", n)
	}
}
