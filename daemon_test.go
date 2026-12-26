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

func TestFailedCommitDeletesOldDatabases(t *testing.T) {
	full := filepath.Join(t.TempDir(), "sqlite3")
	if err := os.WriteFile(full, []byte("#!/bin/sh\necho 'database or disk is full' >&2\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	defer func(program string) { sqliteProgram = program }(sqliteProgram)
	sqliteProgram = full

	c := defaultConfig()
	c.Store.Dir = t.TempDir()
	for _, name := range []string{"drops-2020-01-01.db", "drops-2020-01-02.db"} {
		if err := os.WriteFile(filepath.Join(c.Store.Dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	d := newDaemon(&c)
	d.flows.add(drop("geoip", 0, 1, 443))
	if err := d.commit(); err == nil {
		t.Error("got no error")
	}
	if names := files(t, d.store); len(names) != 1 {
		t.Errorf("got files %v, want only the newest one", names)
	}
	if n := d.lastCommit.Load(); n != 0 {
		t.Errorf("got time %d for a commit that failed", n)
	}
	if n := totalPackets(d.flows.take()); n != 1 {
		t.Errorf("got %d packets in memory, want 1", n)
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
