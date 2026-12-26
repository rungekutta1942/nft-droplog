package main

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTestStore(t *testing.T) *store {
	return &store{dir: t.TempDir(), retainDays: 90, retainBytes: 1 << 30, lockWait: 10 * time.Second}
}

func testFlows(records ...*record) []*flow {
	table := newTestTable(1000)
	for _, r := range records {
		table.add(r)
	}
	return table.take()
}

func query(t *testing.T, path, statement string) string {
	t.Helper()
	result, err := runSQLite(path, 10*time.Second, func(w io.Writer) { io.WriteString(w, statement+";") })
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func files(t *testing.T, s *store) (names []string) {
	t.Helper()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func mustCommit(t *testing.T, s *store, flows []*flow) {
	t.Helper()
	if unwritten, err := s.commit(flows); err != nil || len(unwritten) > 0 {
		t.Fatalf("%d flows not written: %v", len(unwritten), err)
	}
}

func TestCommit(t *testing.T) {
	s := newTestStore(t)
	mustCommit(t, s, testFlows(drop("geoip", 0, 1, 443), drop("geoip", time.Second, 1, 443)))
	mustCommit(t, s, testFlows(drop("geoip", 2*time.Minute, 2, 80)))
	mustCommit(t, s, testFlows(drop("geoip", 24*time.Hour, 3, 80)))
	mustCommit(t, s, nil)

	if names := files(t, s); len(names) != 2 {
		t.Fatalf("got files %v, want one for each of 2 days", names)
	}
	path := filepath.Join(s.dir, "drops-"+start.Local().Format(dayFormat)+".db")
	got := query(t, path, `SELECT group_concat(concat_ws('|', first_ms, last_ms, packets, bytes, reason, interface,
		country, proto, src, dst, sport, dport, ifnull(icmp_type, '-'), tcp_flags, mac), ' ') FROM drops WHERE dport = 443`)
	want := "1798200000000|1798200001000|2|120|geoip|wan0|NO|tcp|192.0.0.1|198.51.100.2|1234|443|-|SYN|02:00:00:00:00:01"
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if n := query(t, path, "SELECT count(*) FROM drops"); n != "2" {
		t.Errorf("got %s rows, want 2", n)
	}
}

func TestTextIsQuoted(t *testing.T) {
	const reason = "it's\n.shell exit\n'); DROP TABLE drops; --\x00 å"
	s := newTestStore(t)
	mustCommit(t, s, testFlows(drop(reason, 0, 1, 443)))
	path := filepath.Join(s.dir, "drops-"+start.Local().Format(dayFormat)+".db")
	if got, want := query(t, path, "SELECT reason FROM drops"), strings.ReplaceAll(reason, "\x00", ""); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestCommitWaitsForReader(t *testing.T) {
	s := newTestStore(t)
	mustCommit(t, s, testFlows(drop("geoip", 0, 1, 443)))
	path := filepath.Join(s.dir, "drops-"+start.Local().Format(dayFormat)+".db")

	reading, finished := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		runSQLite(path, 0, func(w io.Writer) {
			io.WriteString(w, "BEGIN; SELECT count(*) FROM drops;\n")
			w.(*bufio.Writer).Flush()
			time.Sleep(200 * time.Millisecond) // for sqlite3 to take the lock
			close(reading)
			time.Sleep(500 * time.Millisecond)
		})
	}()
	<-reading
	s.lockWait = 0
	if unwritten, err := s.commit(testFlows(drop("geoip", 0, 2, 443))); err == nil || len(unwritten) != 1 {
		t.Errorf("got %d unwritten flows and error %v, want 1 flow and an error", len(unwritten), err)
	}
	s.lockWait = 10 * time.Second
	mustCommit(t, s, testFlows(drop("geoip", 0, 2, 443)))
	<-finished
	if n := query(t, path, "SELECT count(*) FROM drops"); n != "2" {
		t.Errorf("got %s rows, want 2", n)
	}
}

func TestUnusableDatabaseIsReplaced(t *testing.T) {
	for name, prepare := range map[string]func(path string){
		"not a database": func(path string) {
			if err := os.WriteFile(path, []byte("this is not a database, but it is long enough to have a header"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"damaged": func(path string) {
			mustCommit(t, &store{dir: filepath.Dir(path)}, testFlows(drop("geoip", 0, 1, 443)))
			f, err := os.OpenFile(path, os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			// The table starts on the second page.
			if _, err := f.WriteAt([]byte("damage"), 4096); err != nil {
				t.Fatal(err)
			}
		},
		"other schema": func(path string) {
			query(t, path, "CREATE TABLE drops (x); PRAGMA user_version = 99")
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newTestStore(t)
			path := filepath.Join(s.dir, "drops-"+start.Local().Format(dayFormat)+".db")
			prepare(path)
			mustCommit(t, s, testFlows(drop("geoip", 0, 1, 443)))
			if n := query(t, path, "SELECT count(*) FROM drops"); n != "1" {
				t.Errorf("got %s rows, want 1", n)
			}
			if names := files(t, s); len(names) != 2 {
				t.Errorf("got files %v, want the old and the new database", names)
			}
		})
	}
}

func TestFailedCommitReturnsFlows(t *testing.T) {
	s := &store{dir: filepath.Join(t.TempDir(), "missing")}
	flows := testFlows(drop("geoip", 0, 1, 443), drop("geoip", 24*time.Hour, 1, 443))
	unwritten, err := s.commit(flows)
	if err == nil || len(unwritten) != 2 {
		t.Errorf("got %d flows and error %v, want 2 flows and an error", len(unwritten), err)
	}
}

func TestPrune(t *testing.T) {
	names := []string{"drops-2026-09-25.db", "drops-2026-09-27.db", "drops-2026-12-24.db", "drops-2026-12-25.db", "other.db"}
	for name, test := range map[string]struct {
		retainBytes int64
		want        int
	}{
		"by age":           {1 << 20, 4},
		"by size":          {250, 3},
		"newest is spared": {1, 2},
	} {
		t.Run(name, func(t *testing.T) {
			s := &store{dir: t.TempDir(), retainDays: 90, retainBytes: test.retainBytes}
			for _, name := range names {
				if err := os.WriteFile(filepath.Join(s.dir, name), make([]byte, 100), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.prune(start); err != nil {
				t.Fatal(err)
			}
			if got := files(t, s); len(got) != test.want {
				t.Errorf("got %v, want %d files", got, test.want)
			}
		})
	}
}

func BenchmarkCommit(b *testing.B) {
	table := newTestTable(100000)
	for i := range 50000 {
		table.add(drop("geoip", 0, i, 443))
	}
	flows := table.take()
	s := &store{dir: b.TempDir()}
	for b.Loop() {
		if _, err := s.commit(flows); err != nil {
			b.Fatal(err)
		}
	}
}
