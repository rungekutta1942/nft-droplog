package main

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func newTestStore(t *testing.T) *store {
	return &store{dir: t.TempDir(), retainDays: 90, retainBytes: 1 << 30}
}

func testFlows(records ...*record) []*flow {
	table := newTestTable(1000)
	for _, r := range records {
		table.add(r)
	}
	return table.take()
}

func query(t *testing.T, path, statement string) (result string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.QueryRow(statement).Scan(&result); err != nil {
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

func TestUnusableDatabaseIsReplaced(t *testing.T) {
	for name, prepare := range map[string]func(path string){
		"damaged": func(path string) {
			if err := os.WriteFile(path, []byte("this is not a database, but it is long enough to have a header"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"other schema": func(path string) {
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err := db.Exec("CREATE TABLE drops (x); PRAGMA user_version = 99"); err != nil {
				t.Fatal(err)
			}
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
