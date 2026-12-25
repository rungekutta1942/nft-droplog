package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// schemaVersion is stored in every database. Increase it with each change to the
// schema.
const schemaVersion = 1

const schema = `
CREATE TABLE drops (
    first_ms  INTEGER NOT NULL,  -- Unix time in milliseconds
    last_ms   INTEGER NOT NULL,
    packets   INTEGER NOT NULL,
    bytes     INTEGER NOT NULL,
    reason    TEXT NOT NULL,
    interface TEXT NOT NULL,
    country   TEXT NOT NULL,
    proto     TEXT NOT NULL,
    src       TEXT,              -- NULL if flows were combined
    dst       TEXT,
    sport     INTEGER,           -- of the first packet
    dport     INTEGER,
    icmp_type INTEGER,
    icmp_code INTEGER,
    tcp_flags TEXT,              -- of all packets
    mac       TEXT               -- source MAC address of the first packet
)`

const dayFormat = "2006-01-02"

// store writes flows to one SQLite database for each day. It opens the database
// only for the duration of a commit, so that the files can be copied, moved or
// deleted at any time.
type store struct {
	dir         string
	retainDays  int
	retainBytes int64
}

func newStore(c StoreConfig) *store {
	return &store{dir: c.Dir, retainDays: c.RetainDays, retainBytes: c.RetainMB << 20}
}

// commit writes the flows and returns those that it could not write.
func (s *store) commit(flows []*flow) (unwritten []*flow, err error) {
	days := make(map[string][]*flow)
	for _, f := range flows {
		day := f.First.Local().Format(dayFormat)
		days[day] = append(days[day], f)
	}
	for day, flows := range days {
		if dayErr := s.writeDay(day, flows); dayErr != nil {
			unwritten = append(unwritten, flows...)
			err = errors.Join(err, dayErr)
		}
	}
	return unwritten, err
}

// writeDay writes flows to the database of one day. It replaces a database that is
// damaged or has another schema version, and keeps the old file.
func (s *store) writeDay(day string, flows []*flow) error {
	// The flows come from a map and therefore have a random order.
	sort.Slice(flows, func(i, j int) bool { return flows[i].First.Before(flows[j].First) })

	path := filepath.Join(s.dir, "drops-"+day+".db")
	err := write(path, flows)
	if unusable(err) {
		aside := filepath.Join(s.dir, "drops-"+day+"-replaced-"+time.Now().Format("150405")+".db")
		if moveErr := moveDatabase(path, aside); moveErr != nil {
			return errors.Join(err, moveErr)
		}
		logf("%s: %v; moved it to %s and started a new database", path, err, aside)
		err = write(path, flows)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

var errSchemaVersion = errors.New("database has another schema version")

// unusable reports whether the error means that no later commit to the same
// database can succeed.
func unusable(err error) bool {
	if errors.Is(err, errSchemaVersion) {
		return true
	}
	var e *sqlite.Error
	if !errors.As(err, &e) {
		return false
	}
	primary := e.Code() & 0xff // the higher bits hold the extended result code
	return primary == sqlite3.SQLITE_CORRUPT || primary == sqlite3.SQLITE_NOTADB
}

// moveDatabase also moves the rollback journal. SQLite would otherwise apply the
// journal to the new database that takes the old path.
func moveDatabase(from, to string) error {
	if err := os.Rename(from+"-journal", to+"-journal"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Rename(from, to)
}

func write(path string, flows []*flow) (err error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	// The timeout lets a query that is reading the database finish. An immediate
	// transaction takes the write lock before it checks the schema.
	options := url.Values{"_pragma": {"busy_timeout(10000)"}, "_txlock": {"immediate"}}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: path, RawQuery: options.Encode()}).String())
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if err := prepareSchema(ctx, tx); err != nil {
		return err
	}
	insert, err := tx.PrepareContext(ctx, "INSERT INTO drops VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
	if err != nil {
		return err
	}
	defer insert.Close()
	for _, f := range flows {
		if _, err := insert.ExecContext(ctx, f.columns()...); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// prepareSchema creates the table in a new database and checks the schema version
// of an existing one.
func prepareSchema(ctx context.Context, tx *sql.Tx) error {
	var version, tables int
	err := tx.QueryRowContext(ctx, "SELECT (SELECT user_version FROM pragma_user_version), (SELECT count(*) FROM sqlite_schema)").Scan(&version, &tables)
	if err != nil {
		return err
	}
	if tables == 0 {
		_, err := tx.ExecContext(ctx, fmt.Sprintf("%s; PRAGMA user_version = %d", schema, schemaVersion))
		return err
	}
	if version != schemaVersion {
		return fmt.Errorf("%w: %d instead of %d", errSchemaVersion, version, schemaVersion)
	}
	return nil
}

func (f *flow) columns() []any {
	var sport, dport, icmpType, icmpCode, tcpFlags, mac any
	if f.HasPorts {
		sport, dport = int64(f.SPort), int64(f.DPort)
	}
	if f.HasICMP {
		icmpType, icmpCode = int64(f.ICMPType), int64(f.ICMPCode)
	}
	if f.TCPFlags != 0 {
		tcpFlags = tcpFlagString(f.TCPFlags)
	}
	if f.MAC != "" {
		mac = f.MAC
	}
	return []any{
		f.First.UnixMilli(), f.Last.UnixMilli(), int64(f.Packets), int64(f.Bytes),
		f.Reason, f.Interface, f.Country, protoName(f.Proto),
		addrOrNull(f.Src), addrOrNull(f.Dst), sport, dport, icmpType, icmpCode, tcpFlags, mac,
	}
}

func addrOrNull(a netip.Addr) any {
	if !a.IsValid() {
		return nil
	}
	return a.String()
}

// prune deletes the databases that exceed the retention limits, oldest first. It
// always keeps the newest one.
func (s *store) prune(now time.Time) error {
	paths, err := filepath.Glob(filepath.Join(s.dir, "drops-????-??-??*.db"))
	if err != nil {
		return err
	}
	// The names sort by date.
	sort.Sort(sort.Reverse(sort.StringSlice(paths)))
	oldest := now.AddDate(0, 0, -s.retainDays).Format(dayFormat)

	var total int64
	for i, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			return err
		}
		total += info.Size()
		day := strings.TrimPrefix(filepath.Base(path), "drops-")[:len(dayFormat)]
		if i == 0 || (day >= oldest && total <= s.retainBytes) {
			continue
		}
		if err := os.Remove(path); err != nil {
			return err
		}
		if err := os.Remove(path + "-journal"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		logf("deleted %s to stay within the retention limits", path)
	}
	return nil
}
