package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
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

// dayFormat is the date in the file names. They sort by date, which prune relies
// on.
const dayFormat = "2006-01-02"

const (
	// A commit that fails is repeated at the next interval, so it does not have to
	// wait for long.
	defaultLockWait = 10 * time.Second
	// The last commit cannot be repeated. Together with a commit that is in progress
	// when the daemon is stopped, it has to end within TimeoutStopSec of the systemd
	// unit.
	finalLockWait = 40 * time.Second
)

// store writes flows to one SQLite database for each day. It opens the database
// only for the duration of a commit, so that the files can be copied, moved or
// deleted at any time.
type store struct {
	dir         string
	retainDays  int
	retainBytes int64
	lockWait    time.Duration // for a query of another process
}

func newStore(c StoreConfig) *store {
	return &store{
		dir:         c.Dir,
		retainDays:  c.RetainDays,
		retainBytes: int64(c.RetainMB) << 20,
		lockWait:    defaultLockWait,
	}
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
	err := s.write(path, flows)
	if unusable(err) {
		aside := filepath.Join(s.dir, "drops-"+day+"-replaced-"+time.Now().Format("150405")+".db")
		if moveErr := moveDatabase(path, aside); moveErr != nil {
			return errors.Join(err, moveErr)
		}
		logf("%s: %v; moved it to %s and started a new database", path, err, aside)
		err = s.write(path, flows)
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
	if err == nil {
		return false
	}
	// The messages of SQLITE_NOTADB and SQLITE_CORRUPT
	return errors.Is(err, errSchemaVersion) ||
		strings.Contains(err.Error(), "file is not a database") ||
		strings.Contains(err.Error(), "database disk image is malformed")
}

// moveDatabase also moves the rollback journal. SQLite would otherwise apply the
// journal to the new database that takes the old path.
func moveDatabase(from, to string) error {
	if err := os.Rename(from+"-journal", to+"-journal"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Rename(from, to)
}

// write adds flows to a database in one transaction and creates the database if it
// does not exist.
func (s *store) write(path string, flows []*flow) error {
	state, err := runSQLite(path, s.lockWait, func(w io.Writer) {
		io.WriteString(w, "SELECT (SELECT count(*) FROM sqlite_schema), (SELECT user_version FROM pragma_user_version);")
	})
	if err != nil {
		return err
	}
	tables, version, _ := strings.Cut(state, "|")
	isNew := tables == "0"
	if !isNew && version != strconv.Itoa(schemaVersion) {
		return fmt.Errorf("%w: %s instead of %d", errSchemaVersion, version, schemaVersion)
	}

	_, err = runSQLite(path, s.lockWait, func(w io.Writer) {
		io.WriteString(w, "BEGIN IMMEDIATE;\n")
		if isNew {
			fmt.Fprintf(w, "%s;\nPRAGMA user_version = %d;\n", schema, schemaVersion)
		}
		for _, f := range flows {
			io.WriteString(w, "INSERT INTO drops VALUES ("+strings.Join(f.columns(), ",")+");\n")
		}
		io.WriteString(w, "COMMIT;\n")
	})
	return err
}

// columns returns the values of a row as SQL literals, in the order of the schema.
func (f *flow) columns() []string {
	const null = "NULL"
	number := func(n uint64) string { return strconv.FormatUint(n, 10) }

	src, dst, mac, tcpFlags := null, null, null, null
	if f.Src.IsValid() {
		src = sqlText(f.Src.String())
	}
	if f.Dst.IsValid() {
		dst = sqlText(f.Dst.String())
	}
	if f.MAC != "" {
		mac = sqlText(f.MAC)
	}
	if f.TCPFlags != 0 {
		tcpFlags = sqlText(tcpFlagString(f.TCPFlags))
	}
	sport, dport := null, null
	if f.HasPorts {
		sport, dport = number(uint64(f.SPort)), number(uint64(f.DPort))
	}
	icmpType, icmpCode := null, null
	if f.HasICMP {
		icmpType, icmpCode = number(uint64(f.ICMPType)), number(uint64(f.ICMPCode))
	}
	return []string{
		strconv.FormatInt(f.First.UnixMilli(), 10), strconv.FormatInt(f.Last.UnixMilli(), 10),
		number(f.Packets), number(f.Bytes),
		sqlText(f.Reason), sqlText(f.Interface), sqlText(f.Country), sqlText(protoName(f.Proto)),
		src, dst, sport, dport, icmpType, icmpCode, tcpFlags, mac,
	}
}

// prune deletes the databases that exceed the retention limits, oldest first. It
// always keeps the newest one.
func (s *store) prune(now time.Time) error {
	paths, err := filepath.Glob(filepath.Join(s.dir, "drops-????-??-??*.db"))
	if err != nil {
		return err
	}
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
