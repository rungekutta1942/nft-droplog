package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// daemon connects the parts: captures receive packets, flows and stats collect
// them, and store writes the flows to disk.
type daemon struct {
	config   *Config
	captures []*capture
	geo      *geoFile
	stats    *stats
	flows    *flowTable
	store    *store

	lastCommit atomic.Int64 // Unix time of the last commit without an error
}

func newDaemon(c *Config) *daemon {
	d := &daemon{
		config: c,
		geo:    newGeoFile(c.RangesFile),
		stats:  newStats(c.Ports),
		store:  newStore(c.Store),
	}
	d.flows = newFlowTable(c.FlowInterval, c.MaxFlows, d.geo.country, d.stats)
	return d
}

// runDaemon returns when the context is cancelled or a part of the daemon fails.
// In both cases it first stores the flows that are still in memory.
func runDaemon(ctx context.Context, c *Config) error {
	// Without this check, the first commit would be the first sign of the problem.
	if _, err := exec.LookPath(sqliteProgram); err != nil {
		return fmt.Errorf("the SQLite command-line program is required: %w", err)
	}
	d := newDaemon(c)
	d.refreshCountries()

	listener, err := net.Listen("tcp", c.Listen)
	if err != nil {
		return err
	}
	defer listener.Close()
	for _, group := range c.Groups {
		capture, err := openCapture(group)
		if err != nil {
			return err
		}
		defer capture.socket.Close()
		d.captures = append(d.captures, capture)
	}
	if err := dropCapabilities(); err != nil {
		logf("capabilities not dropped: %v", err)
	}

	parts := []func(context.Context) error{
		func(ctx context.Context) error { return d.serveMetrics(ctx, listener) },
		d.commitRegularly,
	}
	for _, capture := range d.captures {
		parts = append(parts, func(ctx context.Context) error { return capture.run(ctx, d.flows.add) })
	}
	err = runParts(ctx, parts)
	d.store.lockWait = finalLockWait
	return errors.Join(err, d.commit())
}

// runParts runs all parts at the same time and returns when all have returned. The
// first part that returns stops the others. A part returns nil if the context was
// cancelled.
func runParts(ctx context.Context, parts []func(context.Context) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan error)
	for _, part := range parts {
		go func() { results <- part(ctx) }()
	}
	var err error
	for range parts {
		err = errors.Join(err, <-results)
		cancel()
	}
	return err
}

// refreshCountries loads new country data. An error does not stop the daemon,
// because recording works without the data.
func (d *daemon) refreshCountries() {
	if err := d.geo.refresh(); err != nil {
		logf("country data not updated: %v", err)
	}
}

// commitRegularly commits at each interval, and at once on SIGHUP. It runs beside
// the captures, which continue to add packets to the table while it writes.
func (d *daemon) commitRegularly(ctx context.Context) error {
	hangup := make(chan os.Signal, 1)
	signal.Notify(hangup, syscall.SIGHUP)
	defer signal.Stop(hangup)
	ticker := time.NewTicker(d.config.Store.CommitInterval)
	defer ticker.Stop()

	notify("READY=1")
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			d.commitAndLog()
			d.refreshCountries()
		case <-hangup:
			// "systemctl reload" returns after the second message, so that the
			// caller can query the database at once.
			notifyReloading()
			d.commitAndLog()
			notify("READY=1")
		}
	}
}

func (d *daemon) commitAndLog() {
	if err := d.commit(); err != nil {
		logf("commit failed, flows stay in memory: %v", err)
	}
}

// commit writes all flows and puts those that could not be written back in the
// table. It deletes old databases even if writing failed, because that can free the
// space that the next commit needs. A database that cannot be deleted does not make
// the commit fail.
func (d *daemon) commit() error {
	unwritten, err := d.store.commit(d.flows.take())
	d.flows.restore(unwritten)
	if err == nil {
		d.lastCommit.Store(time.Now().Unix())
	}
	if pruneErr := d.store.prune(time.Now()); pruneErr != nil {
		logf("old databases not deleted: %v", pruneErr)
	}
	return err
}

// serveMetrics answers requests for the metrics until the context is cancelled.
func (d *daemon) serveMetrics(ctx context.Context, listener net.Listener) error {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", metricsContentType)
		// An error means that the client has closed the connection.
		_ = writeMetrics(w, append(d.stats.metrics(d.config.MetricPrefix), d.stateMetrics()...))
	})
	// The timeouts close the connections of clients that stop sending or reading.
	server := &http.Server{Handler: mux, ReadTimeout: 10 * time.Second, WriteTimeout: time.Minute}
	stop := context.AfterFunc(ctx, func() { server.Close() })
	defer stop()
	if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("metrics server: %w", err)
	}
	return nil
}

// stateMetrics returns the metrics about the daemon itself.
func (d *daemon) stateMetrics() []*metric {
	newMetric := func(name, kind, help string) *metric {
		return &metric{name: d.config.MetricPrefix + name, kind: kind, help: help}
	}
	single := func(name, kind, help string, value uint64) *metric {
		m := newMetric(name, kind, help)
		m.add(value)
		return m
	}

	records := newMetric("_records_total", counterType, "Log records received from the kernel.")
	lost := newMetric("_records_lost_total", counterType, "Log records that the kernel discarded because the socket buffer was full.")
	for _, c := range d.captures {
		group := strconv.Itoa(int(c.group))
		records.add(c.records.Load(), "group", group)
		lost.add(c.lost.Load(), "group", group)
	}

	table := d.flows.state()
	return []*metric{
		records,
		lost,
		single("_flows", gaugeType, "Flows in memory that are waiting for the next commit.", uint64(table.flows)),
		single("_packets_combined_total", counterType, "Packets stored without addresses and ports because the flow table was full.", table.combinedPackets),
		single("_packets_discarded_total", counterType, "Packets counted in the metrics but not stored, because commits failed for too long.", table.discardedPackets),
		single("_last_commit_timestamp_seconds", gaugeType, "Time of the last successful commit, or 0.", uint64(d.lastCommit.Load())),
		single("_country_ranges", gaugeType, "Address ranges in the country data.", uint64(d.geo.table.Load().size())),
	}
}

// notify sends a state change to systemd; see sd_notify(3). Without systemd it
// does nothing.
func notify(state string) {
	path := os.Getenv("NOTIFY_SOCKET")
	if path == "" {
		return
	}
	conn, err := net.Dial("unixgram", path)
	if err != nil {
		logf("notify systemd: %v", err)
		return
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(state)); err != nil {
		logf("notify systemd: %v", err)
	}
}

// notifyReloading starts a reload, as Type=notify-reload in systemd.service(5)
// requires. systemd uses the timestamp to ignore messages from before the reload.
func notifyReloading() {
	var now unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &now); err != nil {
		logf("read the monotonic clock: %v", err)
	}
	notify(fmt.Sprintf("RELOADING=1\nMONOTONIC_USEC=%d", now.Nano()/1000))
}
