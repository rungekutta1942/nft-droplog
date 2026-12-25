package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sys/unix"
)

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
		stats:  newStats(c.MetricPrefix, c.Ports),
		store:  newStore(c.Store),
	}
	d.flows = newFlowTable(c.FlowInterval, c.MaxFlows, d.geo.country, d.stats)
	return d
}

// runDaemon returns when the context is cancelled or a part of the daemon fails.
// In both cases it first stores the flows that are still in memory.
func runDaemon(ctx context.Context, c *Config) error {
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

	g, ctx := errgroup.WithContext(ctx)
	for _, capture := range d.captures {
		g.Go(func() error { return capture.run(ctx, d.flows.add) })
	}
	g.Go(func() error { return d.serveMetrics(ctx, listener) })
	g.Go(func() error { return d.commitRegularly(ctx) })

	err = g.Wait()
	return errors.Join(err, d.commit())
}

// refreshCountries loads new country data. An error does not stop the daemon,
// because recording works without the data.
func (d *daemon) refreshCountries() {
	if err := d.geo.refresh(); err != nil {
		logf("country data not updated: %v", err)
	}
}

// commitRegularly commits at each interval, and at once on SIGHUP.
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
// table. A database that cannot be deleted does not make the commit fail.
func (d *daemon) commit() error {
	unwritten, err := d.store.commit(d.flows.take())
	d.flows.restore(unwritten)
	if err != nil {
		return err
	}
	d.lastCommit.Store(time.Now().Unix())
	if err := d.store.prune(time.Now()); err != nil {
		logf("old databases not deleted: %v", err)
	}
	return nil
}

func (d *daemon) serveMetrics(ctx context.Context, listener net.Listener) error {
	registry := prometheus.NewRegistry()
	registry.MustRegister(
		d.stats,
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	d.registerState(registry)

	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{}))
	server := &http.Server{Handler: mux, ReadTimeout: 10 * time.Second, WriteTimeout: time.Minute}
	stop := context.AfterFunc(ctx, func() { server.Close() })
	defer stop()
	if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("metrics server: %w", err)
	}
	return nil
}

// registerState registers the metrics about the daemon itself.
func (d *daemon) registerState(registry *prometheus.Registry) {
	prefix := d.config.MetricPrefix
	gauge := func(name, help string, value func() float64) {
		registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: prefix + name, Help: help}, value))
	}
	counter := func(name, help string, labels prometheus.Labels, value func() float64) {
		registry.MustRegister(prometheus.NewCounterFunc(prometheus.CounterOpts{Name: prefix + name, Help: help, ConstLabels: labels}, value))
	}

	for _, c := range d.captures {
		group := prometheus.Labels{"group": strconv.Itoa(int(c.group))}
		counter("_records_total", "Log records received from the kernel.", group,
			func() float64 { return float64(c.records.Load()) })
		counter("_records_lost_total", "Log records that the kernel discarded because the socket buffer was full.", group,
			func() float64 { return float64(c.lost.Load()) })
	}
	gauge("_flows", "Flows in memory that are waiting for the next commit.",
		func() float64 { return float64(d.flows.state().flows) })
	counter("_packets_combined_total", "Packets stored without addresses and ports because the flow table was full.", nil,
		func() float64 { return float64(d.flows.state().combinedPackets) })
	counter("_packets_discarded_total", "Packets counted in the metrics but not stored, because commits failed for too long.", nil,
		func() float64 { return float64(d.flows.state().discardedPackets) })
	gauge("_last_commit_timestamp_seconds", "Time of the last successful commit, or 0.",
		func() float64 { return float64(d.lastCommit.Load()) })
	gauge("_country_ranges", "Address ranges in the country data.",
		func() float64 { return float64(d.geo.table.Load().size()) })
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
