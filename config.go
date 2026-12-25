package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"slices"
	"time"
)

// Config is the configuration file; see example.toml.
type Config struct {
	Groups       []uint16
	Listen       string
	MetricPrefix string
	Ports        []uint16
	RangesFile   string
	FlowInterval time.Duration
	MaxFlows     int
	Store        StoreConfig
}

// StoreConfig is the table [store].
type StoreConfig struct {
	Dir            string
	CommitInterval time.Duration
	RetainDays     int
	RetainMB       int
}

const (
	maxRetainDays = 100_000
	maxRetainMB   = 1_000_000_000
)

func defaultConfig() Config {
	return Config{
		Groups:       []uint16{100},
		Listen:       "localhost:9101",
		MetricPrefix: "nft_droplog",
		// Commonly probed ports of databases, remote access, web servers and devices
		Ports: []uint16{
			1080, 1433, 1521, 1723, 1883, 1900, 2222, 2375, 2376, 3000, 3128, 3306,
			3389, 4444, 5000, 5060, 5432, 5555, 5683, 5900, 5985, 6379, 6443, 7547,
			8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9090, 9100, 9200, 10000,
			11211, 27017, 37215, 52869,
		},
		FlowInterval: time.Minute,
		MaxFlows:     100000,
		Store: StoreConfig{
			Dir:            "/var/lib/nft-droplog",
			CommitInterval: 5 * time.Minute,
			RetainDays:     90,
			RetainMB:       4096,
		},
	}
}

// readConfig returns the settings in the file, and the defaults for all others.
func readConfig(path string) (*Config, error) {
	text, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := defaultConfig()
	err = parseTOML(string(text), map[string]any{
		"groups":                &c.Groups,
		"listen":                &c.Listen,
		"metric_prefix":         &c.MetricPrefix,
		"ports":                 &c.Ports,
		"ranges_file":           &c.RangesFile,
		"flow_interval":         &c.FlowInterval,
		"max_flows":             &c.MaxFlows,
		"store.dir":             &c.Store.Dir,
		"store.commit_interval": &c.Store.CommitInterval,
		"store.retain_days":     &c.Store.RetainDays,
		"store.retain_mb":       &c.Store.RetainMB,
	})
	if err == nil {
		err = c.validate()
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

var validPrefix = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

// validate checks the values that parseTOML accepts but the daemon cannot use.
func (c *Config) validate() error {
	if len(c.Groups) == 0 {
		return errors.New("groups is empty")
	}
	for i, group := range c.Groups {
		if slices.Contains(c.Groups[:i], group) {
			return fmt.Errorf("groups contains %d more than once", group)
		}
	}
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	if !validPrefix.MatchString(c.MetricPrefix) {
		return fmt.Errorf("metric_prefix %q is not a valid start of a metric name", c.MetricPrefix)
	}
	if c.MaxFlows < 1 {
		return fmt.Errorf("max_flows is %d, but must be at least 1", c.MaxFlows)
	}
	// Each day has its own database, so a flow must not extend past midnight in
	// any time zone. Their offsets are multiples of 15 minutes.
	if c.FlowInterval < time.Second || (15*time.Minute)%c.FlowInterval != 0 {
		return fmt.Errorf("flow_interval is %v, but must be at least 1s and divide 15m evenly", c.FlowInterval)
	}
	if c.Store.Dir == "" {
		return errors.New("store.dir is empty")
	}
	if c.Store.CommitInterval < time.Second {
		return fmt.Errorf("store.commit_interval is %v, but must be at least 1s", c.Store.CommitInterval)
	}
	// The upper limits are far beyond any use. They keep the calculation of the
	// oldest day and of the size in bytes from overflowing, which would delete
	// databases.
	if days := c.Store.RetainDays; days < 1 || days > maxRetainDays {
		return fmt.Errorf("store.retain_days is %d, but must be from 1 to %d", days, maxRetainDays)
	}
	if mb := c.Store.RetainMB; mb < 1 || mb > maxRetainMB {
		return fmt.Errorf("store.retain_mb is %d, but must be from 1 to %d", mb, maxRetainMB)
	}
	return nil
}
