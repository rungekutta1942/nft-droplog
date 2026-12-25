package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"slices"
	"time"

	"github.com/BurntSushi/toml"
)

// Config is the configuration file; see example.toml.
type Config struct {
	Groups       []uint16      `toml:"groups"`
	Listen       string        `toml:"listen"`
	MetricPrefix string        `toml:"metric_prefix"`
	Ports        []uint16      `toml:"ports"`
	RangesFile   string        `toml:"ranges_file"`
	FlowInterval time.Duration `toml:"flow_interval"`
	MaxFlows     int           `toml:"max_flows"`
	Store        StoreConfig   `toml:"store"`
}

type StoreConfig struct {
	Dir            string        `toml:"dir"`
	CommitInterval time.Duration `toml:"commit_interval"`
	RetainDays     int           `toml:"retain_days"`
	RetainMB       int64         `toml:"retain_mb"`
}

func defaultConfig() Config {
	return Config{
		Groups:       []uint16{100},
		Listen:       "localhost:9101",
		MetricPrefix: "nft_droplog",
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

func readConfig(path string) (*Config, error) {
	c := defaultConfig()
	meta, err := toml.DecodeFile(path, &c)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if unknown := meta.Undecoded(); len(unknown) > 0 {
		return nil, fmt.Errorf("%s: unknown setting %q", path, unknown[0].String())
	}
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

var validPrefix = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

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
	if c.Store.RetainDays < 1 {
		return fmt.Errorf("store.retain_days is %d, but must be at least 1", c.Store.RetainDays)
	}
	if c.Store.RetainMB < 1 {
		return fmt.Errorf("store.retain_mb is %d, but must be at least 1", c.Store.RetainMB)
	}
	return nil
}
