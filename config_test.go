package main

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

func configFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadConfig(t *testing.T) {
	c, err := readConfig(configFile(t, "groups = [100, 101]\nflow_interval = \"30s\"\n[store]\ncommit_interval = \"1h\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Groups) != 2 || c.FlowInterval != 30*time.Second || c.Store.CommitInterval != time.Hour || c.Store.RetainDays != 90 {
		t.Errorf("got %+v", c)
	}
}

func TestExampleConfig(t *testing.T) {
	example, err := os.ReadFile("example.toml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readConfig("example.toml"); err != nil {
		t.Error(err)
	}

	settings := regexp.MustCompile(`(?m)^# (\w+ = )`)
	if n := len(settings.FindAll(example, -1)); n != 11 {
		t.Errorf("the example has %d settings, want 11", n)
	}
	got, err := readConfig(configFile(t, settings.ReplaceAllString(string(example), "$1")))
	if err != nil {
		t.Fatal(err)
	}
	// The file states that these two are not the defaults.
	want := defaultConfig()
	want.Ports, want.RangesFile = got.Ports, got.RangesFile
	if !reflect.DeepEqual(*got, want) {
		t.Errorf("got  %+v\nwant %+v", *got, want)
	}
}

func TestConfigErrors(t *testing.T) {
	for content, want := range map[string]string{
		"group = 100":                       `unknown setting "group"`,
		"groups = []":                       "groups is empty",
		"groups = [1, 1]":                   "more than once",
		"groups = [70000]":                  "not in the range",
		`listen = "9101"`:                   "listen",
		`metric_prefix = "a-b"`:             "metric_prefix",
		"max_flows = 0":                     "max_flows",
		`flow_interval = "7m"`:              "flow_interval",
		"[store]\ncommit_interval = \"0s\"": "commit_interval",
		"[store]\nretain_days = 0":          "retain_days",
		"[store]\nretain_mb = 0":            "retain_mb",
		// The number of bytes would overflow.
		"[store]\nretain_mb = 99999999999999": "retain_mb",
	} {
		_, err := readConfig(configFile(t, content))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got error %v, want one with %q", content, err, want)
		}
	}
}
