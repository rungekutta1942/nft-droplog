package main

import (
	"fmt"
	"strings"
	"testing"
)

func render(t *testing.T, metrics []*metric) string {
	t.Helper()
	var b strings.Builder
	if err := writeMetrics(&b, metrics); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestMetrics(t *testing.T) {
	table := newTestTable(1)
	for i := range 3 {
		table.add(drop("geoip", 0, i, 443))
	}
	table.add(drop("geoip", 0, 1, 8080))
	table.add(drop("geoip", 0, 1, 50000))

	const format = `# HELP test_packets_total Dropped packets by log prefix, interface and source country.
# TYPE test_packets_total counter
test_packets_total{country="NO",country_name="Norway",family="ipv4",interface="wan0",proto="tcp",reason="geoip"} %d
# HELP test_bytes_total Dropped bytes, from the length field of the IP header.
# TYPE test_bytes_total counter
test_bytes_total{country="NO",country_name="Norway",family="ipv4",interface="wan0",proto="tcp",reason="geoip"} %d
# HELP test_port_packets_total Dropped packets by destination port. Ports from 1024 up that are not configured share the port "other".
# TYPE test_port_packets_total counter
test_port_packets_total{interface="wan0",port="443",proto="tcp"} %d
test_port_packets_total{interface="wan0",port="8080",proto="tcp"} %d
test_port_packets_total{interface="wan0",port="other",proto="tcp"} %d
`
	for _, want := range []string{fmt.Sprintf(format, 0, 0, 0, 0, 0), fmt.Sprintf(format, 5, 300, 3, 1, 1)} {
		if got := render(t, table.stats.metrics("test")); got != want {
			t.Errorf("got\n%s\nwant\n%s", got, want)
		}
	}
}

func TestLabelEscapes(t *testing.T) {
	m := &metric{name: "test", kind: gaugeType, help: "Help."}
	m.add(1, "a", "back\\slash \"quoted\"\nline", "b", "not UTF-8: \xe5")
	want := "# HELP test Help.\n# TYPE test gauge\n" +
		`test{a="back\\slash \"quoted\"\nline",b="not UTF-8: ` + "\uFFFD" + `"} 1` + "\n"
	if got := render(t, []*metric{m, {name: "empty"}}); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}
