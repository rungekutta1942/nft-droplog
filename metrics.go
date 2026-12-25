package main

import (
	"io"
	"slices"
	"strconv"
	"strings"
)

// metricsContentType identifies the text format of Prometheus, which
// https://prometheus.io/docs/instrumenting/exposition_formats/ defines.
const metricsContentType = "text/plain; version=0.0.4; charset=utf-8"

const (
	counterType = "counter"
	gaugeType   = "gauge"
)

// metric is one metric with all its time series.
type metric struct {
	name, kind, help string
	series           []string // lines of the text format
}

// add appends a time series. labels holds names and values in turn.
func (m *metric) add(value uint64, labels ...string) {
	var b strings.Builder
	b.WriteString(m.name)
	for i := 0; i < len(labels); i += 2 {
		if i == 0 {
			b.WriteByte('{')
		} else {
			b.WriteByte(',')
		}
		b.WriteString(labels[i])
		b.WriteString(`="`)
		b.WriteString(escapeLabel(labels[i+1]))
		b.WriteByte('"')
	}
	if len(labels) > 0 {
		b.WriteByte('}')
	}
	b.WriteByte(' ')
	b.WriteString(strconv.FormatUint(value, 10))
	b.WriteByte('\n')
	m.series = append(m.series, b.String())
}

// escapeLabel also replaces bytes that are not valid UTF-8. The log prefix of a rule
// can contain them, and Prometheus would reject the whole response.
func escapeLabel(value string) string {
	return labelEscapes.Replace(strings.ToValidUTF8(value, "\uFFFD"))
}

var labelEscapes = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// writeMetrics writes the metrics in the text format, sorted so that the output is
// the same for the same values.
func writeMetrics(w io.Writer, metrics []*metric) error {
	var b strings.Builder
	for _, m := range metrics {
		// A metric without time series is left out.
		if len(m.series) == 0 {
			continue
		}
		b.WriteString("# HELP " + m.name + " " + m.help + "\n")
		b.WriteString("# TYPE " + m.name + " " + m.kind + "\n")
		slices.Sort(m.series)
		for _, line := range m.series {
			b.WriteString(line)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}
