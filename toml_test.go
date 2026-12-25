package main

import (
	"slices"
	"strings"
	"testing"
	"time"
)

type tomlValues struct {
	text     string
	number   int
	numbers  []uint16
	duration time.Duration
}

func parseTestTOML(text string) (v tomlValues, err error) {
	err = parseTOML(text, map[string]any{
		"text": &v.text, "number": &v.number, "numbers": &v.numbers, "table.duration": &v.duration,
	})
	return v, err
}

func TestParseTOML(t *testing.T) {
	v, err := parseTestTOML(`
# comment
number = -1_000 # comment
numbers = [ # comment
  1, 2,
  3, # comment
]
text = "a # \"b\" \\ = å" # comment

[table] # comment
duration='1m30s'
`)
	if err != nil {
		t.Fatal(err)
	}
	if v.number != -1000 || !slices.Equal(v.numbers, []uint16{1, 2, 3}) || v.text != `a # "b" \ = å` || v.duration != 90*time.Second {
		t.Errorf("got %+v", v)
	}
}

func TestParseTOMLValues(t *testing.T) {
	for text, want := range map[string]string{
		`text = 'a "b" \ #c'`:       `a "b" \ #c`,
		`text = "\u00e5\t"`:         "å\t",
		`text = ""`:                 "",
		"text = \"a\"\r\n":          "a",
		"table.duration = \"1m\"\n": "",
	} {
		if v, err := parseTestTOML(text); err != nil || v.text != want {
			t.Errorf("%q: got %q and error %v, want %q", text, v.text, err, want)
		}
	}
	if v, err := parseTestTOML("numbers = [ ]"); err != nil || v.numbers == nil || len(v.numbers) != 0 {
		t.Errorf("got %v and error %v, want an empty array", v.numbers, err)
	}
}

func TestParseTOMLErrors(t *testing.T) {
	for text, want := range map[string]string{
		"\nother = 1":               `line 2: unknown setting "other"`,
		"duration = \"1m\"":         `unknown setting "duration"`,
		"[table]\nnumber = 1":       `line 2: unknown setting "table.number"`,
		"[table\n":                  "table name without",
		"number":                    "expected",
		"number = ":                 "not an integer",
		"number = \"1\"":            "not an integer",
		"number = 1.5":              "not an integer",
		"number = 1\nnumber = 2":    "line 2: number is set more than once",
		"numbers = 1":               "not an array",
		"numbers = [1":              "not an array",
		"numbers = [1\n2]":          "not an integer",
		"numbers = [-1]":            "not in the range",
		"numbers = [1,,2]":          "not an integer",
		"text = a":                  "not a string",
		`text = "a`:                 "not a string",
		`text = 'a' 'b'`:            "not a string",
		`text = """a"""`:            "not a string",
		"[table]\nduration = 5":     "not a string",
		"[table]\nduration = \"5\"": "not a duration",
	} {
		if _, err := parseTestTOML(text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got error %v, want one with %q", text, err, want)
		}
	}
}
