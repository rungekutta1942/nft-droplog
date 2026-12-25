package main

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// parseTOML stores the settings in text in the variables that fields points to.
// The name of a setting in a table is "table.key".
//
// Only the parts of TOML that the configuration file needs are supported: tables,
// decimal integers, strings on one line and arrays of integers. Anything else is
// an error, so a valid TOML file never gets another meaning here.
func parseTOML(text string, fields map[string]any) error {
	table := ""
	seen := make(map[string]bool)
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		number := i + 1
		line := strings.TrimSpace(stripComment(lines[i]))
		if line == "" {
			continue
		}
		if name, ok := strings.CutPrefix(line, "["); ok {
			name, ok = strings.CutSuffix(name, "]")
			if !ok {
				return fmt.Errorf("line %d: table name without \"]\"", number)
			}
			table = strings.TrimSpace(name) + "."
			continue
		}

		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return fmt.Errorf("line %d: expected \"name = value\"", number)
		}
		key, value = table+strings.TrimSpace(key), strings.TrimSpace(value)
		// An array can continue on the following lines.
		for strings.HasPrefix(value, "[") && !strings.HasSuffix(value, "]") && i+1 < len(lines) {
			i++
			value += " " + strings.TrimSpace(stripComment(lines[i]))
			value = strings.TrimSpace(value)
		}

		field, ok := fields[key]
		if !ok {
			return fmt.Errorf("line %d: unknown setting %q", number, key)
		}
		if seen[key] {
			return fmt.Errorf("line %d: %s is set more than once", number, key)
		}
		seen[key] = true
		if err := assign(field, value); err != nil {
			return fmt.Errorf("line %d: %s: %w", number, key, err)
		}
	}
	return nil
}

// stripComment removes a comment from the end of a line. A "#" in a string does
// not start a comment.
func stripComment(line string) string {
	var quote rune // the character that ends the current string, or 0 outside of one
	escaped := false
	for i, c := range line {
		switch {
		case quote == 0 && c == '#':
			return line[:i]
		case quote == 0 && (c == '"' || c == '\''):
			quote = c
		case escaped:
			escaped = false
		case quote == '"' && c == '\\': // strings in single quotes have no escapes
			escaped = true
		case c == quote:
			quote = 0
		}
	}
	return line
}

// assign parses value according to the type of the variable that field points to.
func assign(field any, value string) error {
	switch field := field.(type) {
	case *string:
		s, err := parseString(value)
		if err != nil {
			return err
		}
		*field = s
	case *time.Duration:
		s, err := parseString(value)
		if err != nil {
			return err
		}
		d, err := time.ParseDuration(s)
		if err != nil {
			return fmt.Errorf("%s is not a duration such as \"5m\"", value)
		}
		*field = d
	case *int:
		n, err := parseInteger(value, math.MinInt, math.MaxInt)
		if err != nil {
			return err
		}
		*field = int(n)
	case *[]uint16:
		numbers, err := parseArray(value)
		if err != nil {
			return err
		}
		*field = numbers
	default:
		return fmt.Errorf("unsupported type %T", field)
	}
	return nil
}

// parseString parses a string in double or single quotes. Escape sequences are
// only interpreted in double quotes, as TOML defines.
func parseString(value string) (string, error) {
	if inner, ok := strings.CutPrefix(value, "'"); ok {
		inner, ok = strings.CutSuffix(inner, "'")
		if ok && !strings.Contains(inner, "'") {
			return inner, nil
		}
	} else if strings.HasPrefix(value, `"`) {
		// Go accepts every escape sequence of TOML 1.0, and a few more.
		if s, err := strconv.Unquote(value); err == nil {
			return s, nil
		}
	}
	return "", fmt.Errorf("%s is not a string in quotes", value)
}

func parseInteger(value string, low, high int64) (int64, error) {
	// TOML allows underscores between digits.
	n, err := strconv.ParseInt(strings.ReplaceAll(value, "_", ""), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s is not an integer", value)
	}
	if n < low || n > high {
		return 0, fmt.Errorf("%d is not in the range from %d to %d", n, low, high)
	}
	return n, nil
}

func parseArray(value string) ([]uint16, error) {
	inner, ok := strings.CutPrefix(value, "[")
	if ok {
		inner, ok = strings.CutSuffix(inner, "]")
	}
	if !ok {
		return nil, fmt.Errorf("%s is not an array such as [1, 2]", value)
	}
	numbers := []uint16{}
	// TOML allows a comma after the last element.
	inner = strings.TrimSuffix(strings.TrimSpace(inner), ",")
	if inner == "" {
		return numbers, nil
	}
	for element := range strings.SplitSeq(inner, ",") {
		n, err := parseInteger(strings.TrimSpace(element), 0, math.MaxUint16)
		if err != nil {
			return nil, err
		}
		numbers = append(numbers, uint16(n))
	}
	return numbers, nil
}
