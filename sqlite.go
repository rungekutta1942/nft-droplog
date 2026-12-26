package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"
)

// sqliteProgram is the command-line shell of SQLite. A package can set it to an
// absolute path through the linker.
var sqliteProgram = "sqlite3"

// runSQLite runs the statements that script writes on the database at path, and
// returns the output. If a query of another process has locked the database, it
// waits for up to lockWait. It stops at the first error. If the statements end within a
// transaction, SQLite rolls the transaction back.
func runSQLite(path string, lockWait time.Duration, script func(w io.Writer)) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, sqliteProgram,
		"-batch", "-bail",
		"-safe",              // no statement can run a program or open another file
		"-init", "/dev/null", // ignore ~/.sqliterc
		"-cmd", fmt.Sprintf(".timeout %d", lockWait.Milliseconds()),
		path)
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return "", err
	}
	if err := cmd.Start(); err != nil {
		return "", err
	}

	// The writer keeps its first error, and Flush returns it.
	w := bufio.NewWriter(stdin)
	script(w)
	writeErr := w.Flush()
	stdin.Close()
	if err := cmd.Wait(); err != nil {
		// The message explains the failure better than a broken pipe does.
		return "", fmt.Errorf("sqlite3: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	if writeErr != nil {
		return "", fmt.Errorf("write to sqlite3: %w", writeErr)
	}
	return strings.TrimSpace(stdout.String()), nil
}

// sqlText returns a string as an SQL literal. A NUL character would end the
// statement.
func sqlText(s string) string {
	return "'" + sqlEscapes.Replace(s) + "'"
}

var sqlEscapes = strings.NewReplacer("'", "''", "\x00", "")
