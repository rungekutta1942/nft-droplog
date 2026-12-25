// Command nft-droplog records the packets that an nftables ruleset logs to
// NFLOG. It counts them for Prometheus and stores them, grouped into flows, in
// one SQLite database for each day.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
)

// version is set by the linker when a package is built.
var version string

func init() {
	// Go records the version of a program that "go install" built.
	if info, ok := debug.ReadBuildInfo(); ok && version == "" {
		version = info.Main.Version
	}
}

const usage = `usage: nft-droplog <command> [flags]

commands:
  run      record packets (needs CAP_NET_ADMIN)
  check    validate the configuration file
  version  print the version

Run "nft-droplog <command> -h" for the flags of a command.
`

const (
	exitFailure = 1
	exitUsage   = 2
)

// logf writes to standard error, which systemd sends to the journal.
func logf(format string, args ...any) { fmt.Fprintf(os.Stderr, format+"\n", args...) }

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

// run executes the command in args and returns the exit status.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	name, args := args[0], args[1:]

	var command func(*Config) error
	switch name {
	case "run":
		command = func(c *Config) error { return runDaemon(ctx, c) }
	case "check":
		command = func(*Config) error { return nil }
	case "version":
		fmt.Fprintln(stdout, version)
		return 0
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", name, usage)
		return exitUsage
	}

	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "/etc/nft-droplog.toml", "configuration `file`")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return exitUsage
	}
	if flags.NArg() > 0 {
		fmt.Fprintf(stderr, "nft-droplog %s: unexpected argument %q\n", name, flags.Arg(0))
		return exitUsage
	}

	config, err := readConfig(*configPath)
	if err == nil {
		err = command(config)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nft-droplog %s: %v\n", name, err)
		return exitFailure
	}
	return 0
}
