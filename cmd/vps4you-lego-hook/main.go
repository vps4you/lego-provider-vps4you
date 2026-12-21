// Command vps4you-lego-hook is a standalone ACME DNS-01 hook compatible with
// go-acme/lego's "exec" DNS provider mode.
//
// Default mode (lego default EXEC_MODE):
//
//	vps4you-lego-hook present <fqdn> <txt-value>
//	vps4you-lego-hook cleanup <fqdn> <txt-value>
//	vps4you-lego-hook timeout
//
// Raw keyAuth mode (EXEC_MODE=RAW with VPS4YOU_HOOK_RAW=1 or -raw):
//
//	vps4you-lego-hook -raw present <domain> <token> <keyAuth>
//	vps4you-lego-hook -raw cleanup <domain> <token> <keyAuth>
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	vps4you "github.com/vps4you/lego-provider-vps4you"
)

type hookProvider interface {
	Present(domain, token, keyAuth string) error
	CleanUp(domain, token, keyAuth string) error
	PresentRecord(fqdn, value string) error
	CleanUpRecord(fqdn, value string) error
}

func isRawModeEnv() bool {
	rawEnv := strings.ToLower(strings.TrimSpace(os.Getenv("VPS4YOU_HOOK_RAW")))
	if rawEnv == "1" || rawEnv == "true" || rawEnv == "yes" {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(os.Getenv("EXEC_MODE")), "RAW")
}

func executeHook(prog string, args []string, raw bool, provider hookProvider, stderr io.Writer) int {
	if len(args) < 1 {
		fmt.Fprintf(stderr, "usage: %s [-raw] <present|cleanup|timeout> ...\n", prog)
		return 2
	}

	action := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]
	if len(rest) > 0 && rest[0] == "--" {
		rest = rest[1:]
	}

	var err error
	switch action {
	case "present":
		if raw {
			if len(rest) < 3 {
				fmt.Fprintf(stderr, "usage: %s -raw present <domain> <token> <keyAuth>\n", prog)
				return 2
			}
			err = provider.Present(rest[0], rest[1], rest[2])
		} else {
			if len(rest) < 2 {
				fmt.Fprintf(stderr, "usage: %s present <fqdn> <value>\n", prog)
				return 2
			}
			err = provider.PresentRecord(rest[0], rest[1])
		}
	case "cleanup":
		if raw {
			if len(rest) < 3 {
				fmt.Fprintf(stderr, "usage: %s -raw cleanup <domain> <token> <keyAuth>\n", prog)
				return 2
			}
			err = provider.CleanUp(rest[0], rest[1], rest[2])
		} else {
			if len(rest) < 2 {
				fmt.Fprintf(stderr, "usage: %s cleanup <fqdn> <value>\n", prog)
				return 2
			}
			err = provider.CleanUpRecord(rest[0], rest[1])
		}
	default:
		fmt.Fprintf(stderr, "vps4you-lego-hook: unknown action %q (expected present, cleanup, or timeout)\n", action)
		return 2
	}

	if err != nil {
		fmt.Fprintf(stderr, "vps4you-lego-hook: %s failed: %v\n", action, err)
		return 1
	}
	return 0
}

func main() {
	rawFlag := flag.Bool("raw", isRawModeEnv(), "Interpret args as <domain> <token> <keyAuth> (lego EXEC_MODE=RAW)")
	flag.Parse()

	args := flag.Args()
	if len(args) < 1 {
		fmt.Fprintf(os.Stderr, "usage: %s [-raw] <present|cleanup|timeout> ...\n", os.Args[0])
		os.Exit(2)
	}

	action := strings.ToLower(strings.TrimSpace(args[0]))

	if action == "timeout" {
		cfg := vps4you.NewDefaultConfig()
		timeoutSecs := int(cfg.PropagationTimeout.Seconds())
		if timeoutSecs < 1 {
			timeoutSecs = 1
		}
		intervalSecs := int(cfg.PollingInterval.Seconds())
		if intervalSecs < 1 {
			intervalSecs = 1
		}
		out := map[string]int{
			"timeout":  timeoutSecs,
			"interval": intervalSecs,
		}
		if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
			fmt.Fprintf(os.Stderr, "vps4you-lego-hook: encode timeout: %v\n", err)
			os.Exit(1)
		}
		return
	}

	provider, err := vps4you.NewDNSProvider()
	if err != nil {
		fmt.Fprintf(os.Stderr, "vps4you-lego-hook: init error: %v\n", err)
		os.Exit(1)
	}

	if code := executeHook(os.Args[0], args, *rawFlag, provider, os.Stderr); code != 0 {
		os.Exit(code)
	}
}
