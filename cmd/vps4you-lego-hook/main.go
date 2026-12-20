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
	"os"
	"strings"

	vps4you "github.com/vps4you/lego-provider-vps4you"
)

func main() {
	rawEnv := strings.ToLower(strings.TrimSpace(os.Getenv("VPS4YOU_HOOK_RAW")))
	rawFlag := flag.Bool("raw", rawEnv == "1" || rawEnv == "true" || rawEnv == "yes", "Interpret args as <domain> <token> <keyAuth> (lego EXEC_MODE=RAW)")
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

	switch action {
	case "present":
		if *rawFlag {
			if len(args) < 4 {
				fmt.Fprintf(os.Stderr, "usage: %s -raw present <domain> <token> <keyAuth>\n", os.Args[0])
				os.Exit(2)
			}
			err = provider.Present(args[1], args[2], args[3])
		} else {
			if len(args) < 3 {
				fmt.Fprintf(os.Stderr, "usage: %s present <fqdn> <value>\n", os.Args[0])
				os.Exit(2)
			}
			err = provider.PresentRecord(args[1], args[2])
		}
	case "cleanup":
		if *rawFlag {
			if len(args) < 4 {
				fmt.Fprintf(os.Stderr, "usage: %s -raw cleanup <domain> <token> <keyAuth>\n", os.Args[0])
				os.Exit(2)
			}
			err = provider.CleanUp(args[1], args[2], args[3])
		} else {
			if len(args) < 3 {
				fmt.Fprintf(os.Stderr, "usage: %s cleanup <fqdn> <value>\n", os.Args[0])
				os.Exit(2)
			}
			err = provider.CleanUpRecord(args[1], args[2])
		}
	default:
		fmt.Fprintf(os.Stderr, "vps4you-lego-hook: unknown action %q (expected present, cleanup, or timeout)\n", action)
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "vps4you-lego-hook: %s failed: %v\n", action, err)
		os.Exit(1)
	}
}
