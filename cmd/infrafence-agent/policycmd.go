package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/infrafence/infrafence-agent/internal/config"
)

const policyUsage = `Usage:
  infrafence-agent policy check          check the standalone policy in the config file
  infrafence-agent policy check <file>   check a policy object in <file> (before putting it in the config)`

// maxPolicyFile bounds a policy file read.
const maxPolicyFile = 4 << 20

func cmdPolicy(args []string) {
	if len(args) == 0 || args[0] != "check" {
		fmt.Fprintln(os.Stderr, policyUsage)
		os.Exit(2)
	}
	if err := policyCheckCmd(args[1:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "infrafence-agent policy check: %v\n", err)
		os.Exit(1)
	}
}

// policyCheckCmd checks a standalone policy as the agent's local sync
// would (parseStandalonePolicy) and changes nothing.
func policyCheckCmd(args []string, out io.Writer) error {
	var raw json.RawMessage
	var from string
	switch len(args) {
	case 0:
		from = config.Path()
		cfg, err := config.LoadAny()
		if err != nil {
			return fmt.Errorf("%s: %w", from, err)
		}
		if cfg == nil {
			return fmt.Errorf("%s is missing", from)
		}
		if !cfg.Standalone {
			return fmt.Errorf("%s is not a standalone config (\"standalone\": true): the dashboard gives the settings", from)
		}
		raw = cfg.Policy
	case 1:
		from = args[0]
		f, err := os.Open(from)
		if err != nil {
			return err
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, maxPolicyFile+1))
		if err != nil {
			return err
		}
		if len(data) > maxPolicyFile {
			return fmt.Errorf("%s is larger than %d bytes", from, maxPolicyFile)
		}
		if !json.Valid(data) {
			return errors.New(from + " is not valid JSON")
		}
		raw = data
	default:
		return errors.New(policyUsage)
	}
	p, err := parseStandalonePolicy(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", from, err)
	}
	mode := p.Mode
	if mode == "" {
		mode = "protect"
	}
	fmt.Fprintf(out, "Policy in %s: OK (mode %s, %d allowed, %d blocked, %d countries)\n", from, mode, len(p.Allowlist), len(p.Blocklist), len(p.BlockedCountries))
	return nil
}
