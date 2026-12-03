package main

import (
	"fmt"
	"log"
	"net/url"
	"os"
	"strings"

	"github.com/infrafence/infrafence-agent/internal/syspath"
)

// hardenProcessEnv runs first thing in "start". The agent (root) runs some
// commands by name (systemctl, ss, nginx, docker...), which resolve
// through PATH, and its children inherit its environment:
//
//   - PATH keeps only absolute directories that root alone can change
//     (syspath.SafePATH), with the system's standard ones: a "." or a
//     writable directory in the PATH it was started with (by hand, from a
//     user's shell) can't run a planted program as root;
//   - DOCKER_HOST is kept only when it names a Unix socket root owns in
//     directories only root can change (syspath.Socket), as the agent's
//     own Docker API client requires: the Docker CLI the agent runs must
//     not talk to another daemon than the one it reads.
func hardenProcessEnv() {
	safe, dropped := syspath.SafePATH(os.Getenv("PATH"))
	if safe != os.Getenv("PATH") {
		_ = os.Setenv("PATH", safe)
	}
	if len(dropped) > 0 {
		log.Printf("[agent] left out of PATH (relative, or a directory others than root can change): %q", dropped)
	}
	if h := os.Getenv("DOCKER_HOST"); h != "" {
		p, unix := strings.CutPrefix(h, "unix://")
		if !unix || syspath.Socket(p) != nil {
			_ = os.Unsetenv("DOCKER_HOST")
			log.Printf("[agent] DOCKER_HOST=%q ignored: only a Unix socket owned by root, in directories only root can change, is used", h)
		}
	}
}

// checkAuthEndpoint refuses a websocket auth endpoint (it receives the
// agent's token as a bearer token) that is not on the dashboard's own host,
// or is plain http while the dashboard is https: the endpoint comes from the
// dashboard's replies, and the token must never go anywhere else.
func checkAuthEndpoint(serverURL, endpoint string) error {
	s, err := url.Parse(serverURL)
	if err != nil || s.Host == "" {
		return fmt.Errorf("server URL %q", serverURL)
	}
	e, err := url.Parse(endpoint)
	if err != nil || e.Host == "" {
		return fmt.Errorf("auth endpoint %q is not a URL", endpoint)
	}
	if !strings.EqualFold(e.Hostname(), s.Hostname()) {
		return fmt.Errorf("auth endpoint %s is not on the dashboard's host %s", e.Host, s.Host)
	}
	if e.Scheme != "https" && (e.Scheme != "http" || s.Scheme != "http") {
		return fmt.Errorf("auth endpoint %s: https required", endpoint)
	}
	return nil
}
