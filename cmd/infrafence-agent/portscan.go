package main

import (
	"log"
	"maps"
	"net"
	"sync/atomic"
	"time"

	"github.com/infrafence/infrafence-agent/internal/api"
	"github.com/infrafence/infrafence-agent/internal/firewall"
	"github.com/infrafence/infrafence-agent/internal/scanwatch"
)

// portScanBan: the dashboard asked to ban detected port scanners (off by
// default — monitoring services and search engines like Shodan scan too).
var portScanBan atomic.Bool

// portScanWatcher detects port scans from incoming connection attempts
// (internal/scanwatch); started by the first sync unless the dashboard
// turned it off.
var portScanWatcher = scanwatch.New(portScanSkip, onPortScan)

// portScanSkip: never report reserved/own/protected or whitelisted
// addresses.
func portScanSkip(ip net.IP) bool {
	if firewall.IsSafeIP(ip) {
		return true
	}
	intelState.Lock()
	wl := intelState.whitelist
	intelState.Unlock()
	for _, w := range wl {
		if w == ip.String() {
			return true
		}
		if _, n, err := net.ParseCIDR(w); err == nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

func onPortScan(s scanwatch.Scan) {
	client := currentAPIClient.Load()
	if client == nil {
		return
	}
	if s.Scope == "network" {
		log.Printf("[portscan] network %s: %d addresses tried %d ports in %s (%v)", s.Network, s.Addresses, s.Ports, scanwatch.Window, s.Sample)
	} else {
		log.Printf("[portscan] %s tried %d ports in %s (%v)", s.IP, s.Ports, scanwatch.Window, s.Sample)
	}
	// Banning, when turned on, applies to single scanning addresses only: a
	// whole network would catch legitimate users of the same provider.
	ban := s.Scope == "address" && portScanBan.Load()
	if ban {
		intelState.Lock()
		ban = !intelState.monitorMode
		intelState.Unlock()
	}
	details, ban := portScanVerdict(s, ban)
	if ban {
		if spared := customerSpare(s.IP, "port_scan"); spared != nil {
			maps.Copy(details, spared)
			ban = false
		}
	}
	if err := client.ReportEvents([]api.EventRequest{{
		Type:       "port_scan",
		Severity:   "warning",
		SourceIP:   s.IP,
		Details:    details,
		OccurredAt: time.Now().UTC().Format(time.RFC3339),
	}}); err != nil {
		log.Printf("[portscan] failed to report: %v", err)
	}
	if ban {
		banAndReport(client, "portscan", s.IP, "port_scan", s.Ports)
	}
}

// portScanVerdict returns the event details of a scan, and whether it may
// be banned (ban: banning is on). Probes are single packets whose source can
// be forged: only an address that also completed connections is proven, and
// may be banned. The others are reported, marked so that the dashboard keeps
// them out of reputation, network bans and AutoMode.
func portScanVerdict(s scanwatch.Scan, ban bool) (map[string]string, bool) {
	details := s.Details()
	if !s.Verified() {
		details["unauthenticated_source"] = "true"
		if ban {
			details["action"], details["not_banned"] = "not_banned", "unverified_source"
			ban = false
		}
	}
	return details, ban
}
