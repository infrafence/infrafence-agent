package main

import (
	"testing"

	"github.com/infrafence/infrafence-agent/internal/scanwatch"
)

// Only a scanning address that completed connections may be banned; the
// others are reported as unverified sources.
func TestPortScanVerdict(t *testing.T) {
	unverified := scanwatch.Scan{Scope: "address", IP: "203.0.113.5", Ports: 20, HandshakePorts: 1}
	d, ban := portScanVerdict(unverified, true)
	if ban || d["not_banned"] != "unverified_source" || d["unauthenticated_source"] != "true" {
		t.Errorf("unverified, ban on: %v %v", ban, d)
	}
	d, ban = portScanVerdict(unverified, false)
	if ban || d["not_banned"] != "" || d["unauthenticated_source"] != "true" {
		t.Errorf("unverified, ban off: %v %v", ban, d)
	}
	verified := unverified
	verified.HandshakePorts = scanwatch.BanHandshakePorts
	d, ban = portScanVerdict(verified, true)
	if !ban || d["unauthenticated_source"] != "" || d["not_banned"] != "" {
		t.Errorf("verified: %v %v", ban, d)
	}
	network := scanwatch.Scan{Scope: "network", IP: "203.0.113.5", Network: "203.0.113.0/24", Ports: 40}
	if d, ban := portScanVerdict(network, false); ban || d["unauthenticated_source"] != "true" {
		t.Errorf("network: %v %v", ban, d)
	}
}
