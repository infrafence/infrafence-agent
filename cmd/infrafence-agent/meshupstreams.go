package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/infrafence/infrafence-agent/internal/monitor"
	"github.com/infrafence/infrafence-agent/internal/netstate"
)

// Servers this host depends on are never banned on a mesh peer's word
// (mesh.go): its DNS resolvers (resolv.conf), its NTP servers (chrony, ntpd,
// systemd-timesyncd), its default gateways, and the remote ends of the TCP
// connections it opened itself (databases, APIs, mirrors). A peer saw an
// attack from the address; this server may depend on it. Its own detections
// are not affected.

const (
	meshUpstreamsEvery = 5 * time.Minute
	meshOutboundEvery  = 30 * time.Second
	maxMeshNTPNames    = 16
)

// Replaced in tests.
var (
	meshNTPFiles = []string{"/etc/chrony.conf", "/etc/chrony/chrony.conf", "/etc/ntp.conf", "/etc/ntpsec/ntp.conf",
		"/etc/openntpd/ntpd.conf", "/etc/systemd/timesyncd.conf"}
	meshNTPDirs    = []string{"/etc/chrony.d", "/etc/chrony/conf.d", "/etc/chrony/sources.d", "/etc/systemd/timesyncd.conf.d"}
	meshRouteFiles = [2]string{"/proc/net/route", "/proc/net/ipv6_route"}
	meshResolvers  = monitor.ConfiguredResolvers
	meshLookupHost = net.DefaultResolver.LookupHost
	meshSockets    = netstate.Sockets
)

var meshUpstreams struct {
	sync.Mutex
	static map[string]string // address -> why
	outAt  time.Time
	out    map[string]bool
}

// refreshMeshUpstreams loads the resolvers, NTP servers and gateways now
// and every meshUpstreamsEvery until done.
func refreshMeshUpstreams(done <-chan struct{}) {
	t := time.NewTicker(meshUpstreamsEvery)
	defer t.Stop()
	for {
		m := loadMeshUpstreams()
		meshUpstreams.Lock()
		meshUpstreams.static = m
		meshUpstreams.Unlock()
		select {
		case <-done:
			return
		case <-t.C:
		}
	}
}

func loadMeshUpstreams() map[string]string {
	m := map[string]string{}
	add := func(s, why string) {
		if p := net.ParseIP(strings.TrimSpace(s)); p != nil {
			if _, ok := m[p.String()]; !ok {
				m[p.String()] = why
			}
		}
	}
	for ip := range meshResolvers() {
		add(ip, "dns_resolver")
	}
	names := 0
	for _, h := range meshNTPServers() {
		if net.ParseIP(h) != nil {
			add(h, "ntp_server")
			continue
		}
		if names++; names > maxMeshNTPNames {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		addrs, err := meshLookupHost(ctx, h)
		cancel()
		if err == nil {
			for _, a := range addrs {
				add(a, "ntp_server")
			}
		}
	}
	for _, gw := range meshGateways() {
		add(gw, "gateway")
	}
	return m
}

// meshNTPServers: the server, pool and peer names of chrony and ntpd, and
// NTP= / FallbackNTP= of systemd-timesyncd.
func meshNTPServers() []string {
	files := append([]string{}, meshNTPFiles...)
	for _, d := range meshNTPDirs {
		matches, _ := filepath.Glob(filepath.Join(d, "*"))
		files = append(files, matches...)
	}
	var out []string
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil || len(data) > 1<<20 {
			continue
		}
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if k, v, ok := strings.Cut(line, "="); ok && (strings.TrimSpace(k) == "NTP" || strings.TrimSpace(k) == "FallbackNTP") {
				out = append(out, strings.Fields(v)...)
				continue
			}
			fs := strings.Fields(line)
			if len(fs) >= 2 && (fs[0] == "server" || fs[0] == "pool" || fs[0] == "peer" || fs[0] == "servers") {
				out = append(out, fs[1])
			}
		}
	}
	return out
}

// meshGateways: the next hops of the default routes (IPv4 and IPv6).
func meshGateways() []string {
	var out []string
	if data, err := os.ReadFile(meshRouteFiles[0]); err == nil {
		for _, line := range strings.Split(string(data), "\n")[1:] {
			f := strings.Fields(line)
			if len(f) < 3 || f[1] != "00000000" || f[2] == "00000000" {
				continue
			}
			if b, err := hex.DecodeString(f[2]); err == nil && len(b) == 4 {
				out = append(out, net.IPv4(b[3], b[2], b[1], b[0]).String())
			}
		}
	}
	if data, err := os.ReadFile(meshRouteFiles[1]); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) < 5 || f[1] != "00" || strings.Trim(f[0], "0") != "" || strings.Trim(f[4], "0") == "" {
				continue
			}
			if b, err := hex.DecodeString(f[4]); err == nil && len(b) == 16 {
				out = append(out, net.IP(b).String())
			}
		}
	}
	return out
}

// meshOutbound: the remote addresses of the TCP connections this host
// opened (established, from a local port nothing listens on).
func meshOutbound() map[string]bool {
	socks := meshSockets()
	listening := map[int]bool{}
	for _, s := range socks {
		if s.State == 0x0A {
			listening[s.LocalPort] = true
		}
	}
	out := map[string]bool{}
	for _, s := range socks {
		if s.State == 0x01 && !listening[s.LocalPort] && s.RemoteIP != nil {
			out[s.RemoteIP.String()] = true
		}
	}
	return out
}

// meshUpstream is why p must not be banned on a peer's word ("": no
// reason).
func meshUpstream(p net.IP) string {
	k := p.String()
	meshUpstreams.Lock()
	defer meshUpstreams.Unlock()
	if why := meshUpstreams.static[k]; why != "" {
		return why
	}
	if time.Since(meshUpstreams.outAt) > meshOutboundEvery {
		meshUpstreams.out, meshUpstreams.outAt = meshOutbound(), time.Now()
	}
	if meshUpstreams.out[k] {
		return "upstream"
	}
	return ""
}
