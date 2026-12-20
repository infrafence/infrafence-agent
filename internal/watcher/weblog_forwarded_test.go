package watcher

import "testing"

// Traefik and Caddy JSON logs: the client is the TCP peer. The forwarded
// header a proxy trusted names the client only through a peer of a private
// network or Cloudflare, and then by its rightmost address (the one that
// peer added), never by the leftmost (the request's own).
func TestJSONClientIsThePeer(t *testing.T) {
	traefik := func(addr, host, xff string) string {
		l := `{"ClientAddr":"` + addr + `","ClientHost":"` + host + `","RequestHost":"a.example.com","RequestMethod":"GET","RequestPath":"/wp-login.php","DownstreamStatus":200`
		if xff != "" {
			l += `,"request_X-Forwarded-For":"` + xff + `"`
		}
		return l + `}`
	}
	caddy := func(remote, client, xff string) string {
		h := `"User-Agent":["curl/8"]`
		if xff != "" {
			h += `,"X-Forwarded-For":["` + xff + `"]`
		}
		return `{"logger":"http.log.access.log0","request":{"remote_ip":"` + remote + `","client_ip":"` + client + `","host":"a.example.com","method":"GET","uri":"/","headers":{` + h + `}},"status":200}`
	}
	for _, tc := range []struct{ name, line, server, want string }{
		{"traefik direct", traefik("203.0.113.5:4000", "203.0.113.5", ""), "traefik", "203.0.113.5"},
		{"traefik forged header, public peer", traefik("203.0.113.5:4000", "198.51.100.7", "198.51.100.7"), "traefik", "203.0.113.5"},
		{"traefik chain, public peer", traefik("203.0.113.5:4000", "198.51.100.7, 192.0.2.9", ""), "traefik", "203.0.113.5"},
		{"traefik behind a private balancer", traefik("10.0.0.2:4000", "198.51.100.7, 203.0.113.5", ""), "traefik", "203.0.113.5"},
		{"traefik behind cloudflare", traefik("172.70.1.2:4000", "198.51.100.7, 203.0.113.5", ""), "traefik", "203.0.113.5"},
		{"traefik without ClientAddr", `{"ClientHost":"198.51.100.7, 203.0.113.5","RequestPath":"/","DownstreamStatus":200}`, "traefik", "203.0.113.5"},
		{"caddy direct", caddy("203.0.113.5", "203.0.113.5", ""), "caddy", "203.0.113.5"},
		{"caddy forged header, public peer", caddy("203.0.113.5", "198.51.100.7", "198.51.100.7"), "caddy", "203.0.113.5"},
		{"caddy behind a private balancer, leftmost", caddy("10.0.0.2", "198.51.100.7", "198.51.100.7, 203.0.113.5"), "caddy", "203.0.113.5"},
		{"caddy behind a private balancer, other header", caddy("10.0.0.2", "203.0.113.5", ""), "caddy", "203.0.113.5"},
		{"caddy shared address space", caddy("100.64.3.4", "198.51.100.7", "198.51.100.7, 203.0.113.5"), "caddy", "203.0.113.5"},
		{"caddy 2.4 remote_addr", `{"logger":"http.log.access","request":{"remote_addr":"203.0.113.5:5000","method":"GET","uri":"/","headers":{"X-Forwarded-For":["198.51.100.7"]}},"status":200}`, "caddy", "203.0.113.5"},
	} {
		e, r := parseLine(tc.line, tc.server)
		if r != parseOK || e.ip != tc.want {
			t.Errorf("%s: ip %q (%v), want %q", tc.name, e.ip, r, tc.want)
		}
	}
	// A peer that is logged but is not an address does not hand the
	// choice to the header.
	if e, r := parseLine(traefik("fe80::1%eth0:4000", "203.0.113.5", ""), "traefik"); r == parseOK {
		t.Errorf("unparsable peer: %q", e.ip)
	}
	// A forged header through a public peer that is not a relay is not
	// enough for a request to be skipped or moved to another address.
	w := NewWebWatcher(nil, nil, nil, nil)
	w.SetSources([]LogPathInfo{{Path: "/var/log/traefik/access.log", Server: "traefik"}})
	e, _ := parseLine(traefik("203.0.113.5:4000", "garbage, 198.51.100.7", ""), "traefik")
	w.mu.Lock()
	ip, ok := w.clientIP("/var/log/traefik/access.log", "", &e)
	w.mu.Unlock()
	if !ok || ip != "203.0.113.5" {
		t.Errorf("clientIP: %q %v", ip, ok)
	}
}

func TestPrivateRelay(t *testing.T) {
	for ip, want := range map[string]bool{
		"10.1.2.3": true, "172.16.0.1": true, "192.168.1.1": true, "127.0.0.1": true,
		"100.64.0.1": true, "100.127.255.255": true, "fd00::1": true, "fe80::1": true, "::1": true,
		"100.128.0.1": false, "203.0.113.5": false, "2001:db8::1": false, "": false,
	} {
		if got := privateRelay(ip); got != want {
			t.Errorf("%s: %v, want %v", ip, got, want)
		}
	}
}
