package watcher

import (
	"net"
	"strings"
	"testing"
	"time"
)

// The closing quote of the request as the line's last byte used to slice
// past the end of the line: a panic in the tail goroutine, which stopped
// the agent.
func TestParseAccessLogQuoteAtEnd(t *testing.T) {
	for _, line := range []string{
		`1.2.3.4 "GET /"`,
		`1.2.3.4 "GET /" `,
		`1.2.3.4 - - [02/Dec/2026:10:00:00 +0000] "GET /"`,
		`example.com:443 1.2.3.4 - - [x] "GET /"`,
		`1.2.3.4 "GET / HTTP/1.1"`,
		`1.2.3.4 "GET /" x`,
	} {
		e, ok := parseAccessLog(line)
		if !ok || e.ip != "1.2.3.4" || e.uri != "/" {
			t.Errorf("%q: %+v %v", line, e, ok)
		}
	}
	e, _ := parseAccessLog(`1.2.3.4 - - [x] "GET / HTTP/1.1" 404 1234 "-" "UA"`)
	if e.status != 404 || e.bodySize != 1234 || e.userAgent != "UA" {
		t.Errorf("combined line: %+v", e)
	}
}

// A run of digits after the request is parsed in linear time.
func TestParseAccessLogLongNumbers(t *testing.T) {
	line := `1.2.3.4 - - [x] "GET / HTTP/1.1" ` + strings.Repeat("9", 1<<20) + " " + strings.Repeat("7", 1<<20)
	start := time.Now()
	parseAccessLog(line)
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("took %s", d)
	}
}

func TestRecoverLine(t *testing.T) {
	func() {
		defer recoverLine("test.log")
		panic("boom")
	}()
	// A panicking processLine leaves the mutex unlocked.
	w := NewWebWatcher(nil, nil, func(string, string, int) {}, func(string, string, string, map[string]string) {})
	w.sources = nil // setSourcesLocked would create it; a nil map read is fine, a write panics
	func() {
		defer recoverLine("test.log")
		w.mu.Lock()
		defer w.mu.Unlock()
		var m map[string]int
		m["x"] = 1
	}()
	if !w.mu.TryLock() {
		t.Fatal("mutex left locked")
	}
	w.mu.Unlock()
}

func fuzzSeeds(f *testing.F) {
	for _, s := range []string{
		`1.2.3.4 "GET /"`,
		`1.2.3.4 - - [02/Dec/2026:10:00:00 +0000] "GET /x HTTP/1.1" 200 12 "-" "Mozilla/5.0"`,
		`example.com:80 1.2.3.4 - - [x] "GET / HTTP/1.1" 200 1 "r" "u"`,
		`1.2.3.4 - - [x] example.com "GET / HTTP/1.1" 200 1 "r" "u"`,
		`::ffff:1.2.3.4 - - [x] "GET /a\"b HTTP/1.1" 200 1 "\"" "\""`,
		"1.2.3.4 \x00\r\"\"\"",
		`1.2.3.4 - - [x] "GET / HTTP/1.1" ` + strings.Repeat("9", 1000),
		`{"ClientHost":"1.2.3.4","RequestPath":"/","DownstreamStatus":200}`,
		`{"logger":"http.log.access","request":{"remote_ip":"1.2.3.4","uri":"/"},"status":200}`,
		`haproxy[1]: 1.2.3.4:5 [02/Dec/2026:10:00:00.000] fe be/s 0/0/0/0/0 200 1 - - ---- 1/1/0/0/0 0/0 "GET / HTTP/1.1"`,
		`1.2.3.4 - - [02/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "-" 1 "router@docker" "http://x" 1ms`,
	} {
		f.Add(s)
	}
}

// checkEntry: a parsed address is either one the line carries or a
// canonical one.
func checkEntry(t *testing.T, line string, e accessLogEntry) {
	if e.ip != "" && !strings.Contains(line, e.ip) && net.ParseIP(e.ip) == nil {
		t.Fatalf("%q: address %q is neither in the line nor canonical", line, e.ip)
	}
}

func FuzzParseAccessLog(f *testing.F) {
	fuzzSeeds(f)
	f.Fuzz(func(t *testing.T, line string) {
		e, ok := parseAccessLog(line)
		if ok {
			if e.ip == "" || e.uri == "" {
				t.Fatalf("%q: ok without an address or a URI: %+v", line, e)
			}
			if !strings.HasPrefix(line, e.ip) && !strings.Contains(line, " "+e.ip+" ") {
				t.Fatalf("%q: address %q is not a field of the line", line, e.ip)
			}
		}
	})
}

func FuzzParseLine(f *testing.F) {
	fuzzSeeds(f)
	f.Fuzz(func(t *testing.T, line string) {
		for _, server := range []string{"", "nginx", "apache", "litespeed", "haproxy", "traefik", "caddy"} {
			e, _ := parseLine(line, server)
			checkEntry(t, line, e)
		}
	})
}
