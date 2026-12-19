// Package sharedexit knows the egress ranges that many unrelated people
// share at once: a VPN or privacy relay sends the traffic of all its users
// from a small pool of addresses, so one abuser's address is, minutes
// later, a real visitor's. Such an address is still banned when it attacks
// (it is not exempted), but an automatic ban of one is kept short and
// grows only a little when it comes back (Ladder), instead of the usual
// 24 hours, 7 days, 30 days.
package sharedexit

import (
	"net"
	"sync"
	"time"
)

// ranges are the shared egress networks, by service. Only networks used
// for egress alone: a range also used by servers (a CDN's edge, a cloud)
// does not belong here.
var ranges = []struct {
	service string
	cidrs   []string
}{
	// Cloudflare WARP (consumer VPN and Zero Trust egress): not in
	// Cloudflare's published edge list (www.cloudflare.com/ips).
	{"Cloudflare WARP", []string{"104.28.0.0/16", "2a09:bac0::/29"}},
}

var (
	netsOnce sync.Once
	nets     []struct {
		n       *net.IPNet
		service string
	}
)

// Service names the shared egress service ip belongs to, "" for none.
func Service(ip string) string {
	netsOnce.Do(func() {
		for _, r := range ranges {
			for _, c := range r.cidrs {
				if _, n, err := net.ParseCIDR(c); err == nil {
					nets = append(nets, struct {
						n       *net.IPNet
						service string
					}{n, r.service})
				}
			}
		}
	})
	p := net.ParseIP(ip)
	if p == nil {
		return ""
	}
	for _, e := range nets {
		if e.n.Contains(p) {
			return e.service
		}
	}
	return ""
}

// Steps are the durations of the successive automatic bans of one shared
// address: 1 hour, then 3, then 6 at most. An address not banned for
// Forget starts again at the first step.
var Steps = []time.Duration{time.Hour, 3 * time.Hour, 6 * time.Hour}

const (
	Forget = 48 * time.Hour
	// maxTracked bounds the addresses a Ladder remembers; the oldest are
	// forgotten first.
	maxTracked = 10000
)

// Ladder gives the duration of each automatic ban of a shared address.
// Safe for concurrent use.
type Ladder struct {
	mu   sync.Mutex
	seen map[string]rung
}

type rung struct {
	n    int // bans so far
	last time.Time
}

// Next returns how long a ban of ip made at now lasts: the next step,
// never longer than want when want > 0 (a detection's own, shorter
// duration is kept). Nothing is recorded: Took does, once the ban is made.
func (l *Ladder) Next(ip string, now time.Time, want time.Duration) time.Duration {
	l.mu.Lock()
	r := l.seen[ip]
	l.mu.Unlock()
	n := r.n
	if now.Sub(r.last) >= Forget {
		n = 0
	}
	d := Steps[min(n, len(Steps)-1)]
	if want > 0 && want < d {
		return want
	}
	return d
}

// Took records a ban of ip made at now: the next one takes the next step.
func (l *Ladder) Took(ip string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen == nil {
		l.seen = map[string]rung{}
	}
	r, known := l.seen[ip]
	if now.Sub(r.last) >= Forget {
		r.n = 0
	}
	r.n++
	r.last = now
	if !known && len(l.seen) >= maxTracked {
		l.pruneLocked(now)
	}
	l.seen[ip] = r
}

// pruneLocked forgets what is past Forget and, if still full, the oldest
// address.
func (l *Ladder) pruneLocked(now time.Time) {
	oldest, at := "", now
	for ip, r := range l.seen {
		if now.Sub(r.last) >= Forget {
			delete(l.seen, ip)
		} else if r.last.Before(at) {
			oldest, at = ip, r.last
		}
	}
	if len(l.seen) >= maxTracked && oldest != "" {
		delete(l.seen, oldest)
	}
}
