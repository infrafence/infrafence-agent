package main

import (
	"log"
	"time"

	"github.com/infrafence/infrafence-agent/internal/sharedexit"
)

// sharedExits: the steps of the automatic bans of shared egress addresses
// (Cloudflare WARP...), on servers and appliances alike.
var sharedExits = &sharedexit.Ladder{}

// sharedExitBanFor caps the duration of an automatic ban of ip when it is
// an exit many unrelated users share (internal/sharedexit): want, or the
// usual duration when want is 0, becomes the ladder's step (1 h, 3 h, then
// 6 h). The address is still banned. The caller calls took once the ban is
// made (not for a ban that was not added: no step is taken for it).
// banned: whether ip is banned already. ok is false, and want returned,
// for any other address.
func sharedExitBanFor(source, ip, reason string, want time.Duration, now time.Time, banned func(string) bool) (d time.Duration, took func(), ok bool) {
	svc := sharedexit.Service(ip)
	if svc == "" || banned(ip) {
		return want, func() {}, false
	}
	d = sharedExits.Next(ip, now, want)
	log.Printf("[%s] %s is a %s exit shared by many users: banned for %s only (%s)", source, ip, svc, d, reason)
	return d, func() { sharedExits.Took(ip, now) }, true
}
