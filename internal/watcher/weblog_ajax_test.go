package watcher

import (
	"fmt"
	"testing"
)

func ajaxLine(ip, uri string, status int, referer, ua string) string {
	return fmt.Sprintf(`%s - - [15/Dec/2026:10:00:00 +0100] "POST %s HTTP/1.1" %d 20 "%s" "%s"`, ip, uri, status, referer, ua)
}

// Shoppers on a checkout page, editors and the site's own jobs post to
// admin-ajax.php all the time: none of it is a brute force.
func TestAdminAjaxVisitorsNotCounted(t *testing.T) {
	const ajax = "/wp-admin/admin-ajax.php"
	for name, c := range map[string]struct {
		uri, referer, ua string
		status           int
		scored           bool
	}{
		"checkout":            {ajax, "https://shop.example.com/checkout/", chromeUA, 200, false},
		"editor":              {ajax, "https://shop.example.com/wp-admin/post.php?post=1&action=edit", chromeUA, 200, false},
		"background job":      {ajax + "?action=as_async_request_queue_runner&nonce=1", "-", "WordPress/7.2; https://shop.example.com", 200, false},
		"job, client gone":    {ajax + "?action=as_async_request_queue_runner&nonce=1", "-", "WordPress/7.2; https://shop.example.com", 499, false},
		"checkout, old nonce": {ajax, "https://shop.example.com/checkout/", chromeUA, 403, false},
		"unknown actions":     {ajax, "-", chromeUA, 400, true},
		"wrong nonces":        {ajax, "-", chromeUA, 403, true},
		"not logged in":       {ajax, "-", chromeUA, 401, true},
	} {
		t.Run(name, func(t *testing.T) {
			r := &recorder{}
			src := LogPathInfo{Path: "/var/log/nginx/access.log", Server: "nginx"}
			w := r.watcher(src)
			const ip = "198.51.100.60"
			for range 3 * ruleWPAjax.threshold {
				w.processLine(src.Path, ajaxLine(ip, c.uri, c.status, c.referer, c.ua))
			}
			events, bans := r.settle()
			s, _ := w.scorer.GetScore(ip)
			if (s > 0) != c.scored {
				t.Errorf("score %d, scored want %v (events %v)", s, c.scored, eventTypes(events, ip))
			}
			if !c.scored && len(bans) != 0 {
				t.Errorf("banned: %v", bans)
			}
		})
	}
}

// A log without the Referer cannot tell a visitor from a script.
func TestAdminAjaxFormatWithoutReferer(t *testing.T) {
	r := &recorder{}
	src := LogPathInfo{Path: "/var/log/nginx/access.log", Server: "nginx"}
	w := r.watcher(src)
	const ip = "198.51.100.61"
	for range 3 * ruleWPAjax.threshold {
		w.processLine(src.Path, ip+` - - [15/Dec/2026:10:00:00 +0100] "POST /wp-admin/admin-ajax.php HTTP/1.1" 403 20`)
	}
	_, bans := r.settle()
	if s, _ := w.scorer.GetScore(ip); s != 0 || len(bans) != 0 {
		t.Errorf("score %d, bans %v", s, bans)
	}
}
