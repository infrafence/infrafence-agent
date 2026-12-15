package modsecurity

import (
	"strings"
	"testing"
	"time"
)

// auditEntryText is a serial audit log entry with the given response status
// and section H.
func auditEntryText(ip, status, h string) string {
	return "--0a1b2c3d-A--\n[15/Dec/2026:13:00:41 +0100] 5FRCG6wjdFLWT5mPqzqpjvfZ " + ip + " 54656 192.0.2.10 443\n" +
		"--0a1b2c3d-B--\nGET /wp-json/wc/v3/products?per_page=100 HTTP/1.1\nhost: shop.example.com\nuser-agent: Deno/2.1.4\n\n" +
		"--0a1b2c3d-F--\nHTTP/1.1 " + status + "\n\n" +
		"--0a1b2c3d-H--\n" + h + "\n\n--0a1b2c3d-Z--\n"
}

const (
	// LiteSpeed with the Imunify360 rules: a rule that only tracks API logins.
	trackingRule = `Message: Detected 200 (phase 1). Test 'REQUEST_URI' against '@contains /wp-json/' is true. [file "/etc/apache2/conf.d/modsec_vendor_configs/imunify360-full-litespeed/008_i360_wordpress.conf"] [line "4148"] [id "77963523"] [msg "IM360 WAF: Track WP REST API Basic Auth (App-Password channel)||T:LITESPEED||"] [severity "NOTICE"]`
	// The same rule set denying a request.
	denyRule = `Message: Access denied with code 403 (phase 1). Test 'REQUEST_URI' against '@rx \.env' is true. [id "77045402"] [msg "IM360 WAF: Direct access to sensitive file or dotfile||MV:/.env||"] [severity "NOTICE"]`
	// Apache with the OWASP CRS, below the blocking threshold or DetectionOnly.
	crsWarning = `Message: Warning. detected SQLi using libinjection. [id "942100"] [msg "SQL Injection Attack Detected via libinjection"] [severity "CRITICAL"] [tag "attack-sqli"]`
)

func TestAuditEntryBlocked(t *testing.T) {
	for _, c := range []struct {
		name, status, h   string
		reported, blocked bool
	}{
		{"tracking rule, 200", "200 OK", trackingRule, false, false},
		{"tracking rule, the site answers 403", "403 Forbidden", trackingRule, false, false},
		{"tracking rule, the site answers 429", "429 Too Many Requests", trackingRule, false, false},
		{"critical rule without a kind of attack, 200", "200 OK", strings.Replace(trackingRule, "NOTICE", "CRITICAL", 1), false, false},
		{"denied with 403", "403 Forbidden", denyRule, true, true},
		{"denied with 429", "429 Too Many Requests", strings.Replace(denyRule, "code 403", "code 429", 1), true, true},
		{"denied with a redirection", "302 Found", strings.Replace(denyRule, "with code 403", "with redirection to https://example.com/ using status 302", 1), true, true},
		{"tracking and deny", "403 Forbidden", trackingRule + "\n" + denyRule, true, true},
		{"intercepted, message without a verb", "403 Forbidden", strings.Replace(trackingRule, "Detected 200 (phase 1). ", "", 1) + "\nAction: Intercepted (phase 2)", true, true},
		{"CRS match let through", "200 OK", crsWarning, true, false},
		{"CRS match, DetectionOnly", "200 OK", crsWarning + "\nEngine-Mode: \"DETECTION_ONLY\"", true, false},
		{"deny rule, DetectionOnly", "200 OK", denyRule + "\nEngine-Mode: \"DETECTION_ONLY\"", false, false},
		{"request data naming a denial", "200 OK", strings.Replace(trackingRule, "T:LITESPEED", "UA:Access denied with code 403 Action: Intercepted", 1), false, false},
	} {
		var got []AuditEntry
		w := &AuditLogWatcher{onEvent: func(e AuditEntry) { got = append(got, e) }, recentIPs: map[string]time.Time{}}
		buf := auditEntryText("198.51.100.23", c.status, c.h)
		w.processBuffer(&buf)
		if (len(got) == 1) != c.reported {
			t.Errorf("%s: %d events, want reported=%t", c.name, len(got), c.reported)
			continue
		}
		if c.reported && got[0].Blocked() != c.blocked {
			t.Errorf("%s: Blocked() = %t", c.name, got[0].Blocked())
		}
	}
}

// Requests let through never use up the rate limit of the blocks.
func TestPassedEntriesDoNotHideBlocks(t *testing.T) {
	var got []AuditEntry
	w := &AuditLogWatcher{onEvent: func(e AuditEntry) { got = append(got, e) }, recentIPs: map[string]time.Time{}, rateLimit: 10 * time.Second}
	for _, h := range []string{trackingRule, crsWarning, crsWarning, denyRule, denyRule} {
		buf := auditEntryText("198.51.100.23", "200 OK", h)
		w.processBuffer(&buf)
	}
	if len(got) != 2 || got[0].Blocked() || !got[1].Blocked() {
		t.Fatalf("got %d events, want one let through and one block", len(got))
	}
}
