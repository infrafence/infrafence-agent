package watcher

import (
	"strings"
	"testing"

	"github.com/infrafence/infrafence-agent/internal/uapattern"
)

func TestBotLiteralIndex(t *testing.T) {
	w := &WebWatcher{}
	w.UpdateBotFingerprints([]BotFingerprintInput{
		{Slug: "googlebot", Pattern: `Googlebot\/`, IsRegex: true},
		{Slug: "wget", Pattern: `[wW]get`, IsRegex: true},
		{Slug: "amazonbot", Pattern: "Amazonbot"},
	})
	for _, b := range w.botFingerprints {
		want := map[string]string{"googlebot": "googlebot/", "wget": "", "amazonbot": "amazonbot"}[b.Slug]
		if b.lit != want {
			t.Errorf("%s: literal prefix %q, want %q", b.Slug, b.lit, want)
		}
	}
}

func TestBotEventCooldown(t *testing.T) {
	w := &WebWatcher{}
	if !w.botEventDue("203.0.113.1", "googlebot") {
		t.Error("first event should be due")
	}
	if w.botEventDue("203.0.113.1", "googlebot") {
		t.Error("second event within the hour should be suppressed")
	}
	if !w.botEventDue("203.0.113.2", "googlebot") || !w.botEventDue("203.0.113.1", "bingbot") {
		t.Error("other IPs and other bots are independent")
	}
}

// No pattern loaded, from the dashboard or the public lists, may match an
// ordinary browser: in a blocked category it would ban every visitor.
func TestBotFingerprintsNeverMatchBrowsers(t *testing.T) {
	w := &WebWatcher{}
	w.UpdateBotFingerprints([]BotFingerprintInput{
		{Slug: "mozilla", Pattern: "Mozilla", Category: "ai-crawler", Action: "block"},
		{Slug: "mozilla", Pattern: `^Mozilla\/5\.0`, IsRegex: true, Action: "block"},
		{Slug: "any", Pattern: `.*`, IsRegex: true, Action: "block"},
		{Slug: "chrome", Pattern: `Chrome\/\d+`, IsRegex: true, Action: "block"},
		{Slug: "mobile", Pattern: "Mobile/15E148", Action: "block"},
		{Slug: "gptbot", Pattern: "GPTBot", IsRegex: true, Action: "block"},
		{Slug: "amazonbot", Pattern: "Amazonbot", Action: "block"},
	})
	if len(w.botFingerprints) != 2 {
		t.Fatalf("%d fingerprints kept, want 2 (GPTBot, Amazonbot)", len(w.botFingerprints))
	}
	for _, b := range w.botFingerprints {
		for _, ua := range uapattern.Browsers {
			if (b.Re != nil && b.Re.MatchString(ua)) || (b.Re == nil && strings.Contains(strings.ToLower(ua), b.lit)) {
				t.Errorf("%s matches %q", b.Slug, ua)
			}
		}
	}
}
