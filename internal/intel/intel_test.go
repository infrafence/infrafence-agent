package intel

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/infrafence/infrafence-agent/internal/uapattern"
	"github.com/infrafence/infrafence-agent/internal/watcher"
)

func TestParseDROP(t *testing.T) {
	data := []byte(`{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}
{"cidr":"2a06:e480::/29","sblid":"SBL1","rir":"ripencc"}
{"cidr":"bad"}
{"type":"metadata","timestamp":1790329442,"records":2,"copyright":"(c) 2026 The Spamhaus Project SLU"}
`)
	got := ParseDROP(data, "drop")
	if len(got) != 2 || *got[0].CIDR != "1.10.16.0/20" || *got[1].CIDR != "2a06:e480::/29" || got[0].Source != "drop" {
		t.Fatalf("got %+v", got)
	}
}

func TestParseIPList(t *testing.T) {
	got := ParseIPList([]byte("# header\n203.0.113.5\n  198.51.100.0/24 # trailing\n\nnot-an-ip\n"), "et")
	if len(got) != 2 || got[0].IP == nil || *got[0].IP != "203.0.113.5" || got[1].CIDR == nil || *got[1].CIDR != "198.51.100.0/24" {
		t.Fatalf("got %+v", got)
	}
}

func TestParseCrawlerUserAgents(t *testing.T) {
	data := []byte(`[
 {"pattern":"Googlebot\\/","tags":["search-engine"]},
 {"pattern":"Slurp","tags":["search-engine"]},
 {"pattern":"facebookexternalhit","tags":["social-preview"]},
 {"pattern":"GPTBot","tags":["ai-crawler"]},
 {"pattern":"python-requests","tags":["http-library"]},
 {"pattern":"broken(","tags":["seo"]}
]`)
	got, err := ParseCrawlerUserAgents(data)
	if err != nil || len(got) != 5 {
		t.Fatalf("got %d entries, err %v", len(got), err)
	}
	want := []struct{ slug, category, action string }{
		{"googlebot", "search-engine", "allow"},
		{"yahoo-slurp", "search-engine", "allow"},
		{"facebookbot", "social-preview", "allow"},
		{"gptbot", "ai-crawler", "log"},
		{"python-requests", "http-library", "log"},
	}
	for i, w := range want {
		g := got[i]
		if g.Slug != w.slug || g.Category != w.category || g.Action != w.action || !g.IsRegex {
			t.Errorf("%d: got %+v want %+v", i, g, w)
		}
	}
}

func TestMergeBotsSkipsCoveredAICrawlers(t *testing.T) {
	crawlers, _ := ParseCrawlerUserAgents([]byte(`[{"pattern":"GPTBot","tags":["ai-crawler"]}]`))
	ai, err := ParseAIRobots([]byte(`{"GPTBot":{},"ClaudeBot":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	got := MergeBots(crawlers, ai)
	if len(got) != 2 {
		t.Fatalf("got %d, want 2 (GPTBot once, plus ClaudeBot): %+v", len(got), got)
	}
	if got[1].Name != "ClaudeBot" || got[1].IsRegex || got[1].Action != "log" {
		t.Errorf("added AI crawler: %+v", got[1])
	}
}

func TestSlugOf(t *testing.T) {
	// The dashboard derives the same slugs (src/lib/bot-catalog.ts); bot
	// settings are keyed by them.
	for pattern, want := range map[string]string{
		`Googlebot\/`:         "googlebot",
		`[cC]laude[bB]ot`:     "claudebot",
		`[Cc]urebot`:          "curebot",
		`[cC]ludo`:            "cludo",
		`CC Metadata Scaper`:  "cc",
		`S[eE][mM]rushBot`:    "semrushbot",
		`[wW]get`:             "wget",
		`[pP]ingdom`:          "pingdom",
		`^BW\/`:               "bw",
		`[0-9]{3}bot`:         "0-9",
		`Slurp`:               "yahoo-slurp",
		`facebookexternalhit`: "facebookbot",
	} {
		if got := slugOf(pattern); got != want {
			t.Errorf("slugOf(%q) = %q, want %q", pattern, got, want)
		}
	}
}

func TestParseRefusesBroadLists(t *testing.T) {
	for _, data := range []string{
		`[{"pattern":"Googlebot\\/","tags":["search-engine"]},{"pattern":"Mozilla","tags":["ai-crawler"]}]`,
		`[{"pattern":"AppleWebKit","tags":["ai-crawler"]}]`,
		`[{"pattern":".*","tags":["scanner"]}]`,
		`[{"pattern":"Chrome\\/[0-9]+","tags":["seo"]}]`,
	} {
		if _, err := ParseCrawlerUserAgents([]byte(data)); !errors.Is(err, uapattern.ErrBroad) {
			t.Errorf("%s: err %v, want ErrBroad", data, err)
		}
	}
	if _, err := ParseAIRobots([]byte(`{"GPTBot":{},"Mozilla":{}}`)); !errors.Is(err, uapattern.ErrBroad) {
		t.Errorf("ai.robots.txt with Mozilla: err %v, want ErrBroad", err)
	}
}

func TestParseDropsUnsafeEntries(t *testing.T) {
	got, err := ParseCrawlerUserAgents([]byte(`[
 {"pattern":"GPTBot","tags":["ai-crawler"]},
 {"pattern":"ds9","tags":["advertising"]},
 {"pattern":"` + strings.Repeat("x", 300) + `","tags":["seo"]}
]`))
	if err != nil || len(got) != 1 || got[0].Pattern != "GPTBot" {
		t.Fatalf("got %+v, err %v", got, err)
	}
	ai, err := ParseAIRobots([]byte(`{"Amazonbot":{},"Dot":{}," ":{}}`))
	if err != nil || len(ai) != 1 || ai[0].Name != "Amazonbot" {
		t.Fatalf("got %+v, err %v", ai, err)
	}
}

func botList(n int, category string) []watcher.BotFingerprintInput {
	out := make([]watcher.BotFingerprintInput, n)
	for i := range out {
		out[i] = watcher.BotFingerprintInput{Pattern: fmt.Sprintf("Bot%04d", i), Category: category, Action: "allow"}
	}
	return out
}

func TestCheckBotUpdate(t *testing.T) {
	prev := botList(1000, "crawler")
	if err := CheckBotUpdate(nil, prev); err != nil {
		t.Errorf("first list: %v", err)
	}
	if err := CheckBotUpdate(prev, botList(150, "crawler")); !errors.Is(err, ErrListRefused) {
		t.Errorf("a list of 150: %v", err)
	}
	next := append(botList(1000, "crawler"), botList(1100, "x")[1000:]...) // 100 added
	if err := CheckBotUpdate(prev, next); err != nil {
		t.Errorf("100 added: %v", err)
	}
	if err := CheckBotUpdate(prev, botList(1000, "ai-crawler")); !errors.Is(err, ErrListRefused) {
		t.Errorf("every entry recategorized: %v", err)
	}
	half := append(botList(700, "crawler"), botList(1000, "ai-crawler")[700:]...)
	if err := CheckBotUpdate(prev, half); !errors.Is(err, ErrListRefused) {
		t.Errorf("300 of 1000 recategorized: %v", err)
	}
}

func TestBotListKey(t *testing.T) {
	a, b := botList(300, "crawler"), botList(300, "seo")
	if BotListKey(a) != BotListKey(botList(300, "crawler")) || BotListKey(a) == BotListKey(b) {
		t.Error("BotListKey")
	}
	if err := CheckBotUpdate(a, b); !errors.Is(err, ErrBotChange) {
		t.Errorf("a full recategorization: %v, want ErrBotChange", err)
	}
	if err := CheckBotUpdate(a, botList(100, "crawler")); errors.Is(err, ErrBotChange) {
		t.Error("a short list is not a change refusal")
	}
}

func TestAssistantsAreNotCrawlers(t *testing.T) {
	crawlers := []watcher.BotFingerprintInput{
		{Slug: "chatgpt-user", Name: "ChatGPT-User", Pattern: "ChatGPT-User", IsRegex: true, Category: "ai-crawler", Action: "log"},
		{Slug: "gptbot", Name: "GPTBot", Pattern: "GPTBot", IsRegex: true, Category: "ai-crawler", Action: "log"},
	}
	ai, err := ParseAIRobots([]byte(`{
		"GPTBot":{"function":"Scrapes data to train OpenAI's products."},
		"Code":{"function":"AI Coding Agents"},
		"Claude-Code":{"function":"AI Coding Agents"},
		"Claude-User":{"function":"AI Assistants"},
		"Claude-Web":{"function":"Undocumented AI Agents"},
		"Crawl4AI":{"function":"Undocumented AI Agents"},
		"MistralAI-User/1.0":{"function":"Takes action based on user prompts."},
		"CledaraBot":{"function":"AI Agents"},
		"Bytespider":{"function":"LLM training."},
		"meta-externalagent":{"function":["not","text"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if ai[len(ai)-1].Name != "Code" {
		t.Errorf("the shortest name is not last: %v", ai)
	}
	want := map[string]string{
		"chatgpt-user": AIAssistant, "gptbot": "ai-crawler", "code": AIAssistant, "claude-code": AIAssistant,
		"claude-user": AIAssistant, "claude-web": AIAssistant, "crawl4ai": "ai-crawler", "mistralai-user": AIAssistant,
		"cledarabot": "ai-crawler", "bytespider": "ai-crawler", "meta-externalagent": "ai-crawler",
	}
	for _, fp := range MergeBots(crawlers, ai) {
		if fp.Category != want[fp.Slug] || fp.Action != "log" {
			t.Errorf("%s: %s %s, want %s log", fp.Slug, fp.Category, fp.Action, want[fp.Slug])
		}
	}
	if crawlers[0].Category != "ai-crawler" {
		t.Error("MergeBots changed its input")
	}
}
