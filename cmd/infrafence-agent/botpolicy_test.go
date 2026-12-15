package main

import (
	"testing"

	"github.com/infrafence/infrafence-agent/internal/api"
	"github.com/infrafence/infrafence-agent/internal/watcher"
)

func TestApplyBotPolicy(t *testing.T) {
	list := []watcher.BotFingerprintInput{
		{Slug: "googlebot", Category: "search-engine", Action: "allow", Pattern: "Googlebot"},
		{Slug: "gptbot", Category: "ai-crawler", Action: "log", Pattern: "GPTBot"},
		{Slug: "claudebot", Category: "ai-crawler", Action: "log", Pattern: "ClaudeBot"},
		{Slug: "ahrefsbot", Category: "seo", Action: "allow", Pattern: "AhrefsBot"},
		{Slug: "semrushbot", Category: "seo", Action: "allow", Pattern: "SemrushBot"},
	}
	p := api.BotPolicy{
		Categories: map[string]string{"ai-crawler": "block", "seo": "log", "search-engine": "nonsense"},
		Bots:       map[string]string{"claudebot": "allow", "semrushbot": "block", "unknownbot": "block"},
	}
	got := map[string]string{}
	for _, fp := range applyBotPolicy(list, p) {
		got[fp.Slug] = fp.Action
	}
	want := map[string]string{
		"googlebot":  "allow", // invalid category action ignored: list default
		"gptbot":     "block", // category override
		"claudebot":  "allow", // the bot's own entry wins over its category
		"ahrefsbot":  "log",   // category override
		"semrushbot": "block", // bot override
	}
	for slug, a := range want {
		if got[slug] != a {
			t.Errorf("%s: action %q, want %q", slug, got[slug], a)
		}
	}
	if list[1].Action != "log" {
		t.Error("applyBotPolicy modified its input")
	}
	// No policy: list defaults.
	for i, fp := range applyBotPolicy(list, api.BotPolicy{}) {
		if fp.Action != list[i].Action {
			t.Errorf("empty policy changed %s", fp.Slug)
		}
	}
}

func TestBotPolicyReappliedOnChangeOnly(t *testing.T) {
	botState.Lock()
	botState.downloaded, botState.policyKey, botState.effective = nil, "", nil
	botState.Unlock()

	setDownloadedBots(nil, []watcher.BotFingerprintInput{
		{Slug: "gptbot", Category: "ai-crawler", Action: "log", Pattern: "GPTBot"},
		{Slug: "bytespider", Category: "ai-crawler", Action: "log", Pattern: "Bytespider"},
	})
	if n := len(blockedBotUAs()); n != 0 {
		t.Fatalf("list defaults block nothing, got %d", n)
	}
	setBotPolicy(nil, &api.BotPolicy{Bots: map[string]string{"bytespider": "block"}})
	if b := blockedBotUAs(); len(b) != 1 || b[0].Pattern != "Bytespider" {
		t.Fatalf("blocked = %+v", b)
	}
	// A new download keeps the policy.
	setDownloadedBots(nil, []watcher.BotFingerprintInput{
		{Slug: "bytespider", Category: "ai-crawler", Action: "log", Pattern: "Bytespider"},
		{Slug: "ccbot", Category: "ai-crawler", Action: "log", Pattern: "CCBot"},
	})
	if b := blockedBotUAs(); len(b) != 1 || b[0].Pattern != "Bytespider" {
		t.Fatalf("policy lost after a new download: %+v", b)
	}
	// Removing the policy (nil from an older dashboard) restores defaults.
	setBotPolicy(nil, nil)
	if n := len(blockedBotUAs()); n != 0 {
		t.Fatalf("defaults not restored, %d blocked", n)
	}
}

// A list cached by v1.0.18 carries "cc" for [cC]laude[bB]ot; a setting
// for "claudebot" must still apply after upgrading, without waiting for
// the next download.
func TestCachedListGetsCurrentSlugs(t *testing.T) {
	botState.Lock()
	botState.downloaded, botState.policyKey, botState.effective = nil, "", nil
	botState.Unlock()

	setBotPolicy(nil, &api.BotPolicy{Bots: map[string]string{"claudebot": "block"}})
	cached := []watcher.BotFingerprintInput{
		{Slug: "cc", Category: "ai-crawler", Action: "log", Pattern: "[cC]laude[bB]ot", IsRegex: true},
		{Slug: "cc", Category: "seo", Action: "allow", Pattern: "CC Metadata Scaper"},
	}
	setDownloadedBots(nil, cached)
	b := blockedBotUAs()
	if len(b) != 1 || b[0].Pattern != "[cC]laude[bB]ot" {
		t.Fatalf("blocked = %+v, want only ClaudeBot", b)
	}
	if cached[0].Slug != "cc" {
		t.Error("setDownloadedBots modified the caller's slice")
	}
	setBotPolicy(nil, nil)
}

// "Block AI crawlers" leaves the AI tools people use alone, also with a
// list cached by an older agent.
func TestBlockingAICrawlersSparesAssistants(t *testing.T) {
	botState.Lock()
	botState.downloaded, botState.policyKey, botState.effective = nil, "", nil
	botState.Unlock()
	setBotPolicy(nil, &api.BotPolicy{Categories: map[string]string{"ai-crawler": "block"}})
	t.Cleanup(func() { setBotPolicy(nil, nil) })
	setDownloadedBots(nil, []watcher.BotFingerprintInput{
		{Category: "ai-crawler", Action: "log", Pattern: "Claude-User"},
		{Category: "ai-crawler", Action: "log", Pattern: "Code"},
		{Category: "ai-crawler", Action: "log", Pattern: "Bytespider"},
	})
	if b := blockedBotUAs(); len(b) != 1 || b[0].Pattern != "Bytespider" {
		t.Fatalf("blocked %+v, want only the crawler", b)
	}
}

func TestLearningBans(t *testing.T) {
	yes, no := true, false
	bans := []api.Ban{{IPAddress: "203.0.113.1", Manual: &yes}, {IPAddress: "203.0.113.2", Manual: &no}}
	if m, ok := learningBans(bans); !ok || len(m) != 1 || m[0].IPAddress != "203.0.113.1" {
		t.Errorf("got %v %v", m, ok)
	}
	// An older dashboard: everything stays, as before.
	if m, ok := learningBans(append(bans, api.Ban{IPAddress: "203.0.113.3"})); ok || len(m) != 3 {
		t.Errorf("got %v %v", m, ok)
	}
}

// The web server refuses every name it is given: one inside a longer name
// that is allowed is not given to it.
func TestWebServerNamesSpareLongerAllowedOnes(t *testing.T) {
	fp := func(name, action string) watcher.BotFingerprintInput {
		return watcher.BotFingerprintInput{Name: name, Pattern: name, Action: action}
	}
	botState.Lock()
	old := botState.effective
	botState.effective = []watcher.BotFingerprintInput{fp("Claude-Code", "log"), fp("Code", "block"), fp("Codex", "log"), fp("Bytespider", "block")}
	botState.Unlock()
	t.Cleanup(func() { botState.Lock(); botState.effective = old; botState.Unlock() })
	if b := blockedBotUAs(); len(b) != 1 || b[0].Pattern != "Bytespider" {
		t.Errorf("given to the web server: %+v", b)
	}
}
