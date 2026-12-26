// Package intel downloads public threat-intelligence lists directly from their
// publishers, on each server, at most once a day. Downloading on the server
// (rather than redistributing through the InfraFence backend) keeps each
// source's terms simple; see the per-source notes below.
package intel

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/infrafence/infrafence-agent/internal/api"
	"github.com/infrafence/infrafence-agent/internal/uapattern"
	"github.com/infrafence/infrafence-agent/internal/watcher"
)

const (
	// Spamhaus asks for no more than one fetch per hour; once a day is plenty.
	RefreshInterval = 24 * time.Hour
	maxBody         = 20 << 20
)

// cacheDir holds the downloaded lists; the OPNsense build keeps them in its
// own state directory (SetCacheDir).
var cacheDir = "/etc/infrafence/intel"

// SetCacheDir moves the cache (call it before LoadCache or SaveCache).
func SetCacheDir(dir string) { cacheDir = dir }

// CacheDir is the cache directory in use.
func CacheDir() string { return cacheDir }

// Source URLs. Terms checked 2026-09-26:
//   - Spamhaus DROP: free of charge; do not use the Spamhaus name in
//     marketing; keep the copyright with the data.
//   - Emerging Threats compromised IPs: no license stated by the publisher.
//   - monperrus/crawler-user-agents: MIT.
//   - ai-robots-txt/ai.robots.txt: MIT.
var (
	dropV4URL     = "https://www.spamhaus.org/drop/drop_v4.json"
	dropV6URL     = "https://www.spamhaus.org/drop/drop_v6.json"
	etCompromised = "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"
	crawlerUAURL  = "https://raw.githubusercontent.com/monperrus/crawler-user-agents/master/crawler-user-agents.json"
	aiRobotsURL   = "https://raw.githubusercontent.com/ai-robots-txt/ai.robots.txt/main/robots.json"
	httpClient    = &http.Client{Timeout: 60 * time.Second}
	userAgent     = "InfraFenceAgent"
)

// SetVersion sets the User-Agent sent to list publishers.
func SetVersion(v string) { userAgent = "InfraFenceAgent/" + v }

func get(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxBody {
		return nil, fmt.Errorf("%s: response larger than %d bytes", url, maxBody)
	}
	return body, nil
}

// ── Threat feeds ────────────────────────────────────────────────────────

// ParseDROP parses Spamhaus DROP JSON (one object per line, last line is
// metadata).
func ParseDROP(data []byte, source string) []api.ThreatEntry {
	var out []api.ThreatEntry
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var row struct {
			CIDR string `json:"cidr"`
		}
		if json.Unmarshal(sc.Bytes(), &row) != nil || row.CIDR == "" {
			continue
		}
		if _, n, err := net.ParseCIDR(row.CIDR); err == nil {
			c := n.String()
			out = append(out, api.ThreatEntry{CIDR: &c, Source: source})
		}
	}
	return out
}

// ParseIPList parses a plain list with one IP or CIDR per line; '#' starts a
// comment.
func ParseIPList(data []byte, source string) []api.ThreatEntry {
	var out []api.ThreatEntry
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		if ip := net.ParseIP(line); ip != nil {
			s := ip.String()
			out = append(out, api.ThreatEntry{IP: &s, Source: source})
		} else if _, n, err := net.ParseCIDR(line); err == nil {
			c := n.String()
			out = append(out, api.ThreatEntry{CIDR: &c, Source: source})
		}
	}
	return out
}

// FetchThreatFeeds downloads every threat feed. A source that fails is
// reported in errs and simply missing from the result.
func FetchThreatFeeds(ctx context.Context) ([]api.ThreatEntry, []error) {
	var all []api.ThreatEntry
	var errs []error
	for _, s := range []struct {
		url, source string
		parse       func([]byte, string) []api.ThreatEntry
	}{
		{dropV4URL, "drop", ParseDROP},
		{dropV6URL, "drop", ParseDROP},
		{etCompromised, "et-compromised", ParseIPList},
	} {
		body, err := get(ctx, s.url)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		entries := s.parse(body, s.source)
		if len(entries) == 0 {
			errs = append(errs, fmt.Errorf("%s: no entries parsed", s.url))
			continue
		}
		all = append(all, entries...)
	}
	return all, errs
}

// ── Bot fingerprints ────────────────────────────────────────────────────

// AIAssistant is the category of the AI tools people use themselves: chat
// assistants that open a page for their user, agents, coding tools and
// connectors. Apart from "ai-crawler" (the crawlers that copy sites to
// train models or build an index) so that blocking AI crawlers does not
// shut out a site's own customers.
const AIAssistant = "ai-assistant"

// Slugs whose category does not follow from the list's "function" field.
var (
	assistantSlugs = map[string]bool{
		"claude-web": true, "google-firebase": true, "openai": true, "grokappandroid": true,
		"claude-code": true, "codex": true, "code": true, "cursor": true,
	}
	notAssistantSlugs = map[string]bool{
		"tongyibot": true, "yiyanbot": true, "klaviyoaibot": true, "wpbot": true,
		"cledarabot": true, "meta-webindexer": true, "doubaobot": true,
	}
)

// isAssistant tells an AI tool people use from an AI crawler, by its slug
// and, for an ai.robots.txt entry, its function there. The dashboard does
// the same (src/lib/bot-catalog.ts).
func isAssistant(slug, function string) bool {
	if notAssistantSlugs[slug] {
		return false
	}
	if assistantSlugs[slug] || strings.HasSuffix(slug, "-user") {
		return true
	}
	f := strings.ToLower(strings.TrimSpace(function))
	switch f {
	case "ai assistants", "ai agents", "ai coding agents":
		return true
	}
	return strings.Contains(f, "user prompts") || strings.Contains(f, "user-i") || strings.Contains(f, "chatgpt")
}

// Recategorize moves the AI tools people use out of "ai-crawler" in a list
// cached by an agent older than 1.0.48, as far as their slugs tell; the
// next download does the rest. It reports whether it changed anything.
func Recategorize(fps []watcher.BotFingerprintInput) (changed bool) {
	for i := range fps {
		if fps[i].Category == "ai-crawler" && isAssistant(fps[i].Slug, "") {
			fps[i].Category = AIAssistant
			changed = true
		}
	}
	return changed
}

// Default action per crawler-user-agents tag. Anything that looks like a
// legitimate crawler is allowed (and FCrDNS-verified where we know its
// domains); AI crawlers, scanners and scripted clients are logged.
var botActionByTag = map[string]string{
	"ai-crawler":         "log",
	AIAssistant:          "log",
	"scanner":            "log",
	"http-library":       "log",
	"browser-automation": "log",
}

// Slugs that must match watcher.knownBotDomains for FCrDNS verification.
var slugAliases = map[string]string{
	"slurp":                "yahoo-slurp",
	"facebookexternalhit":  "facebookbot",
	"adsbot-google":        "google-adsbot",
	"mediapartners-google": "google-mediabot",
	"feedfetcher-google":   "google-feedfetch",
}

var slugToken = regexp.MustCompile(`[a-z0-9][a-z0-9_-]*`)

// caseClass matches a case-insensitive character class like [cC] or [Bb].
var caseClass = regexp.MustCompile(`\[([a-zA-Z])([a-zA-Z])\]`)

// slugOf derives a bot's stable id from its list pattern. Case classes are
// resolved first, so "[cC]laude[bB]ot" is "claudebot" (not "cc", which it
// used to share with unrelated bots) and "S[eE][mM]rushBot" is "semrushbot".
// The dashboard's bot settings are keyed by these slugs and derive them the
// same way (src/lib/bot-catalog.ts in the dashboard).
// SlugOf is slugOf for callers outside the package: fingerprints cached by
// an older agent carry slugs derived by an older rule, so they are
// re-derived from the pattern whenever a list is loaded.
func SlugOf(pattern string) string { return slugOf(pattern) }

func slugOf(pattern string) string {
	pattern = caseClass.ReplaceAllStringFunc(pattern, func(m string) string {
		if strings.EqualFold(m[1:2], m[2:3]) {
			return m[1:2]
		}
		return m
	})
	s := strings.ToLower(strings.ReplaceAll(pattern, `\`, ""))
	tok := slugToken.FindString(s)
	if tok == "" {
		tok = "bot"
	}
	if a, ok := slugAliases[tok]; ok {
		return a
	}
	return tok
}

// The bot lists are third-party files fetched from GitHub without a
// signature, and their entries can ban visitors (a category the dashboard
// blocks) or be written into the web server's configuration. So every
// entry must pass uapattern.Check (an entry that does not is left out), a
// list with an entry that matches ordinary browsers is refused as a whole,
// and an update that changes too much of the previous list is refused
// (CheckBotUpdate): the agent keeps the list it had.

// ErrListRefused marks a bot list update that was refused (as opposed to
// one that could not be downloaded).
var ErrListRefused = errors.New("bot list refused")

// ParseCrawlerUserAgents parses monperrus/crawler-user-agents. An entry
// that is not a valid, specific pattern is left out; an error wrapping
// uapattern.ErrBroad means an entry matches ordinary browsers and the list
// must not be used.
func ParseCrawlerUserAgents(data []byte) ([]watcher.BotFingerprintInput, error) {
	var rows []struct {
		Pattern string   `json:"pattern"`
		Tags    []string `json:"tags"`
	}
	if err := json.Unmarshal(data, &rows); err != nil {
		return nil, err
	}
	out := make([]watcher.BotFingerprintInput, 0, len(rows))
	for _, r := range rows {
		if r.Pattern == "" {
			continue
		}
		if err := uapattern.Check(r.Pattern, true); err != nil {
			if errors.Is(err, uapattern.ErrBroad) {
				return nil, fmt.Errorf("entry %q: %w", uapattern.Printable(r.Pattern), err)
			}
			uapattern.LogRefused("bots", r.Pattern, err)
			continue
		}
		category := "crawler"
		action := "allow"
		if len(r.Tags) > 0 {
			category = r.Tags[0]
			for _, t := range r.Tags {
				if a, ok := botActionByTag[t]; ok {
					category, action = t, a
					break
				}
			}
		}
		out = append(out, watcher.BotFingerprintInput{
			Slug:     slugOf(r.Pattern),
			Name:     strings.ReplaceAll(r.Pattern, `\`, ""),
			Pattern:  r.Pattern,
			IsRegex:  true,
			Category: category,
			Action:   action,
		})
	}
	return out, nil
}

// ParseAIRobots parses ai-robots-txt/ai.robots.txt robots.json (keyed by
// user-agent token), with the same checks as ParseCrawlerUserAgents.
func ParseAIRobots(data []byte) ([]watcher.BotFingerprintInput, error) {
	var m map[string]struct {
		Function any `json:"function"`
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	out := make([]watcher.BotFingerprintInput, 0, len(m))
	for name, row := range m {
		if err := uapattern.Check(name, false); err != nil {
			if errors.Is(err, uapattern.ErrBroad) {
				return nil, fmt.Errorf("entry %q: %w", uapattern.Printable(name), err)
			}
			uapattern.LogRefused("bots", name, err)
			continue
		}
		slug, category := slugOf(name), "ai-crawler"
		function, _ := row.Function.(string)
		if isAssistant(slug, function) {
			category = AIAssistant
		}
		out = append(out, watcher.BotFingerprintInput{
			Slug:     slug,
			Name:     name,
			Pattern:  name,
			Category: category,
			Action:   "log",
		})
	}
	// The first match decides: the longest name first ("Claude-Code" before
	// "Code"), and the same order at every download.
	sort.Slice(out, func(i, j int) bool {
		if a, b := len(out[i].Name), len(out[j].Name); a != b {
			return a > b
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// MergeBots returns crawler-user-agents entries plus AI crawlers not
// already covered by one of them. An AI crawler there that is an assistant
// in ai is one in the result.
func MergeBots(crawlers, ai []watcher.BotFingerprintInput) []watcher.BotFingerprintInput {
	out := append([]watcher.BotFingerprintInput{}, crawlers...)
	assistants := map[string]bool{}
	for _, a := range ai {
		if a.Category == AIAssistant {
			assistants[a.Slug] = true
		}
	}
	for i := range out {
		if out[i].Category == "ai-crawler" && (assistants[out[i].Slug] || isAssistant(out[i].Slug, "")) {
			out[i].Category = AIAssistant
		}
	}
	compiled := make([]*regexp.Regexp, 0, len(crawlers))
	for _, c := range crawlers {
		if re, err := regexp.Compile("(?i)" + c.Pattern); err == nil {
			compiled = append(compiled, re)
		}
	}
	for _, a := range ai {
		covered := false
		for _, re := range compiled {
			if re.MatchString(a.Name) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, a)
		}
	}
	return out
}

// FetchBotFingerprints downloads both bot lists.
func FetchBotFingerprints(ctx context.Context) ([]watcher.BotFingerprintInput, error) {
	body, err := get(ctx, crawlerUAURL)
	if err != nil {
		return nil, err
	}
	crawlers, err := ParseCrawlerUserAgents(body)
	if errors.Is(err, uapattern.ErrBroad) {
		return nil, fmt.Errorf("%w: crawler-user-agents: %w", ErrListRefused, err)
	}
	if err != nil {
		return nil, fmt.Errorf("crawler-user-agents: %w", err)
	}
	var ai []watcher.BotFingerprintInput
	if body, err := get(ctx, aiRobotsURL); err == nil {
		if ai, err = ParseAIRobots(body); errors.Is(err, uapattern.ErrBroad) {
			return nil, fmt.Errorf("%w: ai.robots.txt: %w", ErrListRefused, err)
		}
	}
	return MergeBots(crawlers, ai), nil
}

const (
	// minBotEntries: a bot list update with fewer entries is refused (the
	// two lists have about 1,600 together).
	minBotEntries = 200
	// maxBotChange: an update that adds, removes or recategorizes more than
	// this share of the previous list's entries is refused.
	maxBotChange = 0.25
	// BotRefusalsToAccept: a list refused only for its change, downloaded
	// the same this many days in a row, is taken (upstream really moved
	// on; a poisoned list is usually reverted within a day).
	BotRefusalsToAccept = 3
)

// ErrBotChange marks a refusal for too large a change only (see
// BotRefusalsToAccept).
var ErrBotChange = errors.New("too large a change")

// BotListKey identifies a bot list's content, to tell the same refused
// list downloaded again from another one.
func BotListKey(fps []watcher.BotFingerprintInput) string {
	h := sha256.New()
	for _, fp := range fps {
		fmt.Fprintf(h, "%s\x00%s\x00%s\x00%v\n", fp.Pattern, fp.Category, fp.Action, fp.IsRegex)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// CheckBotUpdate reports why next must not replace prev, the bot list in
// use (nil when it may): too few entries, or too large a change. The error
// wraps ErrListRefused.
func CheckBotUpdate(prev, next []watcher.BotFingerprintInput) error {
	if len(next) < minBotEntries {
		return fmt.Errorf("%w: only %d entries (at least %d expected)", ErrListRefused, len(next), minBotEntries)
	}
	if len(prev) < minBotEntries {
		return nil // nothing to compare with (first download)
	}
	key := func(fp watcher.BotFingerprintInput) string {
		return fp.Pattern + "\x00" + fp.Category + "\x00" + fp.Action
	}
	old := make(map[string]bool, len(prev))
	for _, fp := range prev {
		old[key(fp)] = true
	}
	cur := make(map[string]bool, len(next))
	changed := 0
	for _, fp := range next {
		k := key(fp)
		if !cur[k] {
			cur[k] = true
			if !old[k] {
				changed++
			}
		}
	}
	for k := range old {
		if !cur[k] {
			changed++
		}
	}
	if float64(changed) > maxBotChange*float64(len(old)) {
		return fmt.Errorf("%w: %w: %d of %d entries changed (at most %.0f%% at once)", ErrListRefused, ErrBotChange, changed, len(old), maxBotChange*100)
	}
	return nil
}

// ── Cache ───────────────────────────────────────────────────────────────

type cached[T any] struct {
	FetchedAt time.Time `json:"fetched_at"`
	Items     []T       `json:"items"`
}

// LoadCache returns cached items and when they were fetched.
func LoadCache[T any](name string) ([]T, time.Time) {
	data, err := os.ReadFile(filepath.Join(cacheDir, name))
	if err != nil {
		return nil, time.Time{}
	}
	var c cached[T]
	if json.Unmarshal(data, &c) != nil {
		return nil, time.Time{}
	}
	return c.Items, c.FetchedAt
}

// SaveCache stores items with the current time.
func SaveCache[T any](name string, items []T) error {
	if err := os.MkdirAll(cacheDir, 0700); err != nil {
		return err
	}
	data, err := json.Marshal(cached[T]{FetchedAt: time.Now().UTC(), Items: items})
	if err != nil {
		return err
	}
	tmp := filepath.Join(cacheDir, name+".tmp")
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(cacheDir, name))
}
