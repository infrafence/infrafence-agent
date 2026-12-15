package uapattern

import (
	"errors"
	"regexp"
	"strings"
	"testing"
)

func TestCheckRefusesBroadPatterns(t *testing.T) {
	for _, p := range []struct {
		pattern string
		regex   bool
	}{
		{"Mozilla", false}, {"Mozilla", true}, {`^Mozilla\/`, true}, {`Mozilla\/5\.0`, true},
		{"AppleWebKit", false}, {"Chrome", false}, {"Safari", false}, {"Gecko", false},
		{"Firefox", false}, {"Edge", false}, {"Opera", false}, {"Mobile", false},
		{"Windows", false}, {"Linux", false}, {"Android", false}, {"iPhone", false},
		{"KHTML, like Gecko", false}, {"like Gecko", false}, {"Version/", false},
		{`Chrome\/[0-9]+`, true}, {`(?i)mozilla`, true}, {`Mobile/15E148`, false},
		{`.*`, true}, {`.`, true}, {`x|`, true}, {`^`, true}, {`a*`, true},
		{`Windows NT 10\.0`, true}, {`Instagram`, false}, {`FBAN`, false},
		{`Win64; x64`, false}, {`[A-Za-z]+`, true},
		{"", false}, {"   ", true}, {"ab", false}, {"Y!J", true}, {"ds9", false},
		{strings.Repeat("a", MaxLen+1), false},
		{"broken(", true},
	} {
		if err := Check(p.pattern, p.regex); err == nil {
			t.Errorf("Check(%q, %v) accepted", p.pattern, p.regex)
		}
	}
}

func TestCheckAcceptsBotPatterns(t *testing.T) {
	for _, p := range []struct {
		pattern string
		regex   bool
	}{
		{`Googlebot\/`, true}, {`bingbot`, true}, {`GPTBot`, true}, {`[cC]laude[bB]ot`, true},
		{`AdsBot-Google([^-]|$)`, true}, {`^Mozilla\/5\.0 \(compatible; Yahoo`, true},
		{`python-requests`, true}, {`[wW]get`, true}, {`^curl`, true}, {`AHC\/`, true},
		{`^BW\/`, true}, {"Amazonbot", false}, {"PerplexityBot", false}, {"Bytespider", false},
		{"Let's Encrypt", true}, {`HeadlessChrome`, true}, {`Chrome-Lighthouse`, true},
	} {
		if err := Check(p.pattern, p.regex); err != nil {
			t.Errorf("Check(%q, %v): %v", p.pattern, p.regex, err)
		}
	}
}

func TestCheckBroadIsErrBroad(t *testing.T) {
	if err := Check("Mozilla", false); !errors.Is(err, ErrBroad) {
		t.Errorf("Mozilla: %v, want ErrBroad", err)
	}
	if err := Check(`Mozilla\/5\.0 \(Windows`, true); !errors.Is(err, ErrBroad) {
		t.Errorf("Mozilla/5.0 (Windows: %v, want ErrBroad", err)
	}
	if err := Check("zq", false); err == nil || errors.Is(err, ErrBroad) {
		t.Errorf("zq: %v, want a short-pattern error", err)
	}
}

func TestBrowserCorpus(t *testing.T) {
	if len(Browsers) < 40 {
		t.Fatalf("%d browsers, the corpus is missing", len(Browsers))
	}
	for _, ua := range Browsers {
		if !strings.HasPrefix(ua, "Mozilla/5.0 (") {
			t.Errorf("not a browser User-Agent: %q", ua)
		}
	}
}

func TestConfigSafe(t *testing.T) {
	for _, p := range []string{
		`GPTBot`, `AdsBot-Google([^-]|$)`, `^Mozilla\/5\.0 \(compatible; Yahoo`, `[wW]get`,
		`Unshorten\.It\!`, `Some Bot 1\.0`, `\bbot\b`, `a\d+`, `x@y~z!`,
	} {
		if err := ConfigSafe(p); err != nil {
			t.Errorf("ConfigSafe(%q): %v", p, err)
		}
	}
	for _, p := range []string{
		"", `Bot"`, `Bot'`, "Bot`", `Bot\`, `Bot\"`, `Bot\\`, `Bot\n`, `Bot\r`, `Bot\t`,
		"Bot\n", "Bot\r", "Bot\x00", "Bot\t", "Bot\x7f", "Bot}", "Bot{", "Bot{2}", "Bot#",
		"Bot%", "Bot&", "Bot<", "Bot>", "Bot=", "${X}", "Boté", `Bot\{`, `Bot\ `,
		"XBot\" x=1\nErrorLog \"|/bin/sh -c 'id>/root/p'\"\n#",
		strings.Repeat("a", MaxLen+1),
		`(aaaa+)+$`, `(x*)*y`, `(a|ab)*c`, `(?:Bot.*)+X`, `((ab)?)+`,
	} {
		if err := ConfigSafe(p); err == nil {
			t.Errorf("ConfigSafe(%q) accepted", p)
		}
	}
}

func TestLogRefusedOnce(t *testing.T) {
	LogRefused("test", "Mozilla", errors.New("x"))
	LogRefused("test", "Mozilla", errors.New("x"))
	logged.Lock()
	n := len(logged.m)
	logged.Unlock()
	if n != 1 {
		t.Errorf("%d entries, want 1", n)
	}
}

// configRe: what ConfigSafe may let through, character by character.
var configRe = regexp.MustCompile(`^(?:[A-Za-z0-9 ._/()\[\]+?*|^$\-:;,@~!]|\\[._/()\[\]+?*|^$\-:;,@~!dDwWsSbB])+$`)

func FuzzCheckAndConfigSafe(f *testing.F) {
	for _, s := range []string{
		"Mozilla", `Googlebot\/`, "XBot\"\nErrorLog \"|id\"", `a\`, `(?i)x|`, `[cC]laude[bB]ot`,
		"\x00", `\\"`, "${X}", `AdsBot-Google([^-]|$)`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		for _, regex := range []bool{true, false} {
			if err := Check(p, regex); err == nil {
				expr := p
				if !regex {
					expr = regexp.QuoteMeta(p)
				}
				re := regexp.MustCompile("(?i)" + expr)
				for _, ua := range Browsers {
					if re.MatchString(ua) {
						t.Fatalf("Check(%q, %v) accepted a pattern matching %q", p, regex, ua)
					}
				}
			}
		}
		if ConfigSafe(p) == nil {
			if !configRe.MatchString(p) || len(p) > MaxLen {
				t.Fatalf("ConfigSafe accepted %q", p)
			}
			if strings.ContainsAny(p, "\"'`{}#%<>=&\n\r\x00\t") || strings.HasSuffix(p, `\`) || strings.Contains(p, `\\`) {
				t.Fatalf("ConfigSafe accepted %q", p)
			}
		}
	})
}

func TestHasNameAndNameExpr(t *testing.T) {
	for _, c := range []struct {
		ua, name string
		want     bool
	}{
		{"Code/1.96.2", "Code", true},
		{"Mozilla/5.0 (compatible; qrcodegenerate/1.0)", "Code", false},
		{"Mozilla/5.0 vscode/1.2 Code", "Code", true},
		{"claude-code/2.0", "Code", true}, // the longer name is looked for first
		{"GPTBot/1.1; +https://openai.com/gptbot", "OpenAI", false},
		{"OpenAI. Image fetcher", "OpenAI", true},
		{"openai", "OpenAI", true},
		{"openai.", "OpenAI", true},
		{"openai.1", "OpenAI", true},
		{"iaskspider/2.0", "iaskspider/2.0", true},
		{"iaskspider/2.01", "iaskspider/2.0", false},
		{"", "Code", false},
	} {
		if got := HasName(strings.ToLower(c.ua), strings.ToLower(c.name)); got != c.want {
			t.Errorf("HasName(%q, %q) = %v", c.ua, c.name, got)
		}
		expr := NameExpr(c.name)
		if err := ConfigSafe(expr); err != nil {
			t.Errorf("NameExpr(%q) not safe: %v", c.name, err)
		}
		if got := regexp.MustCompile("(?i)" + expr).MatchString(c.ua); got != c.want {
			t.Errorf("NameExpr(%q) on %q = %v", c.name, c.ua, got)
		}
	}
}
