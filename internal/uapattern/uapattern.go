// Package uapattern checks the User-Agent patterns of bots before the agent
// acts on them. The patterns come from two public lists on GitHub
// (internal/intel) and from the dashboard: a pattern there that matches
// ordinary browsers ("Mozilla", say) would ban every visitor of every site
// once its category is blocked, and one that is written into the web
// server's configuration must not be able to change that configuration.
//
// Check refuses a pattern that is too short, made of generic browser tokens,
// or that matches a real browser's User-Agent (browsers.txt). ConfigSafe
// refuses a pattern that is not safe to write, as is, inside a quoted
// string of an Apache or nginx configuration file.
package uapattern

import (
	_ "embed"
	"errors"
	"fmt"
	"log"
	"regexp"
	"regexp/syntax"
	"strings"
	"sync"
)

//go:embed browsers.txt
var browsersTxt string

// Browsers are the User-Agent strings of ordinary browsers (desktop,
// mobile, in-app) that no bot pattern may match.
var Browsers = func() []string {
	var out []string
	for _, l := range strings.Split(browsersTxt, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}()

const (
	// MaxLen bounds a pattern (the longest in the public lists is about
	// 100 bytes).
	MaxLen = 200
	// minSpecific: a pattern needs this many letters or digits, a slash
	// ("Name/" is a product token) and a leading "^" counting one each.
	minSpecific = 4
)

// ErrBroad marks a pattern that would match ordinary visitors: it matches
// any User-Agent, is a generic browser token, or matches a browser in
// Browsers. A list with one is suspect as a whole (internal/intel).
var ErrBroad = errors.New("matches ordinary browsers")

// genericTokens are words every browser's User-Agent contains, or that
// name a browser or a platform: never a bot's pattern on their own.
var genericTokens = map[string]bool{
	"mozilla": true, "mozilla/5.0": true, "applewebkit": true, "webkit": true, "khtml": true,
	"like gecko": true, "gecko": true, "chrome": true, "chromium": true, "safari": true,
	"firefox": true, "edge": true, "edg": true, "opera": true, "opr": true, "mobile": true,
	"mobile safari": true, "version": true, "windows": true, "windows nt": true, "win64": true,
	"x64": true, "wow64": true, "linux": true, "android": true, "iphone": true, "ipad": true,
	"macintosh": true, "mac os": true, "mac os x": true, "intel mac os x": true, "x11": true,
	"ubuntu": true, "fedora": true, "compatible": true, "trident": true, "msie": true,
	"samsungbrowser": true, "crios": true, "fxios": true, "cpu": true, "build": true,
	"http": true, "https": true, "www": true, "html": true,
}

// Check reports why a bot pattern must not be used (nil when it may):
// isRegex says whether pattern is a regular expression (matched without
// regard to case) or a literal substring.
func Check(pattern string, isRegex bool) error {
	if strings.TrimSpace(pattern) == "" {
		return errors.New("empty pattern")
	}
	if len(pattern) > MaxLen {
		return fmt.Errorf("longer than %d bytes", MaxLen)
	}
	expr := regexp.QuoteMeta(pattern)
	if isRegex {
		expr = pattern
	}
	re, err := regexp.Compile("(?i)" + expr)
	if err != nil {
		return fmt.Errorf("not a valid pattern: %v", err)
	}
	if re.MatchString("") {
		return fmt.Errorf("%w: it matches any User-Agent", ErrBroad)
	}
	if genericTokens[core(pattern)] {
		return fmt.Errorf("%w: a generic browser token", ErrBroad)
	}
	for _, ua := range Browsers {
		if re.MatchString(ua) {
			return fmt.Errorf("%w: %.60s...", ErrBroad, ua)
		}
	}
	specific := 0
	for i := 0; i < len(pattern); i++ {
		if c := pattern[i]; c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			specific++
		}
	}
	if strings.Contains(pattern, "/") {
		specific++
	}
	if isRegex && strings.HasPrefix(pattern, "^") {
		specific++
	}
	if specific < minSpecific {
		return errors.New("too short to name one bot")
	}
	return nil
}

// HasName reports whether ua names the product name, both in lower case: as
// a whole word, so "code" is not found in "qrcodegenerate", and not as a
// domain name, so "openai" is not found in "+https://openai.com/gptbot".
func HasName(ua, name string) bool {
	if name == "" {
		return false
	}
	for from := 0; ; {
		i := strings.Index(ua[from:], name)
		if i < 0 {
			return false
		}
		i += from
		end := i + len(name)
		before := i == 0 || !isWord(name[0]) || !isWord(ua[i-1])
		after := end == len(ua) || !isWord(name[len(name)-1]) ||
			!isWord(ua[end]) && !(ua[end] == '.' && end+1 < len(ua) && ua[end+1] >= 'a' && ua[end+1] <= 'z')
		if before && after {
			return true
		}
		from = i + 1
	}
}

// NameExpr is the regular expression, without regard to case, of what
// HasName finds; it passes ConfigSafe when the quoted name does.
func NameExpr(name string) string {
	if name == "" {
		return ""
	}
	expr := regexp.QuoteMeta(name)
	if isWord(name[0]) {
		expr = "(^|[^a-zA-Z0-9])" + expr
	}
	if isWord(name[len(name)-1]) {
		expr += "([^a-zA-Z0-9.]|[.][^a-zA-Z]|[.]$|$)"
	}
	return expr
}

func isWord(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// core is pattern without anchors, escapes, a trailing slash or version,
// in lower case: "^Mozilla\/" is "mozilla".
func core(pattern string) string {
	s := strings.ToLower(pattern)
	s = strings.NewReplacer(`\`, "", "^", "", "$", "", "(?i)", "").Replace(s)
	s = strings.TrimRight(s, "/.0123456789 ")
	return strings.TrimSpace(s)
}

// ConfigSafe reports why pattern, a regular expression, cannot be written as
// is between double quotes in an Apache (SetEnvIfNoCase) or nginx (map)
// configuration file (nil when it can). Only printable ASCII from a fixed
// set is allowed, so nothing can end the string, the directive or the line,
// start a comment or a variable, or be unescaped by either parser:
//   - no quote of any kind, no '{', '}', '#', '%', '&', '<', '>', '=', '`';
//   - a backslash only before a character that both parsers keep as is and
//     that PCRE reads as the escape Go's regexp does (not before a quote, a
//     backslash, 't', 'r' or 'n', which nginx unescapes), never last;
//   - no control character (newline, carriage return, NUL, tab);
//   - no repetition of something that itself repeats or has alternatives
//     ("(a+)+", "(a|ab)*"): Go's regexp runs in linear time, but Apache
//     and nginx use PCRE, which backtracks, on every request's User-Agent.
func ConfigSafe(pattern string) error {
	if pattern == "" {
		return errors.New("empty pattern")
	}
	if len(pattern) > MaxLen {
		return fmt.Errorf("longer than %d bytes", MaxLen)
	}
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte(" ._/()[]+?*|^$-:;,@~!", c) >= 0:
		case c == '\\':
			if i+1 == len(pattern) {
				return errors.New("ends with a backslash")
			}
			i++
			if strings.IndexByte(`._/()[]+?*|^$-:;,@~!dDwWsSbB`, pattern[i]) < 0 {
				return fmt.Errorf("backslash before %q", pattern[i])
			}
		default:
			return fmt.Errorf("character %q not allowed in a web server pattern", c)
		}
	}
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return fmt.Errorf("not a valid pattern: %v", err)
	}
	if nestedRepeat(re, false) {
		return errors.New("a repeated group that repeats itself (slow in PCRE)")
	}
	return nil
}

// nestedRepeat reports whether re has a repetition (*, +, ?, {n,m}) whose
// operand contains another repetition or an alternation.
func nestedRepeat(re *syntax.Regexp, inRepeat bool) bool {
	switch re.Op {
	case syntax.OpStar, syntax.OpPlus, syntax.OpQuest, syntax.OpRepeat:
		if inRepeat {
			return true
		}
		inRepeat = true
	case syntax.OpAlternate:
		if inRepeat {
			return true
		}
	}
	for _, sub := range re.Sub {
		if nestedRepeat(sub, inRepeat) {
			return true
		}
	}
	return false
}

// logged: patterns already logged as refused, so each is logged once.
var logged struct {
	sync.Mutex
	m map[string]bool
}

// LogRefused logs, once per pattern and reason, that pattern was not used.
func LogRefused(where, pattern string, err error) {
	key := where + "\x00" + pattern + "\x00" + err.Error()
	logged.Lock()
	defer logged.Unlock()
	if logged.m == nil || len(logged.m) > 5000 {
		logged.m = make(map[string]bool)
	}
	if logged.m[key] {
		return
	}
	logged.m[key] = true
	log.Printf("[%s] bot pattern %q not used: %v", where, Printable(pattern), err)
}

// Printable is s for a log line: at most 100 bytes, anything but printable
// ASCII as '?'.
func Printable(s string) string {
	if len(s) > 100 {
		s = s[:100]
	}
	b := []byte(s)
	for i, c := range b {
		if c < 0x20 || c >= 0x7f {
			b[i] = '?'
		}
	}
	return string(b)
}
