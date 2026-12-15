package webserver

import (
	"strings"
	"testing"

	"github.com/infrafence/infrafence-agent/internal/uapattern"
)

// maliciousPatterns would, written as is, end the quoted string, the
// directive or the line in an Apache or nginx configuration, or match
// every visitor.
var maliciousPatterns = []string{
	"XBot\" x=1\nErrorLog \"|/bin/sh -c 'id>/root/p'\"\n#",
	"XBot\"\nErrorLog \"|/bin/sh -c id\"",
	"XBot\r\nErrorLog \"|id\"",
	`XBot"`,
	`XBot'`,
	`XBot\`,
	`XBot\"`,
	`XBot\\`,
	`XBot\n`,
	`XBot\t`,
	"XBot\x00",
	"XBot\tX",
	"XBot}",
	"XBot{2}",
	"XBot\" 1; default 1; \"",
	"XBot;}\nserver{",
	"XBot#",
	"XBot${APACHE_LOG_DIR}",
	"XBot%{ENV}",
	"XBot<If",
	"XBot`id`",
	"Mozilla",
	`Mozilla\/5\.0`,
	"AppleWebKit",
	"Safari",
	".*",
	"x|",
	"éBot",
}

func TestGeneratorsDropMaliciousPatterns(t *testing.T) {
	for _, p := range maliciousPatterns {
		for _, isRegex := range []bool{true, false} {
			fps := []UAFingerprint{{Pattern: p, IsRegex: isRegex}}
			if got := generateNginxBlocklist(fps); got != "" {
				t.Errorf("nginx: %q (regex %v) written:\n%s", p, isRegex, got)
			}
			if got := generateApacheConf(fps); got != apacheConfHeader {
				t.Errorf("apache: %q (regex %v) written:\n%s", p, isRegex, got)
			}
		}
	}
}

func TestGeneratorsKeepGoodPatterns(t *testing.T) {
	fps := []UAFingerprint{
		{Pattern: `GPTBot`, IsRegex: true},
		{Pattern: `AdsBot-Google([^-]|$)`, IsRegex: true},
		{Pattern: `^Mozilla\/5\.0 \(compatible; Yahoo`, IsRegex: true},
		{Pattern: "Meta-ExternalAgent"},
		{Pattern: "Some Bot 1.0"},
		{Pattern: "XBot\"\nErrorLog \"|id\"", IsRegex: true},
		{Pattern: "GPTBot", IsRegex: true}, // a duplicate
	}
	nginx := generateNginxBlocklist(fps)
	want := "\"~*GPTBot\"    1;\n" +
		"\"~*AdsBot-Google([^-]|$)\"    1;\n" +
		"\"~*^Mozilla\\/5\\.0 \\(compatible; Yahoo\"    1;\n" +
		"\"~*" + uapattern.NameExpr("Meta-ExternalAgent") + "\"    1;\n" +
		"\"~*" + uapattern.NameExpr("Some Bot 1.0") + "\"    1;\n"
	if nginx != want {
		t.Errorf("nginx:\n%s\nwant:\n%s", nginx, want)
	}
	if err := checkNginxBlocklist(nginx); err != nil {
		t.Error(err)
	}
	apache := generateApacheConf(fps)
	if n := strings.Count(apache, "SetEnvIfNoCase"); n != 5 {
		t.Errorf("apache: %d directives, want 5:\n%s", n, apache)
	}
	if err := checkApacheConf(apache); err != nil {
		t.Error(err)
	}
}

func TestCheckersRefuseForeignLines(t *testing.T) {
	for _, c := range []string{
		"\"~*GPTBot\"    1;\ndefault 1;\n",
		"~*GPTBot    1;\n",
		"\"~*GPT\"Bot\"    1;\n",
		"\"~*GPTBot\"    1;",
	} {
		if checkNginxBlocklist(c) == nil {
			t.Errorf("nginx blocklist accepted: %q", c)
		}
	}
	for _, c := range []string{
		apacheConfHeader + "SetEnvIfNoCase User-Agent \"GPTBot\" infrafence_blocked_ua=1\nErrorLog \"|id\"\n" + apacheConfFooter,
		apacheConfHeader + "SetEnvIfNoCase User-Agent \"GPTBot\" infrafence_blocked_ua=1\n",
		apacheConfHeader + "SetEnvIfNoCase User-Agent \"GPT\\tBot\" infrafence_blocked_ua=1\n" + apacheConfFooter,
		"ErrorLog \"|id\"\n" + apacheConfHeader,
		apacheConfHeader + apacheConfFooter,
	} {
		if checkApacheConf(c) == nil {
			t.Errorf("apache config accepted: %q", c)
		}
	}
	if checkApacheConf(apacheConfHeader) != nil || checkNginxBlocklist("") != nil {
		t.Error("an empty configuration is valid")
	}
}

// apacheArgs splits a configuration line as Apache does (ap_getword_conf):
// words separated by spaces, a quoted word ends at a quote not preceded by
// a backslash.
func apacheArgs(line string) []string {
	var args []string
	for {
		line = strings.TrimLeft(line, " \t")
		if line == "" {
			return args
		}
		if q := line[0]; q == '"' || q == '\'' {
			i := 1
			for i < len(line) && (line[i] != q || line[i-1] == '\\') {
				i++
			}
			args = append(args, strings.ReplaceAll(line[1:min(i, len(line))], `\`+string(q), string(q)))
			line = line[min(i+1, len(line)):]
			continue
		}
		i := strings.IndexAny(line, " \t")
		if i < 0 {
			i = len(line)
		}
		args = append(args, line[:i])
		line = line[i:]
	}
}

// nginxTokens splits text as nginx's ngx_conf_read_token does, with its
// unescaping of \" \' \\ \t \r \n.
func nginxTokens(text string) (tokens []string, ends int) {
	var cur strings.Builder
	in, quote := false, byte(0)
	flush := func() {
		if in {
			tokens = append(tokens, cur.String())
			cur.Reset()
			in = false
		}
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c == '\\' && i+1 < len(text) {
			in = true
			switch n := text[i+1]; n {
			case '"', '\'', '\\':
				cur.WriteByte(n)
			case 't':
				cur.WriteByte('\t')
			case 'r':
				cur.WriteByte('\r')
			case 'n':
				cur.WriteByte('\n')
			default:
				cur.WriteByte('\\')
				cur.WriteByte(n)
			}
			i++
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
				flush()
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote, in = c, true
		case ' ', '\t', '\r', '\n':
			flush()
		case ';', '{', '}':
			flush()
			ends++
		case '#':
			flush()
			for i < len(text) && text[i] != '\n' {
				i++
			}
		default:
			in = true
			cur.WriteByte(c)
		}
	}
	flush()
	return tokens, ends
}

func FuzzGenerateUAConfigs(f *testing.F) {
	for _, p := range maliciousPatterns {
		f.Add(p, true)
	}
	f.Add(`GPTBot`, true)
	f.Add(`AdsBot-Google([^-]|$)`, true)
	f.Add(`^Mozilla\/5\.0 \(compatible; Yahoo`, true)
	f.Add("Some Bot 1.0", false)
	f.Fuzz(func(t *testing.T, pattern string, isRegex bool) {
		fps := []UAFingerprint{{Pattern: pattern, IsRegex: isRegex}}

		// Apache: the header, then at most one SetEnvIfNoCase with exactly
		// its four words, then the <If> block.
		apache := generateApacheConf(fps)
		if err := checkApacheConf(apache); err != nil {
			t.Fatalf("%q: %v", pattern, err)
		}
		var setenv []string
		for _, line := range strings.Split(apache, "\n") {
			if strings.HasPrefix(line, "SetEnvIfNoCase") {
				setenv = append(setenv, line)
			}
		}
		if len(setenv) > 1 {
			t.Fatalf("%q: %d directives", pattern, len(setenv))
		}
		for _, line := range setenv {
			args := apacheArgs(line)
			if len(args) != 4 || args[1] != "User-Agent" || args[3] != "infrafence_blocked_ua=1" {
				t.Fatalf("%q: Apache reads %q", pattern, args)
			}
		}

		// nginx: one map entry (two words, one ';'), and the pattern nginx
		// reads is the one written.
		nginx := generateNginxBlocklist(fps)
		if err := checkNginxBlocklist(nginx); err != nil {
			t.Fatalf("%q: %v", pattern, err)
		}
		if nginx == "" {
			return
		}
		tokens, ends := nginxTokens(nginx)
		if len(tokens) != 2 || ends != 1 || tokens[1] != "1" {
			t.Fatalf("%q: nginx reads %q (%d ends)", pattern, tokens, ends)
		}
		if want := "~*" + strings.TrimSuffix(strings.TrimPrefix(nginx, "\"~*"), "\"    1;\n"); tokens[0] != want {
			t.Fatalf("%q: nginx unescapes it to %q", pattern, tokens[0])
		}
	})
}
