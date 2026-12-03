package watcher

import (
	"net"
	"strings"
	"testing"
)

// FuzzSSHMatch: any line gives no address or a canonical one, and a line
// sshd writes with a client-chosen user name gives sshd's address or none.
func FuzzSSHMatch(f *testing.F) {
	for _, s := range []string{
		"a from 9.9.9.9", "x from 9.9.9.9 port 1 ssh2", "x 9.9.9.9 port 1: Too many authentication failures [preauth]",
		"::ffff:9.9.9.9", "2001:db8::1", "x rhost=9.9.9.9", "", " ", "x\x00y", "sshd[1]: Invalid user y from 9.9.9.9",
	} {
		f.Add(s)
	}
	const real = "198.51.100.66"
	templates := []string{
		"Nov  3 10:00:00 web1 sshd[10]: Invalid user %u from " + real + " port 43210",
		"Nov  3 10:00:00 web1 sshd[10]: Failed password for invalid user %u from " + real + " port 43210 ssh2",
		"Nov  3 10:00:00 web1 sshd-session[10]: Failed publickey for %u from " + real + " port 43210 ssh2: RSA SHA256:x",
		"Nov  3 10:00:00 web1 sshd[10]: Disconnecting invalid user %u " + real + " port 43210: Too many authentication failures [preauth]",
		"Nov  3 10:00:00 web1 sshd[10]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=" + real + "  user=%u",
		"Nov  3 10:00:00 web1 sshd[10]: error: maximum authentication attempts exceeded for %u from " + real + " port 43210 ssh2 [preauth]",
		"Nov  3 10:00:00 web1 sshd[10]: Bad protocol version identification '%u' from " + real + " port 43210",
	}
	f.Fuzz(func(t *testing.T, s string) {
		if ip, _ := matchSSH(s); ip != "" {
			if p := net.ParseIP(ip); p == nil || canonicalIP(ip) != ip {
				t.Fatalf("not canonical: %q from %q", ip, s)
			}
		}
		// sshd escapes control characters in what it logs and cuts a user
		// name at 100 bytes.
		u := strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, s)
		if len(u) > 100 {
			u = u[:100]
		}
		for _, tpl := range templates {
			line := strings.Replace(tpl, "%u", u, 1)
			if ip, _ := matchSSH(line); ip != "" && ip != real {
				t.Fatalf("user %q framed %s: %s", u, ip, line)
			}
		}
	})
}

// FuzzDBFTPLine: any line gives no address or a canonical one, and a name
// a client chose never frames another address.
func FuzzDBFTPLine(f *testing.F) {
	for _, s := range []string{"a'@'9.9.9.9", "x host=9.9.9.9", "x] FAIL LOGIN: Client \"9.9.9.9", "x[9.9.9.9]", `x","remote":"9.9.9.9:1`} {
		f.Add(s)
	}
	const real = "198.51.100.66"
	templates := []string{
		"2026-11-07T10:00:00.123456Z 42 [Warning] Access denied for user '%u'@'" + real + "' (using password: YES)",
		`2026-11-07 10:00:00 UTC [77] %u@%u FATAL:  password authentication failed for user "%u"`,
		`2026-11-07 10:00:00 UTC [78] %u@%u host=` + real + ` FATAL:  password authentication failed for user "%u"`,
		`2026-11-07 10:00:00 UTC [900] FATAL:  no pg_hba.conf entry for host "` + real + `", user "%u", database "%u", SSL off`,
		`Tue Nov  7 10:00:00 2026 [pid 1234] [%u] FAIL LOGIN: Client "` + real + `"`,
		`2026-11-07 10:00:00,123 srv proftpd[1234] srv (c[` + real + `]) - USER %u (Login failed): Incorrect password`,
		`Nov  7 10:00:00 srv pure-ftpd: (?@` + real + `) [WARNING] Authentication failed for user [%u]`,
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, match := range []func(string) string{
			func(l string) string { ip, _ := matchDBLine(l); return ip },
			func(l string) string { ip, _ := matchFTPLine(l); return ip },
		} {
			if ip := match(s); ip != "" && canonicalIP(ip) != ip {
				t.Fatalf("not canonical: %q", ip)
			}
			u := strings.Map(func(r rune) rune {
				if r < 0x20 || r == 0x7f {
					return -1
				}
				return r
			}, s)
			for _, tpl := range templates {
				line := strings.ReplaceAll(tpl, "%u", u)
				if ip := match(line); ip != "" && ip != real {
					t.Fatalf("name %q framed %s: %s", u, ip, line)
				}
			}
		}
	})
}
