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
