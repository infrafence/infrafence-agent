package watcher

import (
	"strings"
	"testing"
)

// Real sshd messages of OpenSSH 7.4 (RHEL 7), 8.x and 9.x (sshd-session),
// in the formats the agent reads: rsyslog's traditional and high-precision
// timestamps, and journalctl's short output.
func TestMatchSSHRealFormats(t *testing.T) {
	cases := []struct {
		line, ip, reason string
	}{
		{"Nov  3 10:00:00 web1 sshd[10]: Failed password for root from 203.0.113.7 port 52114 ssh2", "203.0.113.7", "brute_force_ssh"},
		{"Nov  3 10:00:00 web1 sshd[10]: Failed password for invalid user admin from 203.0.113.7 port 43210 ssh2", "203.0.113.7", "brute_force_ssh"},
		{"Nov  3 10:00:00 web1 sshd[10]: Failed publickey for root from 203.0.113.7 port 43210 ssh2: RSA SHA256:abcDEF123", "203.0.113.7", "brute_force_ssh"},
		{"Nov  3 10:00:00 web1 sshd[10]: Failed none for invalid user  from 203.0.113.7 port 43210 ssh2", "203.0.113.7", "brute_force_ssh"},
		{"Nov  3 10:00:00 web1 sshd[10]: Invalid user admin from 203.0.113.7 port 43210", "203.0.113.7", "brute_force_ssh"},
		{"Nov  3 10:00:00 web1 sshd[10]: Invalid user admin from 203.0.113.7", "203.0.113.7", "brute_force_ssh"},
		{"Nov  3 10:00:00 web1 sshd[10]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.7  user=root", "203.0.113.7", "brute_force_ssh"},
		{"Nov  3 10:00:00 web1 sshd[10]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.7", "203.0.113.7", "brute_force_ssh"},
		{"Nov  3 10:00:00 web1 sshd[10]: error: maximum authentication attempts exceeded for root from 203.0.113.7 port 43210 ssh2 [preauth]", "203.0.113.7", "brute_force_ssh"},
		{"Nov  3 10:00:00 web1 sshd[10]: error: maximum authentication attempts exceeded for invalid user x from 203.0.113.7 port 43210 ssh2 [preauth]", "203.0.113.7", "brute_force_ssh"},
		{"Nov  3 10:00:00 web1 sshd[10]: Received disconnect from 203.0.113.7 port 43210:3: com.jcraft.jsch.JSchException: Auth fail [preauth]", "203.0.113.7", "brute_force_ssh"},
		{"Nov  3 10:00:00 web1 sshd[10]: User root from 203.0.113.7 not allowed because not listed in AllowUsers", "203.0.113.7", "brute_force_ssh"},
		{"Nov  3 10:00:00 web1 sshd[10]: Disconnecting authenticating user root 203.0.113.7 port 43210: Too many authentication failures [preauth]", "203.0.113.7", "brute_force_ssh"},
		{"Nov  3 10:00:00 web1 sshd[10]: Disconnecting invalid user admin 203.0.113.7 port 43210: Too many authentication failures [preauth]", "203.0.113.7", "brute_force_ssh"},
		{"Nov  3 10:00:00 web1 sshd[10]: Did not receive identification string from 203.0.113.7 port 43210", "203.0.113.7", "brute_force_ssh_preauth"},
		{"Nov  3 10:00:00 web1 sshd[10]: Bad protocol version identification 'GET / HTTP/1.1' from 203.0.113.7 port 43210", "203.0.113.7", "brute_force_ssh_preauth"},
		{"Nov  3 10:00:00 web1 sshd[10]: Unable to negotiate with 203.0.113.7 port 43210: no matching key exchange method found. Their offer: diffie-hellman-group1-sha1 [preauth]", "203.0.113.7", "brute_force_ssh_preauth"},
		{"Nov  3 10:00:00 web1 sshd[10]: banner exchange: Connection from 203.0.113.7 port 43210: invalid format", "203.0.113.7", "brute_force_ssh_preauth"},
		{"Nov  3 10:00:00 web1 sshd[10]: ssh_dispatch_run_fatal: Connection from 203.0.113.7 port 43210: message authentication code incorrect [preauth]", "203.0.113.7", "brute_force_ssh_preauth"},
		{"Nov  3 10:00:00 web1 sshd[10]: Connection closed by 203.0.113.7 port 43210 [preauth]", "203.0.113.7", "brute_force_ssh_preauth"},
		{"Nov  3 10:00:00 web1 sshd[10]: fatal: Timeout before authentication for 203.0.113.7 port 43210", "203.0.113.7", "brute_force_ssh_preauth"},
		{"2026-11-03T10:00:00.123456+01:00 web1 sshd-session[10]: Invalid user admin from 203.0.113.7 port 43210", "203.0.113.7", "brute_force_ssh"},
		{"2026-11-03T10:00:00+0100 web1 sshd-session[10]: Failed password for root from 2001:db8::7 port 43210 ssh2", "2001:db8::7", "brute_force_ssh"},
		{"Nov  3 10:00:00 web1 sshd[10]: Failed password for root from ::ffff:203.0.113.7 port 43210 ssh2", "203.0.113.7", "brute_force_ssh"},
		{"Nov  3 10:00:00 web1 sshd[10]: Timeout before authentication for connection from 203.0.113.7 to 192.0.2.1, pid = 4242", "203.0.113.7", "brute_force_ssh_preauth"},
		// busybox syslogd puts the facility before the tag.
		{"Nov  3 10:00:00 web1 auth.info sshd[10]: Invalid user admin from 203.0.113.7 port 43210", "203.0.113.7", "brute_force_ssh"},
		// A bare message (a custom log or a test).
		{"Failed password for root from 203.0.113.7 port 4242 ssh2", "203.0.113.7", "brute_force_ssh"},

		// Not attacks, or not sshd's.
		{"Nov  3 10:00:00 web1 sshd[10]: Accepted publickey for root from 203.0.113.7 port 43210 ssh2", "", ""},
		{"Nov  3 10:00:00 web1 sshd[10]: Connection closed by authenticating user root 203.0.113.7 port 43210 [preauth]", "", ""},
		{"Nov  3 10:00:00 web1 sshd[10]: Disconnected from invalid user admin 203.0.113.7 port 43210 [preauth]", "", ""},
		{"Nov  3 10:00:00 web1 pure-ftpd: Failed password for root from 203.0.113.7 port 1 ssh2", "", ""},
		{"Nov  3 10:00:00 web1 CRON[1]: Invalid user x from 203.0.113.7 port 1", "", ""},
		{"Nov  3 10:00:00 web1 sshd[10]: Invalid user admin from not.an.ip port 43210", "", ""},
		// A tag that only ends in "sshd[pid]" (logger -t "x sshd").
		{"Dec  2 10:00:00 web1 x sshd[1]: Failed password for root from 203.0.113.7 port 1 ssh2", "", ""},
		{"Dec  2 10:00:00 web1 x[1] sshd[2]: Failed password for root from 203.0.113.7 port 1 ssh2", "", ""},
	}
	for _, c := range cases {
		ip, reason := matchSSH(c.line)
		if ip != c.ip || reason != c.reason {
			t.Errorf("%s\n  got (%q, %q), want (%q, %q)", c.line, ip, reason, c.ip, c.reason)
		}
	}
}

// A user name holding " from <ip>" (sshd logs user names as sent, spaces
// included) never frames that address: the address counted is sshd's, or
// none.
func TestMatchSSHCraftedUserNames(t *testing.T) {
	const real, victim = "198.51.100.66", "203.0.113.7"
	users := []string{
		"x from " + victim,
		"x from " + victim + " port 22",
		"x from " + victim + " port 22 ssh2",
		"x from " + victim + " port 22 ssh2: RSA SHA256:x",
		"x " + victim,
		"x " + victim + " port 1: Too many authentication failures [preauth]",
		"x from " + victim + " not allowed because x",
		"x rhost=" + victim,
		"x sshd[1]: Invalid user y from " + victim + " port 1",
		"invalid user y from " + victim,
	}
	templates := []string{
		"Nov  3 10:00:00 web1 sshd[10]: Invalid user %s from %s port 43210",
		"Nov  3 10:00:00 web1 sshd[10]: Failed password for invalid user %s from %s port 43210 ssh2",
		"Nov  3 10:00:00 web1 sshd[10]: Failed password for %s from %s port 43210 ssh2",
		"Nov  3 10:00:00 web1 sshd[10]: error: maximum authentication attempts exceeded for invalid user %s from %s port 43210 ssh2 [preauth]",
		"Nov  3 10:00:00 web1 sshd[10]: Disconnecting invalid user %s %s port 43210: Too many authentication failures [preauth]",
		"Nov  3 10:00:00 web1 sshd[10]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=%[2]s  user=%[1]s",
		"Nov  3 10:00:00 web1 sshd[10]: User %s from %s not allowed because not listed in AllowUsers",
	}
	for _, tpl := range templates {
		for _, u := range users {
			line := strings.Replace(strings.Replace(tpl, "%[2]s", real, 1), "%[1]s", u, 1)
			line = strings.Replace(line, "%s", u, 1)
			line = strings.Replace(line, "%s", real, 1)
			if ip, _ := matchSSH(line); ip == victim {
				t.Errorf("framed %s: %s", victim, line)
			} else if ip != "" && ip != real {
				t.Errorf("got %s: %s", ip, line)
			}
		}
	}
	// A plain user name still counts.
	if ip, _ := matchSSH("Nov  3 10:00:00 web1 sshd[10]: Invalid user oracle from " + real + " port 43210"); ip != real {
		t.Errorf("plain user: %q", ip)
	}
}
