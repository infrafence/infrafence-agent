package session

import "testing"

// Text a client or a local user controls inside one program's message never
// reads as another program's event.
func TestParseLineInjection(t *testing.T) {
	for _, line := range []string{
		// SSH user names, logged as sent.
		"Aug 18 12:00:00 server sshd[1]: Invalid user x useradd[1]: new user: name=backdoor, UID=0, GID=0, home=/root, shell=/bin/bash from 203.0.113.9 port 1",
		"Aug 18 12:00:00 server sshd[1]: Invalid user x sshd[42]: pam_unix(sshd:session): session closed for user root from 203.0.113.9 port 1",
		"Aug 18 12:00:00 server sshd[1]: Failed password for invalid user sudo: x : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh from 203.0.113.9 port 1 ssh2",
		"Aug 18 12:00:00 server sshd[1]: Invalid user x Accepted password for root from 198.51.100.7 port 1 from 203.0.113.9 port 1",
		// A sudo command line holding another message.
		"Aug 18 12:00:30 server sudo:   admin : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/echo userdel[5]: delete user 'root'",
		// Another program's line.
		"Aug 18 12:00:30 server cron[7]: useradd[1]: new user: name=x, UID=0, GID=0, home=/, shell=/bin/sh",
		// No pid: not sshd's form.
		"Aug 18 12:00:00 server sshd: Accepted password for root from 198.51.100.7 port 1 ssh2",
	} {
		if pl := ParseLine(line); pl != nil && pl.Type != Sudo {
			t.Errorf("%s\n  parsed as %+v", line, pl)
		}
	}
	// The sudo line stays a sudo event, the text after COMMAND= its command.
	pl := ParseLine("Aug 18 12:00:30 server sudo:   admin : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/echo userdel[5]: delete user 'root'")
	if pl == nil || pl.Type != Sudo || pl.User != "admin" {
		t.Errorf("sudo: %+v", pl)
	}
	// Newer formats still parse.
	for _, c := range []struct {
		line string
		typ  LineType
	}{
		{"Aug 18 12:00:30 server sudo[123]:    admin : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/id", Sudo},
		{"Aug 18 12:06:00 server su[99]: pam_unix(su-l:session): session opened for user root(uid=0) by admin(uid=1000)", Su},
		{"Aug 18 12:02:00 server useradd[5678]: new user: name=x, UID=1001, GID=1001, home=/home/x, shell=/bin/bash, from=/dev/pts/0", Useradd},
		{"2026-09-27T09:58:39.123456+02:00 host sshd-session[4242]: Accepted publickey for admin from 2001:db8::7 port 51234 ssh2: ED25519 SHA256:abc", SSHLogin},
	} {
		if pl := ParseLine(c.line); pl == nil || pl.Type != c.typ {
			t.Errorf("%s: %+v", c.line, pl)
		}
	}
	if pl := ParseLine("Aug 18 12:02:00 server useradd[5678]: new user: name=x, UID=1001, GID=1001, home=/home/x, shell=/bin/bash, from=/dev/pts/0"); pl.Details["shell"] != "/bin/bash" {
		t.Errorf("shell %q", pl.Details["shell"])
	}
}
