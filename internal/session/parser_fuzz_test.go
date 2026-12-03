package session

import (
	"net"
	"strings"
	"testing"
)

// FuzzSessionParseLine: no panic; an SSH login's address is canonical; a
// client-chosen user name inside sshd's "Invalid user" message is never an
// event.
func FuzzSessionParseLine(f *testing.F) {
	for _, s := range []string{
		"x useradd[1]: new user: name=backdoor, UID=0, GID=0, home=/root, shell=/bin/bash",
		"x sshd[42]: pam_unix(sshd:session): session closed for user root",
		"Aug 18 12:00:00 server sshd[42]: Accepted password for admin from 1.2.3.4 port 22222 ssh2",
		"Aug 18 12:00:30 server sudo: admin : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if pl := ParseLine(s); pl != nil && pl.Type == SSHLogin {
			if p := net.ParseIP(pl.IP); p == nil {
				t.Fatalf("address %q", pl.IP)
			}
		}
		u := strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, s)
		line := "Aug 18 12:00:00 server sshd[1]: Invalid user " + u + " from 203.0.113.9 port 1"
		if pl := ParseLine(line); pl != nil {
			t.Fatalf("user %q gave %+v", u, pl)
		}
	})
}
