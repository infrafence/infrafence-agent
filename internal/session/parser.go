package session

import (
	"net"
	"regexp"
	"strconv"
	"strings"

	"github.com/infrafence/infrafence-agent/internal/loginhistory"
)

// LineType identifies the kind of auth.log event parsed.
type LineType int

const (
	SSHLogin  LineType = iota // Accepted password/publickey for user from IP port N
	SSHLogout                 // pam_unix(sshd:session): session closed for user
	Sudo                      // sudo: user : TTY=... ; PWD=... ; USER=... ; COMMAND=...
	Useradd                   // useradd[pid]: new user: name=...
	Userdel                   // userdel[pid]: delete user 'name'
	Passwd                    // passwd: pam_unix(passwd:chauthtok): password changed for user
	Crontab                   // crontab[pid]: (user) REPLACE/DELETE/LIST
	Su                        // su: pam_unix(su:session): session opened for user X by Y
)

// ParsedLine contains the structured fields extracted from one auth.log line.
type ParsedLine struct {
	Type       LineType
	PID        string            // sshd PID for login/logout; process PID for others
	User       string            // primary user (logged-in user, sudo actor, etc.)
	IP         string            // source IP (SSH only)
	Port       int               // source port (SSH only)
	Method     string            // "password" or "publickey" (SSH login only)
	KeyType    string            // "ED25519", "RSA"... (publickey login only)
	KeyFP      string            // "SHA256:..." (publickey login only)
	TTY        string            // sudo TTY (e.g. "pts/0")
	PWD        string            // sudo working directory
	TargetUser string            // sudo target user; su target user
	ByUser     string            // su: user who initiated the su
	Command    string            // sudo COMMAND field
	Details    map[string]string // useradd fields: name, UID, GID, home, shell
	Raw        string            // original log line
}

// Each pattern applies to the message of one program only (its syslog tag)
// and is anchored at the start of that message: a client controls text in
// many log messages (the user name of sshd's "Invalid user NAME from ...",
// a sudo command line), so "useradd[1]: new user: ..." written inside
// another program's message is no account creation.
var (
	// SSH login (sshd, sshd-session): Accepted METHOD for USER from IP port
	// PORT, for a key followed by "ssh2: ED25519 SHA256:..." (type,
	// fingerprint).
	reSSHLogin = regexp.MustCompile(
		`^Accepted (\w+) for (\S+) from ([0-9A-Fa-f:.]+) port (\d+)(?: ssh2)?(?:: ([A-Z0-9-]+(?:-CERT)?) ((?:SHA256|MD5):\S+))?`,
	)

	// SSH logout (sshd, sshd-session): pam_unix(sshd:session): session closed for user USER
	reSSHLogout = regexp.MustCompile(
		`^pam_unix\(sshd:session\): session closed for user (\S+)$`,
	)

	// Sudo (sudo): USER : TTY=... ; PWD=... ; USER=... ; COMMAND=...
	reSudo = regexp.MustCompile(
		`^\s*(\S+)\s+: TTY=(\S+) ; PWD=([^;]+) ; USER=(\S+) ; COMMAND=(.*)`,
	)

	// Useradd (useradd): new user: name=NAME, UID=N, GID=N, home=PATH, shell=SHELL
	reUseradd = regexp.MustCompile(
		`^new user: name=(\S+), UID=(\d+), GID=(\d+), home=([^,]+), shell=([^,\s]+)`,
	)

	// Userdel (userdel): delete user 'NAME'
	reUserdel = regexp.MustCompile(
		`^delete user '(\S+)'$`,
	)

	// Passwd (passwd): pam_unix(passwd:chauthtok): password changed for USER
	rePasswd = regexp.MustCompile(
		`^pam_unix\(passwd:chauthtok\): password changed for (\S+)$`,
	)

	// Crontab (crontab): (USER) REPLACE|DELETE|LIST
	reCrontab = regexp.MustCompile(
		`^\((\S+)\) (REPLACE|DELETE|LIST)`,
	)

	// Su (su): pam_unix(su:session): session opened for user USER by BYUSER(uid=N)
	reSu = regexp.MustCompile(
		`^pam_unix\(su(?:-l)?:session\): session opened for user (\S+) by (\S+)\(uid=\d+\)`,
	)
)

// splitTag splits a syslog tag ("sshd[42]", "sudo") into the program and
// its pid.
func splitTag(tag string) (prog, pid string) {
	prog, rest, found := strings.Cut(tag, "[")
	if !found {
		return tag, ""
	}
	pid, ok := strings.CutSuffix(rest, "]")
	if !ok {
		return tag, ""
	}
	for _, c := range pid {
		if c < '0' || c > '9' {
			return tag, ""
		}
	}
	return prog, pid
}

// ParseLine reads one syslog-format line and returns its event, or nil.
func ParseLine(line string) *ParsedLine {
	tag, msg, ok := loginhistory.SyslogMessage(line)
	if !ok {
		return nil
	}
	prog, pid := splitTag(tag)
	switch prog {
	case "sshd", "sshd-session":
		if pid == "" {
			return nil
		}
		if m := reSSHLogin.FindStringSubmatch(msg); m != nil {
			ip := net.ParseIP(m[3])
			if ip == nil {
				return nil
			}
			if v4 := ip.To4(); v4 != nil {
				ip = v4
			}
			port, _ := strconv.Atoi(m[4])
			return &ParsedLine{
				Type:    SSHLogin,
				PID:     pid,
				Method:  m[1],
				User:    m[2],
				IP:      ip.String(),
				Port:    port,
				KeyType: m[5],
				KeyFP:   m[6],
				Raw:     line,
			}
		}
		if m := reSSHLogout.FindStringSubmatch(msg); m != nil {
			return &ParsedLine{Type: SSHLogout, PID: pid, User: m[1], Raw: line}
		}

	case "sudo":
		if m := reSudo.FindStringSubmatch(msg); m != nil {
			return &ParsedLine{
				Type:       Sudo,
				User:       m[1],
				TTY:        m[2],
				PWD:        strings.TrimSpace(m[3]),
				TargetUser: m[4],
				Command:    strings.TrimSpace(m[5]),
				Raw:        line,
			}
		}

	case "useradd":
		if m := reUseradd.FindStringSubmatch(msg); m != nil {
			return &ParsedLine{
				Type: Useradd,
				PID:  pid,
				Details: map[string]string{
					"name":  strings.TrimSuffix(m[1], ","),
					"UID":   m[2],
					"GID":   m[3],
					"home":  strings.TrimSpace(m[4]),
					"shell": m[5],
				},
				Raw: line,
			}
		}

	case "userdel":
		if m := reUserdel.FindStringSubmatch(msg); m != nil {
			return &ParsedLine{Type: Userdel, PID: pid, User: m[1], Raw: line}
		}

	case "passwd":
		if m := rePasswd.FindStringSubmatch(msg); m != nil {
			return &ParsedLine{Type: Passwd, User: m[1], Raw: line}
		}

	case "crontab":
		if m := reCrontab.FindStringSubmatch(msg); m != nil {
			return &ParsedLine{Type: Crontab, PID: pid, User: m[1], Raw: line}
		}

	case "su":
		if m := reSu.FindStringSubmatch(msg); m != nil {
			return &ParsedLine{Type: Su, User: m[1], ByUser: m[2], Raw: line}
		}
	}
	return nil
}
