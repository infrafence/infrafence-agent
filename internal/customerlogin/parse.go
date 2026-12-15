// Package customerlogin knows the addresses the server's customers recently
// logged in from (hosting panel, webmail, mail, FTP), so a first suspicion
// does not ban one of them.
//
// It is the weaker sibling of internal/loginhistory (SSH): whoever logs in
// over SSH administers the server, while anyone can own a mailbox, or guess
// the password of one. See Store for what the protection does not cover.
package customerlogin

import (
	"net"
	"regexp"
	"strings"

	"github.com/infrafence/infrafence-agent/internal/loginhistory"
)

// Login is one successful login. Service: cpanel, whm, webmail,
// directadmin, imap, pop3, managesieve, submission, smtp or ftp.
type Login struct {
	IP      string
	User    string
	Service string
}

// Every pattern covers the whole message, from the first character the
// server writes itself: a client chooses the user name, the HELO name and
// the mail subject these lines quote, and none of them may make a line read
// as a login, nor move the address. User names with a space are refused.
const (
	reIP   = `([0-9A-Fa-f:.]{2,45})`
	reUser = `([^\s<>\[\]()'",]{1,128})`
)

var (
	// "[2026-12-12 21:45:17 +0100] info [whostmgrd] 203.0.113.5 NEW
	// reseller:<session> address=203.0.113.5,app=whostmgrd,creator=reseller,
	// method=handle_form_login,path=form,possessed=0"
	reCPanelNew = regexp.MustCompile(`^\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d [+-]\d{4}\] info \[(cpaneld|whostmgrd|webmaild)\] ` + reIP + ` NEW ([^\s:,=]{1,128}):\S+ (\S+)$`)
	// "[2026-12-12 21:45:17 +0100] info [webmaild] 203.0.113.5 -
	// bob@example.com "POST /login/?login_only=1 HTTP/1.1" FAILED LOGIN
	// webmaild: user password incorrect"
	reCPanelFail = regexp.MustCompile(`^\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d [+-]\d{4}\] info \[(?:cpaneld|whostmgrd|webmaild)\] ` + reIP + ` - (\S{0,128}) ".*" FAILED LOGIN `)

	// "2026:12:12-21:45:17: '203.0.113.5' successful login to 'bob' via
	// 'admin' after 2 attempts" (the last two parts optional).
	reDirectAdmin = regexp.MustCompile(`^\d{4}:\d\d:\d\d-\d\d:\d\d:\d\d: '` + reIP + `' successful (?:login|Basic Auth/API login) to '` + reUser + `'(?: via '` + reUser + `')?(?: after \d+ attempts?)?$`)
	// "... '203.0.113.5' 3 failed login attempts. Account 'bob'", before:
	// "... 3 failed login attempt on account 'bob'".
	reDirectAdminFail = regexp.MustCompile(`^\d{4}:\d\d:\d\d-\d\d:\d\d:\d\d: '` + reIP + `' \d+ failed login attempts?(?:\. Account| on account) '([^']{0,128})'`)

	// "imap-login: Login: user=<bob@example.com>, method=PLAIN,
	// rip=203.0.113.5, lip=..." ("Logged in" from Dovecot 2.4; "Info: " in
	// Dovecot's own log file).
	reDovecot     = regexp.MustCompile(`^(imap|pop3|managesieve|submission)-login: (?:Info: )?(?:Login|Logged in): user=<` + reUser + `>, method=[A-Za-z0-9-]{1,32}, rip=` + reIP + `, lip=`)
	reDovecotFile = regexp.MustCompile(`^(?:[A-Z][a-z]{2} [ \d]\d|\d{4}-\d\d-\d\d) \d\d:\d\d:\d\d (.*)$`)

	// "8F0C61A2B3: client=unknown[203.0.113.5], sasl_method=LOGIN,
	// sasl_username=bob@example.com"
	rePostfix = regexp.MustCompile(`^(?:[0-9A-Za-z]{6,32}|NOQUEUE): client=[^\s\[\],]{1,255}\[` + reIP + `\](?::\d+)?, sasl_method=[A-Za-z0-9-]{1,32}, sasl_username=` + reUser + `(?:, sasl_sender=\S*)?$`)

	// "2026-12-12 21:45:17 1tLxyz-000abc-1X <= bob@example.com
	// H=(laptop) [203.0.113.5]:52114 P=esmtpsa X=TLS1.3:... CV=no
	// A=dovecot_login:bob@example.com S=1234 ...": a message accepted from
	// an authenticated client ("a" at the end of P=).
	reExim = regexp.MustCompile(`^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?(?: [+-]\d{4})?(?: \[\d+\])? [0-9A-Za-z]{6}-[0-9A-Za-z]{6,11}-[0-9A-Za-z]{2,4} <= [^\s"\\]+ ` +
		`H=(?:[^\s()\[\]]+ )?(?:\((?:[^\s()\[\]]*|\[[0-9A-Fa-f:.]+\])\) )?\[` + reIP + `\](?::\d+)?(?: I=\[[0-9A-Fa-f:.]+\](?::\d+)?)? ` +
		`P=(?:e?smtps?a|asmtp)(?: L\.?)?(?: X=\S+)?(?: CV=\S+)? A=[A-Za-z0-9_]{1,64}:` + reUser + `((?: \S.*)?)$`)
	reBracketAddr = regexp.MustCompile(`\[([0-9A-Fa-f:.]{2,45})\]`)

	// vsftpd: `[pid 3] [bob] OK LOGIN: Client "203.0.113.5"` (an anonymous
	// login goes on with `, anon password "..."`).
	reVsftpd     = regexp.MustCompile(`^(?:\[pid \d+\] )?\[` + reUser + `\] OK LOGIN: Client "` + reIP + `"$`)
	reVsftpdFile = regexp.MustCompile(`^[A-Z][a-z]{2} [A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d \d{4} (\[pid \d+\] .*)$`)
	// ProFTPD: "srv (client.example[203.0.113.5]): USER bob: Login
	// successful." ("ANON ..." for an anonymous one).
	reProftpd     = regexp.MustCompile(`^\S+ \([^\s\[\]()]*\[` + reIP + `\]\)(?: -|:) USER ` + reUser + `: Login successful\.$`)
	reProftpdFile = regexp.MustCompile(`^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d+ \S+ proftpd\[\d+\]:? (.*)$`)
	// Pure-FTPd: "(?@203.0.113.5) [INFO] bob@example.com is now logged in"
	rePureFTPd = regexp.MustCompile(`^\((?:[^\s()]{1,128})@` + reIP + `\) \[INFO\] ` + reUser + ` is now logged in$`)
)

var cpanelServices = map[string]string{"cpaneld": "cpanel", "whostmgrd": "whm", "webmaild": "webmail"}

// ParseCPanelSession reads a line of cPanel's session_log. Only a session a
// login form created counts (method=handle_form_login). cpsrvd also writes a
// NEW line for a wrong password (method=badpass) and for sessions nobody
// typed a password for: an administrator opening a customer's account
// (handle_auth_transfer, possessed=1), one made through the API
// (create_user_session). The session id is never kept.
func ParseCPanelSession(line string) (Login, bool) {
	m := reCPanelNew.FindStringSubmatch(line)
	if m == nil {
		return Login{}, false
	}
	attrs := map[string]string{}
	for _, f := range strings.Split(m[4], ",") {
		k, v, ok := strings.Cut(f, "=")
		if _, dup := attrs[k]; !ok || dup {
			return Login{}, false
		}
		attrs[k] = v
	}
	if attrs["method"] != "handle_form_login" || attrs["app"] != m[1] || attrs["address"] != m[2] {
		return Login{}, false
	}
	if p, ok := attrs["possessed"]; ok && p != "0" {
		return Login{}, false
	}
	if c, ok := attrs["creator"]; ok && c != m[3] {
		return Login{}, false
	}
	return login(m[2], m[3], cpanelServices[m[1]])
}

// ParseCPanelFailure reads a failed login of cPanel's login_log.
func ParseCPanelFailure(line string) (ip, user string, ok bool) {
	return failure(reCPanelFail.FindStringSubmatch(line))
}

// ParseDirectAdmin reads a login of DirectAdmin's login.log. With "via" the
// user is the one who typed the password (Login As).
func ParseDirectAdmin(line string) (Login, bool) {
	m := reDirectAdmin.FindStringSubmatch(line)
	if m == nil {
		return Login{}, false
	}
	user := m[2]
	if m[3] != "" {
		user = m[3]
	}
	return login(m[1], user, "directadmin")
}

// ParseDirectAdminFailure reads a failed login of DirectAdmin's login.log.
func ParseDirectAdminFailure(line string) (ip, user string, ok bool) {
	return failure(reDirectAdminFail.FindStringSubmatch(line))
}

// ParseSyslog reads a login of Dovecot, Postfix or an FTP server from a
// syslog-format line. Any local program can write such a line through syslog
// (a customer's PHP script too), so the caller passes only lines whose
// sender journald vouches for, never those of a log file.
func ParseSyslog(line string) (Login, bool) {
	tag, msg, ok := loginhistory.SyslogMessage(line)
	if !ok {
		return Login{}, false
	}
	prog, _, _ := strings.Cut(tag, "[")
	switch {
	case prog == "dovecot":
		return parseDovecot(msg)
	case strings.HasPrefix(prog, "postfix/") && strings.HasSuffix(prog, "smtpd"):
		if m := rePostfix.FindStringSubmatch(msg); m != nil {
			return login(m[1], m[2], "smtp")
		}
	case prog == "vsftpd" || prog == "proftpd" || prog == "pure-ftpd":
		return parseFTP(prog, msg)
	}
	return Login{}, false
}

// ParseOwnLog reads a login from a log file Exim, Dovecot, vsftpd or
// ProFTPD writes itself (no syslog in between).
func ParseOwnLog(line string) (Login, bool) {
	switch {
	case strings.Contains(line, " A="):
		return parseExim(line)
	case strings.Contains(line, "-login: "):
		if m := reDovecotFile.FindStringSubmatch(line); m != nil {
			return parseDovecot(m[1])
		}
	case strings.Contains(line, "OK LOGIN"):
		if m := reVsftpdFile.FindStringSubmatch(line); m != nil {
			return parseFTP("vsftpd", m[1])
		}
	case strings.Contains(line, "Login successful"):
		if m := reProftpdFile.FindStringSubmatch(line); m != nil {
			return parseFTP("proftpd", m[1])
		}
	}
	return Login{}, false
}

func parseDovecot(msg string) (Login, bool) {
	m := reDovecot.FindStringSubmatch(msg)
	if m == nil {
		return Login{}, false
	}
	return login(m[3], m[2], m[1])
}

func parseExim(line string) (Login, bool) {
	m := reExim.FindStringSubmatch(line)
	if m == nil {
		return Login{}, false
	}
	// With helo_accept_junk_hosts (cPanel can set it) a HELO name may hold
	// spaces and brackets, and so a whole forged "[address] P=esmtpsa
	// A=...". The client's real address then follows: refused when another
	// address or protocol comes after the login. (A quoted sender address
	// may hold one too, also from a local script's sendmail -f: the pattern
	// takes no quoted sender.)
	if strings.Contains(m[3], " P=") {
		return Login{}, false
	}
	for _, b := range reBracketAddr.FindAllStringSubmatch(m[3], -1) {
		if net.ParseIP(b[1]) != nil {
			return Login{}, false
		}
	}
	return login(m[1], m[2], "smtp")
}

func parseFTP(prog, msg string) (Login, bool) {
	var ip, user string
	switch prog {
	case "vsftpd":
		if m := reVsftpd.FindStringSubmatch(msg); m != nil {
			user, ip = m[1], m[2]
		}
	case "proftpd":
		if m := reProftpd.FindStringSubmatch(msg); m != nil {
			ip, user = m[1], m[2]
		}
	case "pure-ftpd":
		if m := rePureFTPd.FindStringSubmatch(msg); m != nil {
			ip, user = m[1], m[2]
		}
	}
	// Anyone can log in as these.
	if u := strings.ToLower(user); u == "" || u == "ftp" || u == "anonymous" {
		return Login{}, false
	}
	return login(ip, user, "ftp")
}

func login(ip, user, service string) (Login, bool) {
	if ip = normIP(ip); ip == "" || user == "" {
		return Login{}, false
	}
	return Login{IP: ip, User: user, Service: service}, true
}

func failure(m []string) (ip, user string, ok bool) {
	if m == nil {
		return "", "", false
	}
	if ip = normIP(m[1]); ip == "" {
		return "", "", false
	}
	if user = m[2]; user == "-" {
		user = ""
	}
	return ip, user, true
}

// normIP returns a public address in its canonical form, "" for anything
// else: a login through the server itself (webmail, a proxy) or the local
// network says nothing, and those addresses are never banned anyway.
func normIP(s string) string {
	p := net.ParseIP(s)
	if p == nil || p.IsUnspecified() || p.IsLoopback() || p.IsPrivate() || p.IsLinkLocalUnicast() || p.IsMulticast() {
		return ""
	}
	if v4 := p.To4(); v4 != nil {
		return v4.String()
	}
	return p.String()
}
