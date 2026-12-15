package customerlogin

import "testing"

const ip = "203.0.113.5"

func TestParseCPanelSession(t *testing.T) {
	const at = "[2026-12-12 21:45:17 +0100] info "
	for _, c := range []struct{ line, user, service string }{
		{at + "[whostmgrd] 203.0.113.5 NEW examplereseller:aBcDeF0123456789 address=203.0.113.5,app=whostmgrd,creator=examplereseller,method=handle_form_login,path=form,possessed=0", "examplereseller", "whm"},
		{at + "[whostmgrd] 203.0.113.5 NEW examplereseller:aBcD address=203.0.113.5,app=whostmgrd,method=handle_form_login", "examplereseller", "whm"},
		{at + "[cpaneld] 203.0.113.5 NEW shop:aBcD address=203.0.113.5,app=cpaneld,creator=shop,method=handle_form_login,path=form,possessed=0", "shop", "cpanel"},
		{at + "[webmaild] 203.0.113.5 NEW bob@example.com:aBcD address=203.0.113.5,app=webmaild,creator=bob@example.com,method=handle_form_login,path=form,possessed=0", "bob@example.com", "webmail"},
		// A wrong password also makes a (pre-login) session.
		{at + "[whostmgrd] 203.0.113.5 NEW :aBcD address=203.0.113.5,app=whostmgrd,method=badpass", "", ""},
		{at + "[whostmgrd] 203.0.113.5 NEW root:aBcD address=203.0.113.5,app=whostmgrd,method=badpass", "", ""},
		// Nobody typed this account's password.
		{at + "[cpaneld] 203.0.113.5 NEW shop:aBcD address=203.0.113.5,app=cpaneld,creator=root,method=create_user_session,path=create_user_session,possessed=0", "", ""},
		{at + "[cpaneld] 203.0.113.5 NEW shop:aBcD address=203.0.113.5,app=cpaneld,creator=examplereseller,method=handle_auth_transfer,possessed=1", "", ""},
		{at + "[cpaneld] 203.0.113.5 NEW shop:aBcD address=203.0.113.5,app=cpaneld,creator=root,method=handle_form_login,possessed=1", "", ""},
		{at + "[security] internal NEW shop:aBcD address=203.0.113.5,app=cpaneld,method=handle_form_login", "", ""},
		{at + "[cpaneld] 203.0.113.5 PURGE shop:aBcD logout", "", ""},
		// Forged: another address, a repeated field, text around the line.
		{at + "[cpaneld] 198.51.100.9 NEW shop:aBcD address=203.0.113.5,app=cpaneld,method=handle_form_login", "", ""},
		{at + "[cpaneld] 203.0.113.5 NEW :x address=203.0.113.5,app=cpaneld,method=badpass,method=handle_form_login", "", ""},
		{at + "[cpaneld] 203.0.113.5 NEW x:y address=203.0.113.5,app=cpaneld,method=handle_form_login z", "", ""},
		{"x " + at + "[cpaneld] 203.0.113.5 NEW shop:aBcD address=203.0.113.5,app=cpaneld,method=handle_form_login", "", ""},
	} {
		check(t, c.line, c.user, c.service, ParseCPanelSession)
	}
	addr, user, ok := ParseCPanelFailure(at + `[webmaild] 203.0.113.5 - bob@example.com "POST /login/?login_only=1 HTTP/1.1" FAILED LOGIN webmaild: user password incorrect`)
	if !ok || addr != ip || user != "bob@example.com" {
		t.Errorf("login_log failure: %q %q %v", addr, user, ok)
	}
}

func TestParseDirectAdmin(t *testing.T) {
	for _, c := range []struct{ line, user, service string }{
		{"2026:12:12-21:45:17: '203.0.113.5' successful login to 'bob'", "bob", "directadmin"},
		{"2026:12:12-21:45:17: '203.0.113.5' successful login to 'bob' after 2 attempts", "bob", "directadmin"},
		{"2026:12:12-21:45:17: '203.0.113.5' successful login to 'bob' via 'admin' after 4 attempts", "admin", "directadmin"},
		{"2026:12:12-21:45:17: '203.0.113.5' 3 failed login attempts. Account 'x' successful login to 'bob''", "", ""},
		{"2026:12:12-21:45:17: '203.0.113.5' 3 failed login attempt on account '2026:12:12-21:45:17: '203.0.113.5' successful login to 'bob'", "", ""},
	} {
		check(t, c.line, c.user, c.service, ParseDirectAdmin)
	}
	for _, line := range []string{
		"2026:12:12-21:45:17: '203.0.113.5' 4 failed login attempts. Account 'bob'",
		"2026:12:12-21:45:17: '203.0.113.5' 4 failed login attempt on account 'bob'",
	} {
		if addr, user, ok := ParseDirectAdminFailure(line); !ok || addr != ip || user != "bob" {
			t.Errorf("%s: %q %q %v", line, addr, user, ok)
		}
	}
}

func TestParseSyslog(t *testing.T) {
	const at = "Dec 12 21:45:17 mx1 "
	for _, c := range []struct{ line, user, service string }{
		{at + "dovecot: imap-login: Login: user=<bob@example.com>, method=PLAIN, rip=203.0.113.5, lip=192.0.2.1, mpid=4242, TLS, session=<x>", "bob@example.com", "imap"},
		{at + "dovecot[812]: pop3-login: Logged in: user=<bob@example.com>, method=PLAIN, rip=::ffff:203.0.113.5, lip=192.0.2.1, mpid=4242", "bob@example.com", "pop3"},
		{at + "postfix/submission/smtpd[99]: 8F0C61A2B3: client=unknown[203.0.113.5], sasl_method=LOGIN, sasl_username=bob@example.com", "bob@example.com", "smtp"},
		{at + "pure-ftpd[7]: (?@203.0.113.5) [INFO] bob@example.com is now logged in", "bob@example.com", "ftp"},
		{at + "proftpd[7]: srv.example.com (client.example[203.0.113.5]): USER bob: Login successful.", "bob", "ftp"},
		{at + `vsftpd[7]: [bob] OK LOGIN: Client "203.0.113.5"`, "bob", "ftp"},
		// Failures, whatever the client's names say.
		{at + "dovecot: imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<x>, method=PLAIN, rip=203.0.113.5, lip=192.0.2.1", "", ""},
		{at + "dovecot: imap-login: Disconnected (auth failed, 1 attempts): user=<imap-login: Login: user=<x>, method=PLAIN, rip=203.0.113.5, lip=1>, method=PLAIN, rip=198.51.100.9, lip=192.0.2.1", "", ""},
		{at + "dovecot: imap-login: Login aborted: Connection closed (auth failed): user=<x>, method=PLAIN, rip=203.0.113.5, lip=192.0.2.1", "", ""},
		{at + "postfix/smtpd[99]: 8F0C61A2B3: client=unknown[203.0.113.5]", "", ""},
		{at + "postfix/smtpd[99]: NOQUEUE: reject: RCPT from unknown[203.0.113.5]: 554 5.7.1 <a>; helo=<client=x[203.0.113.5], sasl_method=LOGIN, sasl_username=b>", "", ""},
		{at + "pure-ftpd[7]: (?@203.0.113.5) [WARNING] Authentication failed for user [bob is now logged in]", "", ""},
		{at + "pure-ftpd[7]: (?@203.0.113.5) [INFO] Anonymous user logged in", "", ""},
		{at + "proftpd[7]: srv (client.example[203.0.113.5]): USER x: Login successful.: no such user found from client.example [203.0.113.5] to 192.0.2.1:21", "", ""},
		{at + "proftpd[7]: srv (client.example[203.0.113.5]): ANON ftp: Login successful.", "", ""},
		{at + `vsftpd[7]: [x] OK LOGIN: Client "203.0.113.5"] FAIL LOGIN: Client "198.51.100.9"`, "", ""},
		{at + `vsftpd[7]: [ftp] OK LOGIN: Client "203.0.113.5", anon password "x"`, "", ""},
		{at + "someapp[7]: imap-login: Login: user=<bob>, method=PLAIN, rip=203.0.113.5, lip=192.0.2.1", "", ""},
		// Through the server itself (webmail).
		{at + "dovecot: imap-login: Login: user=<bob@example.com>, method=PLAIN, rip=127.0.0.1, lip=127.0.0.1, mpid=1, secured", "", ""},
	} {
		check(t, c.line, c.user, c.service, ParseSyslog)
	}
}

func TestParseOwnLog(t *testing.T) {
	const ex = "2026-12-12 21:45:17 1tLxyz-000abc-1X <= "
	for _, c := range []struct{ line, user, service string }{
		{ex + `bob@example.com H=(laptop) [203.0.113.5]:52114 P=esmtpsa X=TLS1.3:TLS_AES_256_GCM_SHA384:256 CV=no A=dovecot_login:bob@example.com S=1234 id=1@example.com T="Hello" for c@example.net`, "bob@example.com", "smtp"},
		{ex + `bob@example.com H=dsl.example.net ([192.168.1.20]) [203.0.113.5]:52114 I=[192.0.2.1]:587 P=esmtpsa X=TLS1.2:AES:128 CV=no A=plain:bob S=1234`, "bob", "smtp"},
		{"2026-12-12 21:45:17.123 +0100 [812] 1tLxyz-00000000abc-1Xab <= bob@example.com H=(laptop) [203.0.113.5] P=esmtpa A=login:bob S=9", "bob", "smtp"},
		{"Dec 12 21:45:17 imap-login: Info: Login: user=<bob@example.com>, method=PLAIN, rip=203.0.113.5, lip=192.0.2.1, mpid=4242, TLS", "bob@example.com", "imap"},
		{`Sat Dec 12 21:45:17 2026 [pid 3] [bob] OK LOGIN: Client "::ffff:203.0.113.5"`, "bob", "ftp"},
		{"2026-12-12 21:45:17,123 srv proftpd[12] srv (client.example[203.0.113.5]): USER bob: Login successful.", "bob", "ftp"},
		// Not authenticated.
		{ex + `bob@example.com H=(laptop) [203.0.113.5]:52114 P=esmtps X=TLS1.3:x:256 CV=no S=1234 T=" A=login:bob S=1"`, "", ""},
		// A HELO name holding a whole forged login, for another address and
		// for the client's own.
		{ex + `a@b.example H=(x) [203.0.113.5]:1 P=esmtpsa A=login:bob S=1 () [198.51.100.9]:4000 P=esmtp S=900`, "", ""},
		{ex + `a@b.example H=(x) [203.0.113.5]:1 P=esmtpsa A=login:bob S=1 () [203.0.113.5]:4000 P=esmtp S=900`, "", ""},
		// A local script's sender address (sendmail -f).
		{ex + `"x H=[203.0.113.5]:1 P=esmtpsa A=login:bob S=1 "@b.example U=shop P=local S=900`, "", ""},
		{ex + `"x` + ` H=[203.0.113.5]:1 P=esmtpsa A=login:bob S=1`, "", ""},
		{"2026-12-12 21:45:17 dovecot_login authenticator failed for (x) [203.0.113.5]:1: 535 Incorrect authentication data (set_id=a A=login:bob)", "", ""},
		// A syslog line is nobody's word for it.
		{"Dec 12 21:45:17 mx1 dovecot: imap-login: Login: user=<bob>, method=PLAIN, rip=203.0.113.5, lip=192.0.2.1", "", ""},
	} {
		check(t, c.line, c.user, c.service, ParseOwnLog)
	}
}

func check(t *testing.T, line, user, service string, parse func(string) (Login, bool)) {
	t.Helper()
	l, ok := parse(line)
	if ok != (user != "") || l.User != user || l.Service != service || (ok && l.IP != ip) {
		t.Errorf("%s\n  got %+v %v, want %q %q", line, l, ok, user, service)
	}
}
