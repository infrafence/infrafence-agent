package watcher

import "testing"

// A user or database name a client chose never frames an address; real
// lines still count.
func TestDBAndFTPPatternsFraming(t *testing.T) {
	const real = "198.51.100.66"
	db := []struct{ line, ip string }{
		{"2026-11-07T10:00:00.123456Z 42 [Warning] Access denied for user 'app'@'" + real + "' (using password: YES)", real},
		{"2026-11-07T10:00:00.123456Z 42 [Warning] [MY-010055] [Server] Access denied for user 'a'@'9.9.9.9'@'" + real + "' (using password: NO)", real},
		{"2026-11-07T10:00:00.123456Z 0 [Warning] Host '" + real + "' is blocked because of many connection errors; unblock with 'mysqladmin flush-hosts'", real},
		{"2026-11-07T10:00:00.123456Z 43 [Warning] Aborted connection 43 to db: 'shop' user: 'x host: '9.9.9.9' (y)' host: '" + real + "' (Got an error reading communication packets)", real},
		{"2026-11-07T10:00:00.123456Z 43 [Warning] Aborted connection 43 to db: 'Host '9.9.9.9' is blocked because of many connection errors' user: 'u' host: '" + real + "' (Got timeout reading communication packets)", real},
		// PostgreSQL: the client is the one its backend's "connection
		// received" line gave; never an address in the prefix or a name.
		{`2026-11-07 10:00:00 UTC [900] [unknown]@[unknown] LOG:  connection received: host=` + real + ` port=5000`, ""},
		{`2026-11-07 10:00:00 UTC [900] app@shop FATAL:  password authentication failed for user "app"`, real},
		{`2026-11-07 10:00:00 UTC [901] x host=9.9.9.9@shop FATAL:  password authentication failed for user "x host=9.9.9.9"`, ""},
		{`2026-11-07 10:00:00 UTC [902] app@y host=9.9.9.9 FATAL:  password authentication failed for user "app"`, ""},
		{`2026-11-07 10:00:00 UTC [900] FATAL:  no pg_hba.conf entry for host "` + real + `", user "x", database "y", SSL off`, real},
		{`2026-11-07 10:00:00 UTC [900] FATAL:  no pg_hba.conf entry for host "` + real + `", user "x FATAL:  no pg_hba.conf entry for host "9.9.9.9", user ", database "y", SSL off`, ""},
		{`{"t":{"$date":"2026-11-07T10:00:00.000+00:00"},"s":"I","c":"ACCESS","id":20249,"ctx":"conn1","msg":"Authentication failed","attr":{"mechanism":"SCRAM-SHA-256","principalName":"x\",\"remote\":\"9.9.9.9:1","authenticationDatabase":"admin","remote":"` + real + `:51234","error":"UserNotFound"}}`, real},
		{`2026-11-07T10:00:00.000+0000 I ACCESS [conn1] SASL SCRAM-SHA-1 authentication failed for x on admin from client 9.9.9.9:1 ; from client ` + real + `:5678 ; UserNotFound`, ""},
	}
	for _, c := range db {
		ip, _ := matchDBLine(c.line)
		if ip != c.ip {
			t.Errorf("db %s\n  got %q, want %q", c.line, ip, c.ip)
		}
	}
	ftp := []struct{ line, ip string }{
		{`Tue Nov  7 10:00:00 2026 [pid 1234] [admin] FAIL LOGIN: Client "` + real + `"`, real},
		{`Tue Nov  7 10:00:00 2026 [pid 1234] [admin] FAIL LOGIN: Client "::ffff:` + real + `"`, real},
		{`Tue Nov  7 10:00:00 2026 [pid 1234] [x] FAIL LOGIN: Client "9.9.9.9] FAIL LOGIN: Client "` + real + `"`, real},
		{`2026-11-07 10:00:00,123 srv proftpd[1234] srv (client.example[` + real + `]) - USER x[9.9.9.9] (Login failed): Incorrect password`, real},
		{`2026-11-07 10:00:00,123 srv proftpd[1234] srv (client.example[` + real + `]): USER x[9.9.9.9]: no such user found from client.example [` + real + `] to 192.0.2.1:21`, real},
		{`Nov  7 10:00:00 srv pure-ftpd: (?@` + real + `) [WARNING] Authentication failed for user [x (?@9.9.9.9)]`, real},
		{`Nov  7 10:00:00 srv sshd[1]: Invalid user pure-ftpd: [9.9.9.9] Authentication failed from 1.2.3.4 port 1`, ""},
		{`Nov  7 10:00:00 srv sshd[1]: Invalid user x pure-ftpd: (?@9.9.9.9) [WARNING] Authentication failed for user [ from 1.2.3.4 port 1`, ""},
		{`Nov  7 10:00:00 srv vsftpd[7]: [admin] FAIL LOGIN: Client "` + real + `"`, real},
		{`Nov  7 10:00:00 srv proftpd[7]: srv (client.example[` + real + `]) - USER x (Login failed): Incorrect password`, real},
		{`Nov  7 10:00:00 srv postgres[7]: [x] FAIL LOGIN: Client "9.9.9.9"`, ""},
	}
	for _, c := range ftp {
		ip, _ := matchFTPLine(c.line)
		if ip != c.ip {
			t.Errorf("ftp %s\n  got %q, want %q", c.line, ip, c.ip)
		}
	}
}

// Postfix: the client is the one after "reject: CMD from", never a
// host[address] the HELO name holds.
func TestPostfixRejectAddress(t *testing.T) {
	line := "Nov  7 10:00:00 mx postfix/smtpd[1]: NOQUEUE: reject: RCPT from unknown[198.51.100.66]: 554 5.7.1 <a@b.c>: Relay access denied; from=<x@y.z> to=<a@b.c> proto=ESMTP helo=<from q[9.9.9.9] Client host rejected>"
	if ip, reason, _ := parseMailLine(line); ip != "198.51.100.66" || reason != "mail_relay_scan" {
		t.Fatalf("got %q %q", ip, reason)
	}
}
