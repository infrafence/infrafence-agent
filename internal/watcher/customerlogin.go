package watcher

import (
	"context"
	"os/user"
	"slices"
)

// SpareFunc is asked before a ban: nil to ban, otherwise why not, as event
// details (action, not_banned, login_service, login_at): a customer logged
// in from ip recently (internal/customerlogin). The attack is reported with
// them. Not asked in monitor mode, which bans nothing. It may be called with
// a watcher's lock held and must not call the watcher.
type SpareFunc func(ip, reason string) map[string]string

// LoginHooks connect the mail and FTP watchers to the customer logins.
type LoginHooks struct {
	// OnOwnLine sees every line of a log the mail or FTP server writes
	// itself (ownLog).
	OnOwnLine func(line string)
	// OnFailure sees every failed login; user is "" when the line has none.
	OnFailure func(ip, user string)
	Spare     SpareFunc
}

func (h LoginHooks) spare(ip, reason string) map[string]string {
	if h.Spare == nil {
		return nil
	}
	return h.Spare(ip, reason)
}

// ownLog: a log written by the mail or FTP server itself, where a line is
// the server's. Not a syslog file: any local program, a customer's PHP
// script too, can log there as "dovecot" (FollowLoginJournal reads those
// logins). Nor one a login user owns or can replace.
func ownLog(path string) bool {
	return (slices.Contains(eximLogPaths, path) || path == "/var/log/dovecot.log" ||
		path == "/var/log/vsftpd.log" || path == "/var/log/proftpd/proftpd.log") && !userControlled(path)
}

// UserControlled reports whether a login user could write to or replace the
// log at path.
func UserControlled(path string) bool { return userControlled(path) }

// SetSpare sets the customer logins' guard (see SpareFunc).
func (w *WebWatcher) SetSpare(fn SpareFunc) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.spare = fn
}

// sparedBot asks spare before a blocked bot's address is banned. Must be
// called with w.mu held.
func (w *WebWatcher) sparedBot(action, ip string) map[string]string {
	if action != "block" || !w.mayBan() || w.spare == nil {
		return nil
	}
	return w.spare(ip, "bot_blocked")
}

// ftpUnits: the units FTP servers run in. Pure-FTPd logs a login after it
// became the customer's user, so its messages are told by the unit (from
// the cgroup, which journald reads itself): nothing a customer can start
// runs in one. xinetd starts ProFTPD on some panels.
var ftpUnits = []string{"pure-ftpd.service", "pure-ftpd-mysql.service", "pure-ftpd-postgresql.service", "pure-ftpd-ldap.service",
	"proftpd.service", "vsftpd.service", "xinetd.service"}

// loginJournalArgs follow the messages that can hold a customer's login,
// from the servers only: by fields journald sets itself (_UID,
// _SYSTEMD_UNIT), never by the name a program gives. Dovecot logs through a
// process running as root, Postfix's smtpd runs as postfix. Not by unit for
// those: a customer's mail filter runs in the mail server's.
// --since=now, not --lines=0: while the journal holds no earlier message
// that matches, journalctl (seen with systemd 252) follows nothing with it.
func loginJournalArgs(postfixUID string) []string {
	args := []string{"--follow", "--since=now", "--output=short", "--no-pager", "--quiet",
		"SYSLOG_IDENTIFIER=dovecot", "_UID=0"}
	if postfixUID != "" && postfixUID != "0" {
		args = append(args, "+", "_UID="+postfixUID)
		for _, s := range []string{"", "submission/", "submissions/", "smtps/"} {
			args = append(args, "SYSLOG_IDENTIFIER=postfix/"+s+"smtpd")
		}
	}
	args = append(args, "+")
	for _, u := range ftpUnits {
		args = append(args, "_SYSTEMD_UNIT="+u)
	}
	for _, id := range []string{"pure-ftpd", "proftpd", "vsftpd"} {
		args = append(args, "SYSLOG_IDENTIFIER="+id)
	}
	return args
}

// FollowLoginJournal passes every new message of the mail and FTP servers
// in the systemd journal to onLine until journalctl exits (the caller
// retries).
func FollowLoginJournal(ctx context.Context, onLine func(string)) error {
	uid := ""
	if u, err := user.Lookup("postfix"); err == nil {
		uid = u.Uid
	}
	return followMailJournal(ctx, loginJournalArgs(uid), onLine)
}
