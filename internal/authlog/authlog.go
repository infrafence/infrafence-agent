// Package authlog decides where the agent reads SSH and other
// authentication messages from, and follows the systemd journal when there
// is no log file.
//
// On systemd hosts every authentication message goes to the journal first;
// rsyslog, where installed, copies it to /var/log/auth.log (Debian/Ubuntu)
// or /var/log/secure (RHEL family). Recent Debian, Fedora and Amazon Linux
// don't install rsyslog at all. Reading the journal's auth and authpriv
// facilities gives the lines rsyslog writes, rebuilt in the same
// "Mon DD HH:MM:SS host prog[pid]: message" format, so every parser works on
// either source unchanged; the journal also says which process logged each
// message, so a message forged under sshd's name is left out (see
// FollowJournal). A log file can't tell: any local account can write a line
// that reads as sshd's to it through syslog.
package authlog

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Source is where authentication messages are read from: a log file, or the
// journal when Journal is true.
type Source struct {
	Path    string
	Journal bool
}

func (s Source) String() string {
	if s.Journal {
		return "the systemd journal (auth, authpriv)"
	}
	return s.Path
}

// Candidate log files, in order.
var logFiles = []string{"/var/log/auth.log", "/var/log/secure"}

// Replaced in tests.
var (
	stat         = os.Stat
	lookPath     = exec.LookPath
	journalReady = func() bool {
		_, err := os.Stat("/run/systemd/journal")
		return err == nil
	}
)

func exists(p string) bool {
	_, err := stat(p)
	return err == nil
}

func journalAvailable() bool {
	if _, err := lookPath("journalctl"); err != nil {
		return false
	}
	return journalReady()
}

// JournalAvailable reports whether journalctl is installed and journald is
// running (other watchers that read the journal use it too).
func JournalAvailable() bool { return journalAvailable() }

// Detect picks the source. On systemd hosts the journal comes first: sshd
// and PAM log to it (/dev/log is journald's socket) and rsyslog only copies
// from it, so the journal has every message even when rsyslog is stopped or
// its journal reader is stuck — which left /var/log/secure empty on Rocky
// Linux 9 in our tests while the journal had every failed login.
//
// A log file is used when there is no journal (the agent in a container,
// non-systemd hosts), or when AUTH_LOG_PATH names a file other than the
// standard ones (a custom setup the admin chose). The standard paths are
// what installers before v1.0.25 wrote into the service by default.
func Detect() Source {
	if p := os.Getenv("AUTH_LOG_PATH"); p != "" && !isStandard(p) {
		if exists(p) || !journalAvailable() {
			return Source{Path: p}
		}
	}
	if journalAvailable() {
		return Source{Journal: true}
	}
	for _, p := range logFiles {
		if exists(p) {
			return Source{Path: p}
		}
	}
	return Source{Path: logFiles[0]}
}

func isStandard(p string) bool {
	for _, f := range logFiles {
		if p == f {
			return true
		}
	}
	return false
}

// journalArgs follow new auth/authpriv messages only (no history), as
// JSON: with the fields journald itself sets about the process that logged
// each message, not only the text and the name it gave.
var journalArgs = []string{"--follow", "--lines=0", "--output=json", "--no-pager",
	"SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"}

// maxJournalEntry bounds one journal entry; a longer one is skipped to its
// end (the following entries are still read).
const maxJournalEntry = 1 << 20

// FollowJournal calls onLine for every new authentication message in the
// journal until ctx is done or journalctl exits (the caller retries).
//
// Each message is passed as a line in journalctl's "short" format ("Mmm dd
// hh:mm:ss host tag[pid]: message"), so every parser works on it as on a
// log file. Any local program can log a message under the name "sshd", so
// a message that claims to be sshd's (its syslog name or its process name)
// is passed only when journald saw it come from a process named sshd,
// sshd-session or sshd-auth running as root (_COMM and _UID, which journald
// sets itself); any other is dropped.
func FollowJournal(ctx context.Context, onLine func(string)) error {
	cmd := exec.CommandContext(ctx, "journalctl", journalArgs...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("journalctl pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start journalctl: %w", err)
	}
	readErr := readJournal(out, onLine)
	if readErr != nil {
		// Stop journalctl: it would block on a pipe nobody reads.
		_ = cmd.Process.Kill()
	}
	waitErr := cmd.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if readErr != nil {
		return fmt.Errorf("read journalctl: %w", readErr)
	}
	if waitErr != nil {
		return fmt.Errorf("journalctl exited: %w", waitErr)
	}
	return errors.New("journalctl exited")
}

// readJournal passes the entries of journalctl's JSON output to onLine
// until the end of r. An entry over maxJournalEntry is skipped up to its
// end, as are entries that are not valid JSON.
func readJournal(r io.Reader, onLine func(string)) error {
	br := bufio.NewReaderSize(r, 64<<10)
	var entry []byte
	long := false
	dropped := 0
	for {
		chunk, err := br.ReadSlice('\n')
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			if !long {
				entry = append(entry, chunk...)
				if len(entry) > maxJournalEntry {
					entry, long = entry[:0], true
				}
			}
			continue
		case len(chunk) > 0 && chunk[len(chunk)-1] == '\n':
			if !long {
				entry = append(entry, chunk...)
				if len(entry) <= maxJournalEntry {
					if line, ok, untrusted := journalLine(entry); ok {
						onLine(line)
					} else if untrusted {
						if dropped++; dropped == 1 || dropped%1000 == 0 {
							log.Printf("[authlog] dropped %d journal message(s) that name sshd but were not logged by sshd running as root", dropped)
						}
					}
				}
			}
			entry, long = entry[:0], false
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

// journalEntry is the part of a journal entry (journalctl --output=json)
// the agent reads. A field holding bytes that are not UTF-8 comes as an
// array of numbers.
type journalEntry struct {
	Message    json.RawMessage `json:"MESSAGE"`
	Identifier json.RawMessage `json:"SYSLOG_IDENTIFIER"`
	SyslogPID  json.RawMessage `json:"SYSLOG_PID"`
	PID        json.RawMessage `json:"_PID"`
	Comm       json.RawMessage `json:"_COMM"`
	UID        json.RawMessage `json:"_UID"`
	Hostname   json.RawMessage `json:"_HOSTNAME"`
	Realtime   json.RawMessage `json:"__REALTIME_TIMESTAMP"`
}

// sshdNames are the names OpenSSH's server processes log under.
var sshdNames = map[string]bool{"sshd": true, "sshd-session": true, "sshd-auth": true}

// reJournalIdent: a syslog name as programs use them ("sshd",
// "postfix/smtpd"); reJournalPID a pid. A name or pid with a space, a
// bracket or a colon would let the rebuilt line's tag read as another
// program's ("x sshd[1]").
var (
	reJournalIdent = regexp.MustCompile(`^[A-Za-z0-9_.@/-]{1,64}$`)
	reJournalPID   = regexp.MustCompile(`^\d{1,10}$`)
)

// journalLine turns one JSON entry into a short-format line. ok is false
// for an entry without a message or with a malformed name or pid, and
// untrusted is true for a message that names sshd without coming from it.
func journalLine(b []byte) (line string, ok, untrusted bool) {
	var e journalEntry
	if err := json.Unmarshal(b, &e); err != nil {
		return "", false, false
	}
	msg := journalField(e.Message)
	if msg == "" {
		return "", false, false
	}
	ident, comm := journalField(e.Identifier), journalField(e.Comm)
	if ident == "" {
		ident = comm
	}
	if sshdNames[ident] || sshdNames[comm] {
		if !sshdNames[comm] || journalField(e.UID) != "0" {
			return "", false, true
		}
	}
	pid := journalField(e.SyslogPID)
	if pid == "" {
		pid = journalField(e.PID)
	}
	if (ident != "" && !reJournalIdent.MatchString(ident)) || (pid != "" && !reJournalPID.MatchString(pid)) {
		return "", false, strings.Contains(ident, "sshd")
	}
	tag := ident
	if tag == "" {
		tag = "unknown"
	}
	if pid != "" {
		tag += "[" + pid + "]"
	}
	host := journalField(e.Hostname)
	if host == "" {
		host = "localhost"
	}
	t := time.Now()
	if us, err := strconv.ParseInt(journalField(e.Realtime), 10, 64); err == nil && us > 0 {
		t = time.UnixMicro(us)
	}
	// One line: a message with line breaks is cut at the first.
	if i := strings.IndexAny(msg, "\r\n"); i >= 0 {
		msg = msg[:i]
	}
	return t.Format("Jan _2 15:04:05") + " " + host + " " + tag + ": " + msg, true, false
}

// journalField decodes a JSON string field, or one given as an array of
// bytes; "" for anything else.
func journalField(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var b []byte
	var nums []int
	if json.Unmarshal(raw, &nums) == nil {
		for _, n := range nums {
			if n < 0 || n > 255 {
				return ""
			}
			b = append(b, byte(n))
		}
		return string(b)
	}
	return ""
}

// Logf is a helper for callers: one line saying which source is used.
func Logf(prefix string, s Source) {
	log.Printf("%s reading authentication messages from %s", prefix, s)
}
