package dbclients

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
)

// Declared clients the database itself authorizes, on every server, panel
// or not: the hosts of MySQL/MariaDB's accounts (mysql.user, the hosts an
// administrator granted: on cPanel also each account's Remote MySQL hosts)
// and the host lines of PostgreSQL's pg_hba.conf. Only what an
// administrator wrote counts, so a client cannot add itself. Read only: one
// SELECT through the local socket as root with root's own option file
// (/root/.my.cnf, as cPanel and Debian keep it; without it, on DirectAdmin,
// DirectAdmin's own da_admin option file) or the socket's own
// authentication, never a prompt; for PostgreSQL the file pg_hba.conf.
// Kept: addresses, CIDR ranges, address/netmask and a.b.c.% patterns of
// public networks (hostEntry), never "%", local addresses or host names
// (not resolved). Databases in containers are not read (no exec into a
// container): their published ports are covered by held connections and
// the allow list only.

const (
	// Sources of Declared.
	SourceMySQLGrants = "mysql_grants"
	SourcePGHBA       = "pg_hba"

	mysqlPort    = 3306
	pgPort       = 5432
	queryTimeout = 10 * time.Second
	maxHBAFile   = 1 << 20
)

// Replaced in tests.
var (
	// MySQLQuery runs the grant hosts query, nil error on success.
	MySQLQuery = runMySQLQuery
	// PGHBAFile asks PostgreSQL where pg_hba.conf is and its port ("", 0
	// when it cannot).
	PGHBAFile = askHBAFile
	// PGHBAPaths are tried when PostgreSQL cannot be asked.
	PGHBAPaths = []string{
		"/etc/postgresql/*/main/pg_hba.conf",
		"/var/lib/pgsql/*/data/pg_hba.conf",
		"/var/lib/pgsql/data/pg_hba.conf",
	}
	// binDirs: where the database clients are looked for, never $PATH.
	binDirs   = []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/mysql/bin"}
	rootMyCnf = "/root/.my.cnf"
	// daMyCnf: DirectAdmin's da_admin credentials, used only without
	// rootMyCnf and only when DirectAdmin alone can change it (daMyCnfSafe).
	daMyCnf = "/usr/local/directadmin/conf/my.cnf"
	// daAccount is DirectAdmin's own account: its uid and gid, ok false
	// when there is none.
	daAccount = lookupDiradmin
)

// clientEnv is the whole environment of the database clients: nothing of
// the agent's own (no PG* or MYSQL_* passed through).
var clientEnv = []string{
	"PATH=/usr/bin:/usr/sbin:/bin:/sbin:/usr/local/bin:/usr/local/mysql/bin",
	"LANG=C",
	"HOME=/root",
	"PGCONNECT_TIMEOUT=5",
}

const grantHostsQuery = "SELECT DISTINCT Host FROM mysql.user"

// findBin returns the first of names found in binDirs, "" if none.
func findBin(names ...string) string {
	for _, n := range names {
		for _, d := range binDirs {
			p := filepath.Join(d, n)
			if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
				return p
			}
		}
	}
	return ""
}

// runClient runs a database client with the timeout, the minimal
// environment and at most max bytes of output, a partial last line
// dropped. A child that leaves a process holding its output does not keep
// the agent waiting (WaitDelay): what it wrote is used.
func runClient(max int, bin string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = clientEnv
	cmd.WaitDelay = time.Second
	var out bytes.Buffer
	lw := &limitWriter{w: &out, n: max}
	cmd.Stdout = lw
	err := cmd.Run()
	if errors.Is(err, exec.ErrWaitDelay) {
		err = nil
	}
	b := out.Bytes()
	if lw.full {
		b = trimPartialLine(b)
	}
	return b, err
}

func runMySQLQuery() ([]byte, error) {
	bin := findBin("mysql", "mariadb")
	if bin == "" {
		return nil, errors.New("no mysql or mariadb client")
	}
	var args []string
	if f := mysqlOptionFile(); f != "" {
		args = append(args, "--defaults-file="+f)
	}
	args = append(args, "--protocol=socket", "--connect-timeout=5", "-N", "-B", "-e", grantHostsQuery)
	return runClient(maxAccessFile, bin, args...)
}

// mysqlOptionFile is the option file the grants query runs with: root's,
// else DirectAdmin's when it is safe to use, else none (the socket's own
// authentication). Only its path is passed to the client: the credentials
// are never read, logged or printed by the agent.
func mysqlOptionFile() string {
	if _, err := os.Stat(rootMyCnf); err == nil {
		return rootMyCnf
	}
	if daMyCnfSafe(daMyCnf) {
		return daMyCnf
	}
	return ""
}

// daMyCnfSafe: path is a regular file (not a link) in a real directory,
// both owned by root or DirectAdmin's account and writable by no one
// else, as is every directory above, so a local account cannot put its
// own options there (the client runs as root; an option file can load
// client plugins). DirectAdmin's account is trusted like root: it owns the
// file by design.
func daMyCnfSafe(path string) bool {
	uid, gid, ok := daAccount()
	trusted := func(fi os.FileInfo) bool {
		st, isUnix := fi.Sys().(*syscall.Stat_t)
		if !isUnix {
			return false
		}
		if st.Uid != 0 && (!ok || st.Uid != uid) {
			return false
		}
		perm := fi.Mode().Perm()
		if perm&0o002 != 0 {
			return false
		}
		return perm&0o020 == 0 || st.Gid == 0 || (ok && st.Gid == gid)
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || !trusted(fi) {
		return false
	}
	dir := filepath.Dir(path)
	di, err := os.Lstat(dir)
	if err != nil || !di.IsDir() || !trusted(di) {
		return false
	}
	// No one else can rename a directory above it either: owned by root
	// or DirectAdmin and not writable by others (a group-writable one,
	// such as Debian's /usr/local, root:staff 2775, is accepted: its group
	// can already put programs in root's PATH). Checked along the real
	// path, so a linked directory's own parents count. The file's content
	// (and any !include in it) is DirectAdmin's: whoever can change it
	// already controls DirectAdmin.
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return false
	}
	for d := filepath.Dir(real); ; d = filepath.Dir(d) {
		fi, err := os.Stat(d)
		if err != nil || !fi.IsDir() {
			return false
		}
		st, isUnix := fi.Sys().(*syscall.Stat_t)
		if !isUnix || (st.Uid != 0 && (!ok || st.Uid != uid)) || (fi.Mode().Perm()&0o002 != 0 && fi.Mode()&os.ModeSticky == 0) {
			return false
		}
		if d == filepath.Dir(d) {
			return true
		}
	}
}

// lookupDiradmin: DirectAdmin's account from the system's account files.
func lookupDiradmin() (uid, gid uint32, ok bool) {
	u, err := user.Lookup("diradmin")
	if err != nil {
		return 0, 0, false
	}
	ui, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gi, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return uint32(ui), uint32(gi), true
}

func askHBAFile() (string, int) {
	runuser, psql := findBin("runuser"), findBin("psql")
	if runuser == "" || psql == "" {
		return "", 0
	}
	out, err := runClient(4096, runuser, "-u", "postgres", "--", psql, "-w", "-X", "-At", "-c", "SHOW hba_file", "-c", "SHOW port")
	if err != nil {
		return "", 0
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	port := 0
	if len(lines) > 1 {
		port, _ = strconv.Atoi(strings.TrimSpace(lines[1]))
	}
	return strings.TrimSpace(lines[0]), port
}

// ReadMySQLGrants returns the declared clients of MySQL from its accounts'
// hosts (locked and expired accounts too: the administrator granted them)
// and the host names left out. err is set when the query failed (no
// client, no server, no access).
func ReadMySQLGrants() (out []Declared, names []string, err error) {
	b, err := MySQLQuery()
	if err != nil {
		return nil, nil, err
	}
	out, names = ParseGrantHosts(string(b))
	return out, names, nil
}

// ParseGrantHosts parses the Host column, one per line.
func ParseGrantHosts(data string) (out []Declared, names []string) {
	seen := map[string]bool{}
	for _, line := range strings.Split(data, "\n") {
		host := strings.TrimSpace(line)
		if host == "" {
			continue
		}
		if e := specificEntry(host); e != "" {
			if !seen[e] && len(out) < maxAccessHosts {
				seen[e] = true
				out = append(out, Declared{Entry: e, Host: host, Source: SourceMySQLGrants, Port: mysqlPort})
			}
			continue
		}
		// A host name or a name pattern (%.example.com): not resolved.
		if net.ParseIP(host) == nil && !strings.EqualFold(host, "localhost") &&
			strings.IndexFunc(host, unicode.IsLetter) >= 0 {
			names = append(names, host)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Entry < out[j].Entry })
	sort.Strings(names)
	return out, names
}

// ReadPGHBA returns the declared clients of PostgreSQL from pg_hba.conf
// (the file PostgreSQL names, else the usual places), for the port
// PostgreSQL listens on (SHOW port, else postgresql.conf next to the file,
// else 5432). ok is false when no file was read. include directives are
// not followed: their clients are not declared (the safe direction).
func ReadPGHBA() (out []Declared, ok bool) {
	var files []string
	file, port := PGHBAFile()
	if file != "" {
		files = []string{file}
	} else {
		for _, pat := range PGHBAPaths {
			m, _ := filepath.Glob(pat)
			files = append(files, m...)
		}
	}
	seen := map[string]bool{}
	for _, path := range files {
		b, err := readCapped(path, maxHBAFile)
		if err != nil {
			continue
		}
		ok = true
		p := port
		if p == 0 || file == "" {
			p = confPort(filepath.Join(filepath.Dir(path), "postgresql.conf"))
		}
		for _, d := range ParsePGHBA(string(b), p) {
			if !seen[d.Entry] && len(out) < maxAccessHosts {
				seen[d.Entry] = true
				out = append(out, d)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Entry < out[j].Entry })
	return out, ok
}

// readCapped reads at most max bytes of path, a partial last line dropped
// when the file is longer.
func readCapped(path string, max int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > max {
		b = trimPartialLine(b[:max])
	}
	return b, nil
}

// confPort reads "port = N" from a postgresql.conf, 5432 when it has none.
func confPort(path string) int {
	b, err := readCapped(path, maxHBAFile)
	if err != nil {
		return pgPort
	}
	port := pgPort
	for _, line := range strings.Split(string(b), "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		k, v, found := strings.Cut(line, "=")
		if !found || strings.TrimSpace(k) != "port" {
			continue
		}
		if n, err := strconv.Atoi(strings.Trim(strings.TrimSpace(v), "'")); err == nil && n > 0 && n < 65536 {
			port = n
		}
	}
	return port
}

// ParsePGHBA parses pg_hba.conf: the host, hostssl, hostnossl, hostgssenc
// and hostnogssenc lines with an address or range of a public network and
// a method other than reject. "all", samehost, samenet, host names and
// include directives are left out.
func ParsePGHBA(data string, port int) []Declared {
	if port <= 0 {
		port = pgPort
	}
	var out []Declared
	for _, line := range strings.Split(data, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		switch f[0] {
		case "host", "hostssl", "hostnossl", "hostgssenc", "hostnogssenc":
		default:
			continue
		}
		addr, rest := strings.Trim(f[3], `"`), f[4:]
		if !strings.Contains(addr, "/") {
			// An address with its netmask in the next field.
			if len(rest) < 2 {
				continue
			}
			addr, rest = addr+"/"+rest[0], rest[1:]
		}
		if strings.EqualFold(rest[0], "reject") {
			continue
		}
		if e := specificEntry(addr); e != "" {
			out = append(out, Declared{Entry: e, Host: f[3], Source: SourcePGHBA, Port: port})
		}
	}
	return out
}

// trimPartialLine drops what follows the last newline of a cut output.
func trimPartialLine(b []byte) []byte {
	if i := bytes.LastIndexByte(b, '\n'); i >= 0 {
		return b[:i+1]
	}
	return nil
}

// specificEntry is hostEntry with a single-address range (/32, /128) as
// the address.
func specificEntry(h string) string {
	e := hostEntry(h)
	if _, n, err := net.ParseCIDR(e); err == nil {
		if ones, bits := n.Mask.Size(); ones == bits {
			return normIP(n.IP.String())
		}
	}
	return e
}

// limitWriter keeps the first n bytes and drops the rest (full).
type limitWriter struct {
	w    io.Writer
	n    int
	full bool
}

func (l *limitWriter) Write(p []byte) (int, error) {
	k := len(p)
	if l.n <= 0 {
		l.full = l.full || k > 0
		return k, nil
	}
	if len(p) > l.n {
		p = p[:l.n]
		l.full = true
	}
	n, err := l.w.Write(p)
	l.n -= n
	if err != nil {
		return n, err
	}
	return k, nil
}
