package preflight

import (
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Other security tools on the host and what InfraFence does next to each.
// Read-only, like the rest of preflight: files, globs and "is-active"
// queries only. Shown by "infrafence-agent panel coexistence".

// Coexistence modes. The mode is coexist as soon as another active tool
// writes firewall rules.
const (
	// ModeCoexist: another tool manages the firewall. InfraFence keeps to
	// its own chains and sets and never edits, flushes or reorders the other
	// tool's rules.
	ModeCoexist = "coexist"
	// ModePrimary: InfraFence is the only tool managing the firewall.
	ModePrimary = "primary"
)

// Tool is one security tool found on the host.
type Tool struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Kind     string   `json:"kind"` // firewall, brute_force, waf, malware
	Active   bool     `json:"active"`
	Version  string   `json:"version,omitempty"`
	Rulesets []string `json:"rulesets,omitempty"` // ModSecurity vendors / rule sets
	// Firewall: the tool writes its own iptables/nftables rules.
	Firewall bool `json:"manages_firewall"`
	// Action is what InfraFence does about it (English; the plugins
	// translate by ActionID).
	ActionID string `json:"action_id"`
	Action   string `json:"action"`
}

// Coexistence is the full answer.
type Coexistence struct {
	Mode  string `json:"mode"`
	Tools []Tool `json:"tools"`
}

// What InfraFence does, per tool. Kept true to the code: the agent only
// ever touches its own INFRAFENCE* chains and infrafence-* sets, puts back
// its own jumps after another tool rebuilds the firewall, and edits web
// server configuration only where preflight allows it (never under a
// hosting panel).
var coexistActions = map[string]string{
	"csf": "InfraFence keeps its own chain and never edits csf.conf, csf.allow or csf.deny. " +
		"After csf -r it restores only its own chains, jumps and sets, within seconds and never while csf is restarting. " +
		"CSF ports change only when you ask from the dashboard.",
	"lfd": "Both read the same logs and block on their own; lfd blocks stay in CSF, InfraFence bans stay in its own set. lfd's CT_LIMIT counts connections; InfraFence's HTTP flood rule counts requests in the access logs, so a keep-alive flood is caught too.",
	"imunify": "InfraFence leaves Imunify360's firewall, ipsets and WAF alone and keeps to its own chain; both block independently. Both can ban an HTTP flood: InfraFence counts the requests of one address across all access logs (domlogs included) and never bans CDN edges or verified crawlers. " +
		"Imunify360 recreates its rules every minute and puts its own jumps first; InfraFence moves its jump back ahead within seconds (expected, summarized once an hour), " +
		"and also drops its bans in the raw table, before Imunify360's chains, so they hold meanwhile.",
	"imunifyav":      "Both scan files. InfraFence never deletes or moves a file on its own: quarantine only on request.",
	"cphulk":         "cPHulk blocks panel and service logins; InfraFence reads the same logs and bans at the firewall. cPHulk is not changed.",
	"bfm":            "DirectAdmin's Brute Force Monitor blocks addresses that fail to log in to DirectAdmin and its services; InfraFence reads the same logs and bans at the firewall in its own chain. BFM's block list and settings are not changed.",
	"fail2ban":       "Compatible: both only drop traffic. InfraFence does not touch fail2ban's chains.",
	"crowdsec":       "Compatible: both only drop traffic. InfraFence does not touch CrowdSec's rules.",
	"plesk_firewall": "Plesk Firewall rewrites the rules when you apply changes; InfraFence never edits them and restores only its own chain within a minute.",
	"modsecurity":    "InfraFence reads the ModSecurity audit log for detections. Under a hosting panel it adds no ModSecurity rules: the panel owns the web server configuration.",
	"bitninja":       "InfraFence leaves BitNinja's firewall and WAF alone and keeps to its own chain; both block independently.",
	"monarx":         "Both scan files. InfraFence never deletes or moves a file on its own: quarantine only on request.",
	"firewalld":      "firewalld keeps its own rules; InfraFence's chain is independent and restored within a minute after a reload.",
	"ufw":            "InfraFence jumps to its chain ahead of ufw's rules; a ufw reload is repaired within a minute.",
}

// DetectCoexistence inspects the current host.
func DetectCoexistence() Coexistence { return DetectCoexistenceEnv(hostEnv{}) }

// DetectCoexistenceEnv inspects the host through env.
func DetectCoexistenceEnv(env Env) Coexistence {
	systemctl := firstExisting(env, systemctlPaths)
	active := func(units ...string) bool {
		if systemctl == "" {
			return false
		}
		for _, u := range units {
			if out, _ := env.Run(systemctl, "is-active", u); strings.TrimSpace(out) == "active" {
				return true
			}
		}
		return false
	}
	anyExists := func(paths ...string) bool {
		for _, p := range paths {
			if env.Exists(p) {
				return true
			}
		}
		return false
	}
	var tools []Tool
	add := func(t Tool) {
		t.ActionID = "coexist_" + t.ID
		t.Action = coexistActions[t.ID]
		tools = append(tools, t)
	}

	if env.Exists("/etc/csf/csf.conf") {
		t := Tool{ID: "csf", Name: "CSF (ConfigServer Firewall)", Kind: "firewall", Firewall: true}
		if v, err := env.ReadFile("/etc/csf/version.txt"); err == nil {
			t.Version = clean(v)
		}
		conf, _ := env.ReadFile("/etc/csf/csf.conf")
		// TESTING = "1": CSF flushes its own rules every few minutes.
		t.Active = active("csf") || csfValue(conf, "TESTING") != "1"
		add(t)
		if anyExists("/usr/sbin/lfd", "/etc/csf/lfd.pl", "/usr/local/csf/bin/lfd") || active("lfd") {
			add(Tool{ID: "lfd", Name: "lfd (Login Failure Daemon)", Kind: "brute_force", Active: active("lfd")})
		}
	}
	if anyExists(imunifyPaths...) {
		t := Tool{ID: "imunify", Name: "Imunify360", Kind: "firewall", Firewall: true, Active: active("imunify360", "imunify360-agent")}
		add(t)
	} else if anyExists("/usr/bin/imunify-antivirus", "/etc/sysconfig/imunify360/imunify-antivirus.config") {
		add(Tool{ID: "imunifyav", Name: "ImunifyAV", Kind: "malware", Active: active("imunify-antivirus")})
	}
	if env.Exists("/usr/local/cpanel") && anyExists("/var/cpanel/hulkd", "/usr/local/cpanel/bin/hulkdsetup") {
		add(Tool{ID: "cphulk", Name: "cPHulk", Kind: "brute_force", Active: env.Exists("/var/cpanel/hulkd/enabled") || active("cphulkd")})
	}
	if env.Exists(directAdminConf) {
		add(Tool{ID: "bfm", Name: "DirectAdmin Brute Force Monitor", Kind: "brute_force", Active: bfmActive(env)})
	}
	if active("fail2ban") || env.Exists("/etc/fail2ban/jail.conf") {
		add(Tool{ID: "fail2ban", Name: "fail2ban", Kind: "brute_force", Firewall: true, Active: active("fail2ban")})
	}
	if active("crowdsec", "crowdsec-firewall-bouncer") {
		add(Tool{ID: "crowdsec", Name: "CrowdSec", Kind: "brute_force", Firewall: true, Active: true})
	}
	if anyExists("/usr/local/psa/var/modules/firewall", "/opt/psa/var/modules/firewall", "/usr/local/psa/admin/plib/modules/firewall") {
		add(Tool{ID: "plesk_firewall", Name: "Plesk Firewall", Kind: "firewall", Firewall: true, Active: active("psa-firewall")})
	}
	if anyExists("/opt/bitninja", "/etc/bitninja") || active("bitninja") {
		add(Tool{ID: "bitninja", Name: "BitNinja", Kind: "firewall", Firewall: true, Active: active("bitninja")})
	}
	if anyExists("/etc/monarx-agent.conf", "/usr/bin/monarx-agent") || active("monarx-agent") {
		add(Tool{ID: "monarx", Name: "Monarx", Kind: "malware", Active: active("monarx-agent")})
	}
	if active("firewalld") {
		add(Tool{ID: "firewalld", Name: "firewalld", Kind: "firewall", Firewall: true, Active: true})
	}
	if ufw := firstExisting(env, ufwPaths); ufw != "" && active("ufw") {
		if out, _ := env.Run(ufw, "status"); strings.Contains(out, "Status: active") {
			add(Tool{ID: "ufw", Name: "ufw", Kind: "firewall", Firewall: true, Active: true})
		}
	}
	if rs := modsecRulesets(env); rs != nil {
		add(Tool{ID: "modsecurity", Name: "ModSecurity", Kind: "waf", Active: true, Rulesets: rs})
	}

	c := Coexistence{Mode: ModePrimary, Tools: tools}
	if c.Tools == nil {
		c.Tools = []Tool{}
	}
	for _, t := range tools {
		if t.Firewall && t.Active {
			c.Mode = ModeCoexist
			break
		}
	}
	return c
}

// modsecRulesets lists the ModSecurity vendors and rule sets in use: cPanel
// vendors (EasyApache 4), the Plesk WAF rule set, OWASP CRS, Comodo and
// Imunify. nil when ModSecurity is not installed.
func modsecRulesets(env Env) []string {
	seen := map[string]bool{}
	installed := false
	add := func(name string) {
		if name != "" && !seen[name] {
			seen[name] = true
		}
	}
	// cPanel: one directory per installed vendor, and one metadata file per
	// configured vendor.
	for _, dir := range []string{"/etc/apache2/conf.d/modsec_vendor_configs", "/usr/local/apache/conf/modsec_vendor_configs"} {
		for _, p := range env.Glob(dir + "/*") {
			installed = true
			add(vendorName(filepath.Base(p)))
		}
	}
	for _, p := range env.Glob("/var/cpanel/modsec_vendors/meta_*.yaml") {
		installed = true
		add(vendorName(strings.TrimSuffix(strings.TrimPrefix(filepath.Base(p), "meta_"), ".yaml")))
	}
	if env.Exists("/etc/apache2/conf.d/modsec2.conf") || env.Exists("/etc/apache2/conf.d/modsec/modsec2.cpanel.conf") {
		installed = true
	}
	// Plesk: the rule set chosen under Web Application Firewall.
	for _, dir := range []string{"/etc/apache2/modsecurity.d/rules", "/etc/httpd/conf/modsecurity.d/rules", "/etc/modsecurity.d/rules"} {
		for _, p := range env.Glob(dir + "/*") {
			installed = true
			add(vendorName(filepath.Base(p)))
		}
	}
	// Distribution packages and manual installs.
	for _, p := range []string{"/usr/share/modsecurity-crs", "/etc/modsecurity/crs", "/etc/nginx/modsec/coreruleset", "/usr/local/owasp-modsecurity-crs", "/etc/httpd/modsecurity.d/activated_rules"} {
		if env.Exists(p) {
			installed = true
			add("OWASP CRS")
		}
	}
	for _, p := range []string{"/etc/modsecurity/modsecurity.conf", "/etc/httpd/conf.d/mod_security.conf", "/etc/apache2/mods-enabled/security2.conf", "/etc/nginx/modsec/modsecurity.conf"} {
		if env.Exists(p) {
			installed = true
		}
	}
	if !installed {
		return nil
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// vendorName maps a cPanel vendor id or Plesk rule set directory to a
// readable name; unknown ones are kept as they are.
func vendorName(id string) string {
	l := strings.ToLower(id)
	switch {
	case strings.HasPrefix(l, "."), l == "":
		return ""
	case strings.Contains(l, "owasp"), strings.Contains(l, "crs"):
		return "OWASP CRS"
	case strings.Contains(l, "comodo"):
		return "Comodo WAF"
	case strings.Contains(l, "imunify"):
		return "Imunify360 WAF"
	case strings.Contains(l, "tortix"), strings.Contains(l, "atomic"):
		return "Atomicorp"
	}
	if len(id) > 64 {
		id = id[:64]
	}
	return id
}

// directAdminConf is DirectAdmin's main configuration (key=value lines).
const directAdminConf = "/usr/local/directadmin/conf/directadmin.conf"

// bfmActive: DirectAdmin's Brute Force Monitor is on when directadmin.conf
// says bruteforce=1. DirectAdmin's documentation gives no default for an
// absent key; installs since DirectAdmin 1.61 turn BFM on, so an absent key
// counts as on unless DirectAdmin says it is older than 1.61. Read only:
// BFM's files and csf.deny are never touched.
func bfmActive(env Env) bool {
	conf, err := env.ReadFile(directAdminConf)
	if err != nil {
		return false
	}
	if v, ok := directAdminValue(conf, "bruteforce"); ok {
		return v == "1"
	}
	return !directAdminOlderThan(directAdminVersion(env), 1, 61)
}

// directAdminValue reads key=value from directadmin.conf; the last line
// with the key wins.
func directAdminValue(conf, key string) (v string, found bool) {
	for _, l := range strings.Split(conf, "\n") {
		k, val, ok := strings.Cut(l, "=")
		if ok && strings.TrimSpace(k) == key {
			v, found = strings.TrimSpace(val), true
		}
	}
	return v, found
}

// directAdminOlderThan: version ("1.662", "1.61.0") is known and before
// major.minor. An unknown version is not older.
func directAdminOlderThan(version string, major, minor int) bool {
	parts := strings.Split(version, ".")
	if len(parts) < 2 {
		return false
	}
	ma, err1 := strconv.Atoi(parts[0])
	mi, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return false
	}
	return ma < major || (ma == major && mi < minor)
}

// csfValue reads KEY = "value" from csf.conf.
func csfValue(conf, key string) string {
	for _, l := range strings.Split(conf, "\n") {
		k, v, ok := strings.Cut(l, "=")
		if ok && strings.TrimSpace(k) == key {
			return strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	return ""
}

// The panel command runs from WHM and Plesk: every binary it runs is named
// by its absolute path, never looked up in the caller's PATH.
var (
	systemctlPaths = []string{"/usr/bin/systemctl", "/bin/systemctl"}
	ufwPaths       = []string{"/usr/sbin/ufw", "/sbin/ufw"}
	pleskPaths     = []string{"/usr/sbin/plesk", "/usr/local/psa/bin/plesk", "/opt/psa/bin/plesk"}
)

// firstExisting returns the first of paths that exists, or "".
func firstExisting(env Env, paths []string) string {
	for _, p := range paths {
		if env.Exists(p) {
			return p
		}
	}
	return ""
}

// imunifyPaths: Imunify360 is installed when one of them exists.
var imunifyPaths = []string{"/usr/bin/imunify360-agent", "/etc/sysconfig/imunify360"}

// Firewall tools that recreate their own rules on a timer, whatever anyone
// else does: each rebuild puts the jumps to their chains first in INPUT and
// OUTPUT, ahead of the agent's, and the agent's guard moves its own back.
// Expected, not a conflict (cmd/infrafence-agent/fwguard.go). Imunify360
// does it every minute ("Rules and sets successfully recreated" in
// /var/log/imunify360/console.log), with or without InfraFence. CSF,
// firewalld, ufw and Plesk Firewall rebuild only when asked, and remove the
// agent's jumps rather than reorder them: those restores are still logged
// and reported as they happen.
var periodicFirewalls = []struct {
	name  string
	paths []string // installed: any of them exists, as for DetectCoexistence
	owns  func(chain string) bool
}{
	{"Imunify360", imunifyPaths, func(c string) bool { return strings.Contains(strings.ToLower(c), "imunify360") }},
}

// PeriodicRuleOwner names the installed tool that owns chain and recreates
// its rules on a timer ("" for none).
func PeriodicRuleOwner(chain string) string { return PeriodicRuleOwnerEnv(hostEnv{}, chain) }

// PeriodicRuleOwnerEnv is PeriodicRuleOwner through env.
func PeriodicRuleOwnerEnv(env Env, chain string) string {
	for _, t := range periodicFirewalls {
		if !t.owns(chain) {
			continue
		}
		for _, p := range t.paths {
			if env.Exists(p) {
				return t.name
			}
		}
	}
	return ""
}
