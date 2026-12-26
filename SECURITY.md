# Security Policy

## Reporting Vulnerabilities

If you discover a security vulnerability, please report it responsibly:

1. **Do NOT open a public GitHub issue**
2. Email **security@infrafence.com** with details (the same contact as https://infrafence.com/.well-known/security.txt)
3. Include steps to reproduce if possible
4. We will respond within 48 hours

We appreciate responsible disclosure and will credit reporters (with permission) in the release notes.

---

## What the Agent Accesses

The agent runs as root: it manages the firewall, reads system logs and network state, scans website files and applies the changes you ask for. Here is the complete list of what it reads and writes.

"When" says how each access is triggered:

- **Always**: whenever the agent runs.
- **Setting**: only while the named dashboard setting is on.
- **On request**: only when someone asks for it from the dashboard, or AutoMode or the emergency mode asks on their behalf. The agent cannot tell these apart and has no automatic actions of its own.

### Who can ask for a change

The agent only carries out what the dashboard sends it, and the dashboard decides who may ask:

- **Owners and admins** of the organization request changes: bans, the allow list, firewall rules, closing ports, hardening fixes, virtual patches, quarantine, updates. **Members** can see everything and change nothing.
- **AutoMode and the emergency mode** pick only from a fixed catalogue of actions, never run a command of their own, and never block the organization's own addresses or an address someone logged in from over SSH.
- **Approvals.** Actions that aren't automatic wait for a person: for example closing a database port (MySQL, PostgreSQL…) that isn't both exposed and under attack, blocking a destination that wasn't a critical threat-list match, a virtual patch outside the automatic rule, a hardening fix that touches logins or can change how a site behaves (such as PHP's `cgi.fix_pathinfo` and `disable_functions`), an update of a critical package, quarantining a file outside the web folders, restoring a quarantined file. Only an owner or admin **signed in with two-factor authentication in that session** can approve or reject them; without it the dashboard refuses the decision (`mfa_required`). Approving runs every check again, so an approved action can still be refused. The link in an alert only opens the request, so a forwarded message cannot approve anything. Requests nobody answers expire after 24 hours. See [AutoMode](https://infrafence.com/docs/automode#what-needs-your-approval) and [Two-factor authentication](https://infrafence.com/docs/two-factor).
- **Hosting panel plugins** (cPanel/WHM, Plesk) talk to the agent over a root-only local socket, and can only unban, allow or disallow an address and start a malware scan of one site. Each action is reported to the dashboard with the panel user who made it.
- **Monitor mode** changes nothing on the server, whoever asks.

### Reads

| Resource | Access | Purpose | When |
|---|---|---|---|
| SSH authentication log: systemd journal, `/var/log/auth.log` or `/var/log/secure` | Read | SSH brute force detection. From the journal, a message that names sshd is used only if journald saw it come from sshd running as root. A log file can't tell who wrote a line: any local account can write one that reads as sshd's through syslog, so on hosts without the journal a local user can make the agent count failed logins that did not happen | Always |
| Same log, plus login records (`last`, wtmp) | Read | SSH session timeline and `sudo` commands; recent admin addresses, so the agent never blocks them. An address is protected only by a login sshd itself recorded: the journal's sshd messages, a login record with the client's address, or, read from a log file, a login whose SSH session the agent sees open. A login found only in a log file is not protected | Session tracking: setting (off by default). Login records: always |
| Web server access logs and configuration (nginx, Apache, LiteSpeed, panel `domlogs`). In Docker, through the `docker` CLI, including `docker exec <container> nginx -T`. Any custom log path set in the dashboard. Only regular files are read (never a FIFO or a device), a bounded amount at a time. A log a site user can write to or replace (in a home directory, a Plesk subscription or a vhost directory, or owned by a login user) is opened without following any symbolic link, and its requests raise events but never a ban. Requests from a CDN edge address are never the reason for a ban | Read | Web attack and bot detection; finding logs and domains | Always |
| PHP configuration of every runtime: `php.ini` and its scan directory, PHP-FPM pool files, the nginx and Apache configuration that maps pools to sites, and the per-site files of Plesk (`php.ini`) and cPanel (`.user.ini`, never read through a symlink) | Read | PHP hardening checks, and watching for a risky value (`allow_url_include`, `display_errors`) | Watching: always. Checks: daily, and on request |
| PHP files in the web roots, read-only and without following symbolic links (at most 20,000 files and 30 s) | Read | Lists the site files that call a function before a `disable_functions` fix is approved | With the hardening scan, when that check fails |
| ModSecurity audit log | Read | ModSecurity events | Always, if present |
| Mail, database and FTP logs. Like every log the agent follows: a regular file only, read a bounded amount at a time, over-long lines dropped. PostgreSQL failures are counted only with `log_connections` on and `%p` in `log_line_prefix` (the client comes from the backend's own "connection received" line) | Read | Brute force on those services | Only while that service is running |
| `/proc`: network tables, CPU, memory and load, per-process `comm`, `exe`, `status`, `fd`. `/etc/resolv.conf` | Read | Metrics, listening services, port scans, outbound connections and the process that owns them | Always |
| `/proc/<pid>/environ` | Read | Find open SSH sessions (only the `SSH_CONNECTION` variable is used), so their ports are never closed. The variable counts only for a connection an OpenSSH server process running as root holds, on a port sshd listens on | Always |
| Raw packet sockets: DNS packets (UDP port 53) and TCP SYN headers | Read | DNS threats (tunnelling, malicious resolvers and answers); port scans. A DNS answer is read only if it matches a query this server sent in the last 5 seconds | On by default; each can be switched off |
| Files under each detected web root and any custom scan path, including uploads, `.env`, `wp-config.php` and other framework configuration. Scans never follow a symbolic link: a symlink in a web root is skipped and counted, and a web root reached through a site user's symlink is not scanned (reported as `malware_root_skipped`). The same holds for every other file the agent reads in a web root (framework detection, version files such as `wp-includes/version.php`, `composer.lock` and `package.json`, plugin and theme headers, `.env`): only regular files are read, never a symlink, a FIFO or a device, each file is checked once open to be the one found, and every read is size-capped. Each line of a file is checked against the signatures whatever its length | Read | Malware scan (signatures, YARA, heuristics), framework checks, plugin and theme inventory | Scheduled scans: setting. Also on request, or a scan started from a hosting panel plugin. While scheduled scanning is on, upload folders are checked every 30 seconds |
| WordPress database, with the credentials in `wp-config.php` (never read through a symlink; passed to `mysql` in a temporary 0600 option file, never on the command line) | Read (`SELECT` only) | Injected posts and options, administrators created in the last 7 days | During malware scans (not panel scans) |
| Process command lines (`/proc/<pid>/cmdline`) | Read | Crypto miners, reverse shells | Full malware scans |
| Package verification (`dpkg -V`, `rpm -Va`), `/etc/ld.so.preload`, executables in `/tmp` and `/dev/shm` | Read | Modified system binaries, rootkit signs | Full malware scans |
| `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/sudoers` and `sudoers.d`, `/etc/ssh/sshd_config`, crontabs, `/etc/hosts`, `/etc/resolv.conf`, `/etc/ld.so.preload`, `authorized_keys` of root and users, systemd units in `/etc/systemd/system` | Read (SHA-256 only) | File integrity. Regular files of at most 10 MiB only, never waiting on a FIFO; a user's `authorized_keys` is never read through a symbolic link | Always, every 30 minutes |
| `sshd -T` and the sshd configuration, `/etc/passwd`, `/etc/shadow` (only to count empty password fields), permissions of `.env` and `/root/.ssh` | Read | Hardening scan | Daily, and on request |
| Installed packages and available updates | Read | Vulnerability (CVE) check | Daily, and on request |
| cPanel: `/var/cpanel/users`, `/var/cpanel/userdata`, `/etc/trueuserdomains`. Plesk: `plesk db` (`SELECT` only) and `plesk bin`. DirectAdmin: `domains.list` | Read | Sites, document roots and accounts | Only on those panels |
| `/var/run/docker.sock` | Read (`GET /version` only) | Software inventory | Only if Docker is present and its CLI is not |
| Docker and Podman API sockets | Read | Containers, their logs and mounts (web watcher, reverse proxies) | Only a socket owned by root in directories only root can change (`/run/docker.sock`, `/run/podman/podman.sock`, Snap's, root's rootless one); never one in `/tmp`, in another user's `/run/user/<uid>`, or named by `DOCKER_HOST` unless it is such a socket |
| Kubernetes API (pods, nodes, events, ingresses, namespaces, network policies, two ConfigMaps) and pod log files | Read | Container and ingress monitoring | Only when running in Kubernetes |
| Existing `INPUT` firewall rules | Read | Shown in the dashboard | At start, and on request |

### Writes

| Resource | Access | Purpose | When |
|---|---|---|---|
| iptables chains `INFRAFENCE`, `INFRAFENCE-RULES`, `INFRAFENCE-PORTS`, `INFRAFENCE-EGRESS`; ip6tables chain `INFRAFENCE-PORTS`; jumps to them from `INPUT`, `OUTPUT` and `DOCKER-USER` | Read + Write | Bans, allow list, firewall rules created in the dashboard (an "allow" rule becomes `ACCEPT` in `INFRAFENCE-RULES`), closed ports, outbound blocks | Chains and jumps: always. Their content: on request, and from detections |
| ipsets `infrafence-bans`, `infrafence-allow`, `infrafence-egress`, `infrafence-threat`, `infrafence-geo-<country>`, `infrafence-webblock` | Read + Write | Ban list, allow list, outbound blocks, threat feed and country blocking; blocked bots kept off the web ports for an hour | Bans and allow list: always. Blocked bots: only once you block one. Threat feeds and countries: setting (threat feeds off by default) |
| Other chains' rules | Write, rarely | At the first ban sync, removes `INPUT -s <ip> -j DROP` rules for addresses the agent itself bans (left by older versions). No other rule is ever changed | Once |
| `conntrack` | Write | Drops established public connections to a port it has just closed | On request (closing a port) |
| Closing ports, blocking outbound addresses | Write | Only a fixed list of database, cache and admin ports can be closed, never SSH or web ports. An outbound block needs an address the agent flagged in the last 24 hours. SSH and the sites are checked afterwards and the change is undone if they stop answering | On request |
| CSF: `/etc/csf/csf.conf` (`TCP_IN`, `TCP_OUT`), then `csf -r` | Write | Open or close a port in CSF. Only the line of that key changes, only to a validated port list, and the file is replaced atomically with its owner and mode. Nothing changes in monitor mode | On request, only if CSF is installed |
| `/etc/modsecurity/infrafence/` and one `Include` line in the ModSecurity configuration (Apache) | Write | ModSecurity rules, bans and virtual patches | Setting: **Allow web server configuration changes**, and only where no panel or configuration manager owns the web server. Virtual patches: on request. The configuration is tested before reload and restored if the test fails |
| nginx: `/etc/nginx/conf.d/infrafence-ua-block.conf` and one marked line (`# infrafence`) in each `server` block. Apache: `infrafence-ua-block.conf` in `conf-available` or `conf.d` | Write | Blocking bots by user agent | Same setting, and only when a bot is set to "block". Only patterns of printable characters from a fixed set are written (no quote, brace, comment or control character, no pattern that is slow to match), and never one that matches ordinary browsers; the file is checked line by line before it is written, tested before reload, and restored if the test fails |
| `/etc/ssh/sshd_config.d/00-infrafence-hardening.conf`, `zz-infrafence-hardening.conf` for nginx or Apache | Write | Hardening fixes | On request. Checked with `sshd -t` or the web server's own test, reloaded, then SSH and the sites are checked; the previous state is restored on failure |
| `zz-infrafence-hardening.ini` in each PHP runtime's scan directory | Write | PHP hardening fixes. `php.ini` and PHP-FPM pool files are never edited | On request (AutoMode: only `allow_url_include`, `display_errors`, `expose_php`). Tested with `php-fpm -t`, the new value checked to be in effect, PHP-FPM reloaded (never restarted), then the sites are checked; the previous state is restored on failure. Runtimes managed by cPanel, Plesk or CloudLinux are only reported |
| Permissions of `/etc/shadow`, `/etc/passwd`, `/etc/ssh/sshd_config`, `/root/.ssh/authorized_keys` | Write (`chmod`, only removes bits) | Hardening fixes | On request |
| System packages | Write | Security updates of named packages; installing YARA (and `epel-release` on RHEL-family systems) | On request |
| Files in web roots | Write (move) | Quarantine: the file is moved to `/var/lib/infrafence/quarantine` (mode 0400) with its owner and mode recorded; restore puts it back without overwriting anything. Both work through the web root opened as a directory reached without any symlink: the file is opened without following a symlink, checked to be the regular file that was validated, copied from that open file, and removed only if its name still leads to that same file. Nothing is moved, read or removed by path, so nothing outside the web root can be reached. Files over 256 MiB are not quarantined | On request, only for regular files inside a detected web root; never in a custom scan path or a system directory (`/etc`, `/usr`, `/lib*`, `/root`, `/var/lib`…) |
| `<document root>/.well-known/infrafence-verification.txt` | Write | Trust badge: proves to the dashboard that the domain is served by this server. One token per line, mode 0644, owned by the document root's owner. The document root is opened without following symlinks, a file the agent didn't write is never replaced, and `.well-known` is created only when missing (and removed only if the agent created it and it is empty) | Only for the domains whose badge is turned on in the dashboard; removed when it is turned off |
| `/etc/infrafence/` | Read + Write | Configuration and agent token (`config.json`, mode 0600), YARA rules, threat feed and bot list caches, the country database `geoip-country.mmdb` (mode 0644, downloaded from the dashboard only while a country is blocked) | Always |
| `/var/lib/infrafence/` (mode 0700) | Read + Write | `protection-state.json`, `firewall-state.json`, `panel-state.json`, `php-dropins.json`, `trust-state.json`, `unsent-events.json`, crash and recovery markers, `quarantine/` | Always |
| `/run/infrafence/panel.sock` | Read + Write | Local socket for the WHM and Plesk plugins. Directory 0700, socket 0600, and every caller must be root (checked with `SO_PEERCRED`) | Only on cPanel or Plesk servers, or with `"panel": true` in the configuration |
| `/etc/motd.d/infrafence` | Write | Login notice while protection is switched off | Only after 24 hours of refusal (see below) |
| `/usr/local/bin/infrafence-agent` (and `.bak`) | Write | Updates, only after the checksum and Cosign signature verify | Setting: automatic updates |
| `/usr/local/bin/infrafence-agent-recover.sh` and its `ExecStartPre` line in `infrafence-agent.service` | Write | Restores the previous or a verified binary if the installed one is broken | Always, on systemd hosts |
| The memory lines of `infrafence-agent.service` (`MemoryHigh=1G`, `MemoryMax=2G`; `MemoryLimit=2G` before systemd 231), added once when the unit has no memory limit | Write | A runaway agent is restarted by systemd instead of pressing on the host's memory. A limit you set yourself is kept | At start, on systemd hosts |

The programs the agent runs by name (`docker`, `yara`, `mysql`, system tools) are taken only from directories only root can change: at start, `PATH` keeps only those (with the system's standard ones), and `yara`, `docker` and `mysql` are looked for in the system's program directories (and `/opt/yara/bin`), run only if root alone can change them. A directory writable by a group counts only if that group is root's or has no member.

Apart from the tables above, the agent does not read or change anything on the server. In particular, it does not read private SSH keys or mailboxes, it uses nothing from other processes' environments except `SSH_CONNECTION`, and it never modifies a website file except to quarantine or restore it, and never writes in a web root except the trust badge verification file.

## What Data Leaves Your Server

All communication with the dashboard uses HTTPS. The agent authenticates with its own token. The real-time channel is private to the agent and carries instructions from the dashboard: bans, rules and scan requests.

**Transmitted to your dashboard:**
- At registration, once: hostname, IP, OS and version, agent version.
- Heartbeats, every 60 s:
  - agent version, outbound IP, system metrics (CPU, memory, disk, load, network);
  - listening ports and the name of the process behind each, SSH and web ports;
  - web server and version, monitored domains and log paths;
  - firewall mode and counters, CSF status, hosting panel and its domains, Kubernetes pods and nodes.
- Security events: type, severity, attacker address and ports, time, country, and details that depend on the event:
  - web attacks and bots: the single access log line that triggered the event (up to 2,000 bytes), the URL and the user agent;
  - SSH, mail, database and FTP brute force: the count and the action taken, no usernames or log lines;
  - DNS: the queried domain and the process that asked;
  - file integrity: the path and the old and new SHA-256 and size;
  - when session tracking is on: SSH logins (user, address, duration, the commands run, up to 2,000 characters) and `sudo` commands;
  - failed agent updates: the last lines of the agent's own service log;
  - security updates: the package manager's output.
- Malware findings:
  - the file path, its SHA-256, the signature or YARA rule, and the matching line or strings (up to 200 bytes). Before it is sent, a value assigned to a secret's name (`DB_PASSWORD`, `AUTH_KEY`, `api_key`, `token`...) and any long mixed-case token are replaced with `[redacted]`, and an excerpt that mentions a private key is replaced whole. Credential files (SSH keys and `~/.ssh`, `~/.aws`, `~/.kube`, `~/.gnupg`, `.my.cnf`, `.pgpass`, shell histories) are not scanned by the signatures, and a YARA match in one is sent without an excerpt;
  - for the WordPress database check: the post ID and title, the option name and the first 100 characters of its value, or the login and email of a new administrator.

  Process and system binary findings stay on the server; only the security score they feed into is sent.
- Malware hash lookup: the SHA-256 of scanned PHP files, sent to the dashboard only, without paths.
- Hardening scan results: each check's outcome and the setting values it looked at. For PHP, the file and line each value comes from and, before a `disable_functions` fix, up to 20 site files (`file:line`) that call those functions.
- Installed packages and versions, for the vulnerability check.
- The existing `INPUT` firewall rules, so they can be shown in the dashboard.
- Bans: address, reason, count and expiry.
- Hosting panel actions (unban, allow, disallow, scan): who did it, the address or path, and a note of up to 200 characters.
- Trust badge: whether the verification file was placed, removed or could not be placed for a domain, and the path or the reason.

The agent pulls its configuration, bans, allow list, rules, signatures and requested actions from the dashboard every 5 minutes, and at once when the dashboard signals a change. While a country is blocked it also downloads the country database ([DB-IP](https://db-ip.com) IP to Country Lite, CC BY 4.0) from the dashboard, at most once a day, sending only the checksum of the copy it has. On cPanel and Plesk servers, the panel plugins' `map` and `score` commands make the agent fetch this server's attack map and security score from the dashboard (at most every 5 and 15 minutes); these requests send only the agent's token and, for the map, the period asked for (24 hours or 7 days).

**Never transmitted:**
- Full log files (only the single lines described above)
- Whole files from your sites or system (only paths, hashes and the short excerpts described above)
- Environment variables
- Passwords and keys stored in files: database passwords from `wp-config.php` or `.env`, SSH keys, the contents of `/etc/shadow`. A secret that someone types on a `sudo` command line, or that appears in a requested URL, would be part of the command or log line sent with the event.
- Database contents beyond the WordPress fields listed above

**Direct connections from the agent to third parties** are downloads only and send nothing about your server:
- the Spamhaus DROP and Emerging Threats lists, and two public bot lists on GitHub, once a day (a bot list with an entry that matches ordinary browsers, or that changes too much of the list in use at once, is refused and the previous one kept; an entry too short to name one bot is left out);
- YARA Forge rules from GitHub, once a day, if YARA is installed, and only if the download matches the SHA-256 GitHub publishes for the release asset (otherwise the previous rules stay);
- agent updates from GitHub Releases.

The one exception is the WordPress checksum lookup at `api.wordpress.org`, which sends the WordPress version being checked. No data is shared with third parties by default.

**Peer mesh (opt-in, off by default):** with `mesh.enabled` in the config, the agent listens on TCP 27946 (configurable) and exchanges bans with the peer agents you list, and only with them: the banned address, its reason and time left, the sender's agent id, and a hello every 30 seconds. Connections from any other address are closed at once. Every message is authenticated with HMAC-SHA256 under a shared key file (root-owned, mode 0600, refused otherwise) and checked for its clock (±120 s) and replay; messages are not encrypted. A peer's ban is never applied to the allow list, private, own, dashboard or peer addresses, recent SSH or customer logins (checked without touching their protection), this server's DNS resolvers, NTP servers, gateways or the remote ends of connections it opened, CDNs or verified crawlers, nor in monitor mode. Each connection starts with a random challenge that every message must carry under its MAC, so captured messages cannot be replayed elsewhere. The agent never opens the port in the host firewall. Details: [docs/mesh.md](docs/mesh.md).

**Exception — AI incident analysis (opt-in, dashboard-only):** the dashboard offers an optional feature letting an operator submit incident details — and optionally free-text notes or log excerpts they choose to paste in — to get an AI-generated summary of likely cause, risk, and recommended actions. This is a manual action taken by a human operator in the dashboard, never something the agent does automatically. Anything submitted through it, including any text an operator chooses to paste, is sent to a third-party AI provider to generate the response. The dashboard shows this notice every time the feature is used. Nothing about the agent's own reporting changes — it still only ever transmits what is listed above.

## When the Dashboard Is Unreachable

The agent never needs the dashboard to protect the server. Detection, bans and blocks all run on the server.

**Unreachable.** Network errors, timeouts, DNS failures and server errors (5xx) are never treated as a refusal, and protection stays on for as long as the outage lasts:
- bans, the allow list, country blocks and closed ports stay in force;
- the state is kept in `/var/lib/infrafence/protection-state.json` and restored before the firewall is set up after a restart;
- events wait in a queue (up to 5,000 events and 16 MB) and are sent when the dashboard answers again.

**Refused.** The dashboard refuses an agent explicitly with a 401, or with a 403 from the dashboard itself on the heartbeat, sync, events or bans endpoint (for example, a suspended account).
1. Local protection stays in force. The agent waits before asking again, from 1 minute doubling up to 30 minutes, or every 30 minutes when the account is suspended.
2. After 24 hours of refusal without a single accepted request, the agent switches its protection off cleanly:
   - it removes its firewall chains, jumps and ipsets;
   - it removes its ModSecurity includes and user-agent blocking from the web server (the rule files stay on disk);
   - it stops the real-time malware watcher;
   - detection continues in monitor mode only.

   Other tools' rules are never touched, and SSH is checked afterwards.
3. Where the system shows `/etc/motd.d` at login, the agent writes `/etc/motd.d/infrafence`: *InfraFence no longer protects this server: the account is suspended or the subscription ended. Reactivate it at https://infrafence.com/billing*.
4. The agent keeps asking every 30 minutes. At the first accepted synchronization, protection is switched back on and the notice is removed.

The refusal clock is kept in `protection-state.json`, so a restart does not reset it.

## Binary Verification

Every release is built by [GitHub Actions CI](.github/workflows/release.yml) with full build provenance attestation. Binaries are signed with [Cosign](https://github.com/sigstore/cosign).

### Verify checksum

```bash
# Download checksum file from the release
curl -sL https://github.com/infrafence/infrafence-agent/releases/latest/download/checksums.txt

# Compare with your installed binary
sha256sum /usr/local/bin/infrafence-agent
```

### Verify Cosign signature

```bash
cosign verify-blob \
  --key https://raw.githubusercontent.com/infrafence/infrafence-agent/main/cosign.pub \
  --signature https://github.com/infrafence/infrafence-agent/releases/latest/download/infrafence-agent-linux-amd64.sig \
  /usr/local/bin/infrafence-agent
```

### Verify build provenance

```bash
gh attestation verify infrafence-agent-linux-amd64 --repo infrafence/infrafence-agent
```

### Verify the Helm chart signature

The Helm chart is signed with a dedicated GPG key (separate from the Cosign key used for binaries and container images):

```bash
curl -sL https://raw.githubusercontent.com/infrafence/infrafence-agent/main/infrafence-helm-signing-key.asc | gpg --import
helm verify infrafence-agent-<version>.tgz
```

## Uninstall

Complete removal:

```bash
curl -fsSL https://github.com/infrafence/infrafence-agent/releases/latest/download/install.sh | sudo bash -s -- --uninstall
```

Or manually:

```bash
sudo systemctl stop infrafence-agent
sudo /usr/local/bin/infrafence-agent uninstall --clean
sudo systemctl disable infrafence-agent
sudo rm /etc/systemd/system/infrafence-agent.service
sudo rm /usr/local/bin/infrafence-agent /usr/local/bin/infrafence-agent.bak /usr/local/bin/infrafence-agent-recover.sh
sudo rm -f /etc/motd.d/infrafence
sudo rm -rf /etc/infrafence/
```

`infrafence-agent uninstall --clean` removes every change the agent made to the host:
- its firewall chains, jumps and ipsets;
- its ModSecurity files and includes;
- user-agent blocking;
- the hardening drop-in files, PHP's `zz-infrafence-hardening.ini` included;
- the trust badge verification files it wrote.

Some things are not undone:
- **Package updates.** Packages the agent updated or installed on request stay installed.
- **Permissions.** Permissions it tightened stay tightened.
- **CSF.** CSF port changes stay in `csf.conf`.
- **Quarantined files.** Files the agent quarantined stay in `/var/lib/infrafence/quarantine`. Restore any you need from the dashboard before uninstalling, then delete `/var/lib/infrafence` yourself.

## Supported Versions

| Version | Supported |
|---|---|
| Latest release | Yes |
| Previous minor | Security fixes only |
| Older | No |

We recommend always running the latest version. With automatic updates turned on in the dashboard, the agent updates itself from GitHub Releases; otherwise it reports each new version.
