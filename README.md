<p align="center">
  <a href="README.md">English</a> ·
  <a href="README.it.md">Italiano</a> ·
  <a href="README.pt-br.md">Português (BR)</a> ·
  <a href="README.es.md">Español</a> ·
  <a href="README.fr.md">Français</a> ·
  <a href="README.de.md">Deutsch</a>
</p>

<p align="center">
  <img src="docs/logo.png" alt="InfraFence" width="200">
</p>

<h3 align="center">Stop the attack. Fix what let it in.</h3>

<p align="center">
  InfraFence blocks attacks on your Linux servers as they happen, inbound and outbound. Then it hardens, patches and checks the result, and undoes any fix that breaks something.<br>
  SSH brute force, web attacks, bots, malware, DNS and outbound threats, file integrity, Docker — with safe defaults, managed from one dashboard.
</p>

<p align="center">
  <a href="https://github.com/infrafence/infrafence-agent/releases"><img src="https://img.shields.io/github/v/release/infrafence/infrafence-agent?label=version&color=brightgreen" alt="Version"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-BSL%201.1-blue.svg" alt="License: BSL 1.1"></a>
  <a href="https://go.dev"><img src="https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white" alt="Go"></a>
  <a href="https://github.com/infrafence/infrafence-agent"><img src="https://img.shields.io/badge/Platform-Linux%20%7C%20OPNsense-orange?logo=linux&logoColor=white" alt="Platform"></a>
  <a href="https://securityscorecards.dev/viewer/?uri=github.com/infrafence/infrafence-agent"><img src="https://api.securityscorecards.dev/projects/github.com/infrafence/infrafence-agent/badge" alt="OpenSSF Scorecard"></a>
</p>

<p align="center">
  <a href="https://infrafence.com">Website</a> ·
  <a href="https://infrafence.com/pricing">Pricing</a> ·
  <a href="https://infrafence.com/docs">Docs</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="https://github.com/infrafence/infrafence-agent/issues">Issues</a>
</p>

---

## Why InfraFence

- **It sees what leaves the server.** It reports outbound connections to known-bad IPs and reads every DNS query at packet level, tied to the program that made it: DNS tunnels and DGA lookups arrive with a process name and pid.
- **It knows who was logged in.** Every SSH session gets a risk score from 0 to 100, which rises when the WAF, file integrity, malware, port scan, egress or DNS detectors fire while it is open.
- **Fixes that don't take production down.** After every change (closing a port, blocking outbound traffic, a hardening fix, a virtual patch) it checks SSH and the monitored sites, and undoes the change if they stop answering.
- **AI that acts only within fixed limits.** AutoMode picks from a fixed catalogue of actions, never runs commands of its own, and never blocks your own addresses or SSH logins. Actions that aren't automatic (for example closing a MySQL or PostgreSQL port that isn't under attack, some PHP fixes, a virtual patch outside the automatic rule) wait for approval in the dashboard, and only an owner or admin signed in with two-factor authentication can decide them. [What needs your approval](https://infrafence.com/docs/automode#what-needs-your-approval)

Starter is free for one server, paid plans from $8.90 per server per month: [see pricing](https://infrafence.com/pricing).

## Quick start

Create an install token in the dashboard (Servers → Add server), then on the server, as root:

```bash
curl -fsSL https://github.com/infrafence/infrafence-agent/releases/latest/download/install.sh | sudo bash -s -- --token <YOUR_TOKEN>
```

Want to see what it would do first? Add `--dry-run` (no token needed): it downloads the agent, checks the server read-only, prints the plan and changes nothing.

An OPNsense firewall? See [OPNsense firewalls](#opnsense-firewalls).

> **[Get your token at infrafence.com](https://infrafence.com/add-server)** — the Starter plan is free and includes 1 server with full protection.

## Free security audit

No account needed. On the server, as root:

```bash
curl -fsSL https://infrafence.com/audit.sh | sh
```

It downloads the agent, verifies its checksum and release signature (with `openssl`, as `install.sh` does: without `openssl` it stops before downloading anything), runs a one-shot read-only audit (at most a minute, at low priority) and deletes the binary. It installs nothing and changes nothing: no service, no firewall rule, no package, no configuration file.

- **What it reads:** the SSH configuration, the listening ports (databases, Redis, Docker API… open to the internet), pending updates from the package manager's cache, the firewall and brute-force protection in place, accounts with UID 0 or no password, world-writable system files, risky PHP settings, and the failed SSH logins and web attacks of the last 24 hours in the logs.
- **What it sends:** check ids and short facts (for example `ssh.password_auth: yes`), counts, and the addresses that attacked the server. The attacking addresses are the ones in the server's logs: if failed logins or suspicious requests came from your own office, or through a CDN or proxy in front of the server, that address can be in the list (the dashboard drops the address the report is uploaded from). Never the host name, the server's addresses, user names other than root, file contents or secrets. Every field is printed before it is sent, and in a terminal it waits 5 seconds first (Ctrl+C cancels, nothing is sent); you get a private link to the result, valid for 7 days.
- **Send nothing:** add `--no-upload` and the report is printed in the terminal only:

```bash
curl -fsSL https://infrafence.com/audit.sh | sh -s -- --no-upload
```

---

## What it detects

### SSH & brute force
15 detection patterns in the SSH log: failed passwords, invalid users, PAM failures, pre-auth scanning, protocol mismatches, key-exchange drops. Attackers are banned at the firewall for escalating durations — 24 hours, 7 days, 30 days, then permanent — or for the duration you choose in the dashboard. An address many people share at once (a Cloudflare WARP exit, `104.28.0.0/16`) is still banned when it attacks, but an automatic ban lasts 1 hour, then 3, then 6 at most: minutes later the same address is a real visitor's.

### Web Application Firewall
Reads your web servers' access logs and scores every visitor IP:

| Attack type | Score | Mode |
|---|:---:|---|
| RCE / Web shell / Shellshock | +50 | Score-based |
| Scanner UA (sqlmap, nikto, nmap, nuclei…) | +50 | Score-based |
| SQL injection / SSRF / Web exploit | +40 | Score-based |
| Honeypot trap (decoy paths you define as custom rules) | +40 | Score-based |
| Path traversal / Header injection | +30 | Score-based |
| WordPress brute force | +30 | Threshold (10 req / 2 min) |
| Medusa login brute force (`/auth/user/emailpass`, `/auth/customer/emailpass`) | +30 | Threshold (10 failed / 2 min) |
| XSS / `.env` probe / XMLRPC | +25 | Score-based |
| Config probing | +20 | Score-based |
| 404 flood | +15 | Threshold (15 req / 5 min) |
| HTTP flood (`http_flood`) | — | Direct ban (600 req / 1 min from one address, all sites together) |

**HTTP flood** is not scored: one address that sends 600 requests or more in a minute (10 per second; static files not counted), across all the access logs together (every vhost, cPanel domlogs including HTTPS, nginx, Apache, LiteSpeed), is banned at once for 30 minutes, 6 hours if it floods again within 24 hours of the previous ban, then 24 hours. The threshold (requests per minute, from 120 to 10,000) and the mode (off, detect only) are set in the dashboard; in Learning it is only reported. Never banned: whitelisted, private and CGNAT addresses, the server's own, verified search engine crawlers (forward-confirmed reverse DNS) and CDN edges (Cloudflare, Fastly, Akamai, Sucuri, Imperva, CloudFront, QUIC.cloud): a flood from a CDN edge is reported once, because the site logs the CDN instead of the visitor (turn on `mod_remoteip` or `real_ip`).

Scores decay by 5 points per minute. Action levels: **observe** (30) → **slow down** (60) → **block** (80) → **firewall ban** (100). From the dashboard you can see every built-in rule, change weights, thresholds and per-type mode, turn off single patterns, and add your own rules (URL, User-Agent or Referer, plain text or regex). Each release publishes the built-in catalog as `waf-catalog.json`.

### Bot management
About 1,500 bots recognized from public lists updated daily ([crawler-user-agents](https://github.com/monperrus/crawler-user-agents), [ai.robots.txt](https://github.com/ai-robots-txt/ai.robots.txt), both MIT) — search engines, AI crawlers, AI assistants, SEO tools, scanners, monitoring, link previews and more. Fake search-engine bots are unmasked through forward-confirmed reverse DNS: a request that claims to be Googlebot or Bingbot but does not come from Google or Bing is scored like any other bad request and banned when it keeps going, while the real Google, Bing, Yahoo, DuckDuckGo and Apple crawlers are never banned by a bot block rule. For each category, or each single bot, you choose in the dashboard: **allow**, **log only** or **block**. **AI crawlers** (the ones that copy sites to train models or build an index) and **AI assistants** (Claude, ChatGPT, Codex, Cursor and the other tools people use themselves, in the browser, from the command line or through a connector) are two categories: blocking the first does not touch the second.

A blocked bot is refused, its address is not banned: nginx or Apache refuses its requests if you allow web server changes; otherwise the address is kept off ports 80 and 443 of that server for an hour, while mail, SSH, FTP and the control panel stay open to it. A request the web server logged with an authenticated user is never a reason to block, and a bot's name counts only as a whole word.

### Malware scanner
- **Signature scanning** — 28 built-in patterns for web shells, backdoors, crypto miners and phishing kits
- **YARA engine** — web-relevant community rules from [YARA Forge](https://github.com/YARAHQ/yara-forge), refreshed daily, only from sources whose license allows commercial use (signature-base, ReversingLabs). Needs the `yara` tool (4.0 or later), installable with one click from the dashboard
- **Every finding** explains why it matched, its severity and the file's SHA-256, with links to check it on public malware databases
- **Framework detection** — WordPress, Laravel, Django, Symfony, CakePHP, CodeIgniter, Node/Express, Rails, Joomla, Drupal
- **Framework security checks** — `.env` exposure, DEBUG mode, APP_KEY, loose permissions, Telescope, wp-config
- **Heuristics** — Shannon entropy detection, timestamp anomalies in upload directories
- **Bounded, without blind spots** — in cache, build, log and version-control folders (`cache`, `storage`, `dist`, `.git`...) only the files PHP runs are read; in `vendor` and `node_modules` installed by Composer or npm, only the PHP files changed after the install, and every PHP file when there is no install record or it is less than 2 days old (at most 2,000 files per site and scan, the next scan going on from there). Files over 2 MiB are checked by their first and last MiB; PHP files are read whole up to 4 MiB, and a larger one is checked by its first and last 2 MiB and reported as `LARGE_PHP_FILE` (low). Security plugins (Wordfence, Sucuri...) are left to the hash lookup and heuristics only in their own folder, `wp-content/plugins/<name>` or a Joomla `components/<name>`
- **System integrity** — modified system binaries (`dpkg -V` / `rpm -Va`), rootkit indicators
- **Credential scan** — exposed `.env` files, SSH key permissions, `.git` in the web root, cloud credentials
- **WordPress database scan** — injected scripts in posts and options, rogue admin users
- **Process detection** — running crypto miners, reverse shells, suspicious scripts from `/tmp`
- **Quarantine and ignore** — one click moves a malicious file to `/var/lib/infrafence/quarantine/` (restorable) or marks a false positive so future scans skip it
- **Scheduled scans** every 3, 6, 12 or 24 hours, plus "Scan now" from the dashboard
- **Real-time watcher** — checks upload directories every 30 seconds for new PHP files
- **Every site's document root** — cPanel, HestiaCP/VestaCP, Plesk (`httpdocs`, subdomains, additional domains) and every enabled virtual host in the Apache (following `Include`/`IncludeOptional`, cPanel's `/etc/apache2/conf/httpd.conf`), nginx and OpenLiteSpeed/LiteSpeed configuration, read only and bounded
- **Scan paths and exclusions per server** — extra folders and folders or patterns never scanned, set in the dashboard; each scan has its own id, a time limit (6 hours by default, then it ends as `timed_out` with the folders done so far) and reports every 10 minutes while it runs
- **Fewer false positives** — WordPress checksums compared for core files only (not `wp-content/`); PDF font definition files (TCPDF/FPDF) and empty `index.php` stubs are not reported as PHP in uploads, but are still read by the signatures and YARA
- **PHP versions serving the sites** — the software inventory lists every PHP-FPM pool, mod_php and CGI runtime with the sites mapped to it, besides the CLI version

### ModSecurity inline WAF (optional)
- Only when you allow web server changes in the dashboard settings — off by default
- Never on servers whose configuration is managed by a hosting panel or a configuration-management tool
- For Apache with mod_security2: 13 rules (SQL injection, XSS, RCE, SSRF, path traversal, Shellshock, Log4Shell, Spring4Shell, scanner blocking), blocking on the first request
- Safe: if Apache's configuration test fails, the change is rolled back
- A block by a virtual patch, or by a rule tagged with a CVE, is reported with that CVE (`cve`, and `cves` when several), so the dashboard can tell which vulnerabilities are being attacked
- An existing ModSecurity audit log is read too: OWASP CRS and Comodo WAF (cPanel) matches are reported by attack type (SQL injection, XSS, RCE, path traversal...); a Comodo rule whose message names no known attack stays `unknown`. Only requests ModSecurity stopped count as blocks: an attack it only logged is reported as `info`, and a rule that only tracks traffic is not reported

### Outbound and DNS threat detection
- **Outbound connections** to IPs on public threat-intelligence lists, downloaded by each server once a day (known-hijacked netblocks, the Emerging Threats compromised-hosts list)
- **DNS inspection** — every DNS query and answer is read at packet level (UDP 53, read-only, with a filter run in the kernel) and tied to the program that made it: queries to unexpected or malicious DNS servers, domains resolving to known malicious IPs, DNS tunnels, and malware generating random domains (DGA)
- The server's own DNS service and antivirus or anti-spam lookups are recognized and not reported
- Inbound blocking of the listed networks is off by default and can be turned on in the dashboard (needs `ipset`)

### File integrity & persistence monitoring
SHA-256 baselines with an alert on every change:
- Core system files — `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/sudoers` (+ `sudoers.d/*`), `/etc/ssh/sshd_config`, `/etc/hosts`, `/etc/resolv.conf`
- Scheduled tasks — `/etc/crontab`, `/etc/cron.d/*`, per-user crontabs
- SSH persistence — `authorized_keys` for root and every user under `/home/*`
- `/etc/ld.so.preload` and systemd units (`/etc/systemd/system/*.service`, `*.timer`)

### SSH session risk scoring
Tracks every SSH session end-to-end — auth method, source IP reputation, login hour, privileged commands (`sudo`, `useradd`, `passwd`, `crontab`, `su`) — and scores it 0-100 on close. **Sigma correlation**: if another detector (WAF, integrity, malware, port scan, egress, DNS) fires while a session is open, that session's risk score jumps. **Recurring automation**: the same key from the same address at a regular cadence (a deployment panel such as Coolify logging in as root every few minutes, a backup job) is recognised; its sessions are still recorded, scored on their commands only (factor `recurring_automation`, severity info). A new key or a new address keeps the normal scoring.

### And more
- **Port scans** — every incoming connection attempt is seen (TCP SYN, read-only kernel filter): 15 or more ports from one address in 10 minutes, or 30 or more from 3 or more addresses of one network, is a port scan. Only ports nothing answered count: never open services, nor the data connections of a passive-mode FTP client (FileZilla) to the passive range of Pure-FTPd, ProFTPD or vsftpd, read from their configuration (cPanel included); the same client trying other ports is still reported. Banning port scanners is off by default; when it is on, only an address that also completed connections to 3 or more open ports of the server is banned (a probe of a closed port is a single packet, and its source address can be forged). The others are reported with `unauthenticated_source: true`, and `not_banned: unverified_source` when banning is on; `handshake_ports` in the event says how many open ports the address completed a connection to
- **Mail, database and FTP** — brute force detection for Postfix, Exim (cPanel `exim_mainlog`, Debian `exim4/mainlog`), Dovecot, Roundcube, MySQL, PostgreSQL, MongoDB, Pure-FTPd, ProFTPD and vsftpd. Mail events say what the log line says: the targeted mailbox, the protocol (SMTP, submission, IMAP, POP3, ManageSieve, Roundcube), the login method, the attempts from the address, and for relay probes the recipient and its domain. A failed mail login is a `warning`; from the fifth failure from the same address within 5 minutes the event is `critical` and the address is banned. Without a syslog mail log (`/var/log/mail.log`, `/var/log/maillog`), as on Debian 12+ and Fedora without rsyslog, Postfix and Dovecot are read from the systemd journal. On every server, with or without a hosting panel, database bans count failed logins only: a dropped connection (MySQL `Aborted connection`, PostgreSQL `could not receive data from client`) is reported at most once per 5 minutes per address, never banned. Never banned for failed database logins, also not for their country: from the first minute, the clients the database itself authorizes (the addresses and ranges of the MySQL/MariaDB accounts' hosts, locked and expired accounts included, and of `pg_hba.conf`), on cPanel/WHM the Additional MySQL Access Hosts, and the allow list; after 3 of the last 7 days, the regular clients that hold a connection open for 2 minutes or more (a connection pool, a replica; Docker-published ports included). Everyone else, such as an application allowed only by a `%` grant, needs the allow list. An application with a wrong password is reported as `not_banned`
- **Exposed databases** — MySQL/MariaDB, PostgreSQL, Redis and MongoDB listening on all addresses (`0.0.0.0`, `[::]`) or on a public address, read from the kernel's socket table at start and every 10 minutes; the event names the address and is sent again only when it changes
- **Docker-aware** — finds web containers' logs and protects published container ports (`DOCKER-USER`)
- **Country blocking** from the dashboard (needs `ipset`). The agent downloads the country database from your dashboard ([DB-IP](https://db-ip.com) IP to Country Lite, CC BY 4.0) only while a country is blocked, at most once a day. The allow list, the server's own addresses and the SSH sessions logged in when a country is blocked are never blocked (a connection still trying to log in, such as a brute force, does not count). [Country blocking](https://infrafence.com/docs/country-blocking)
- **Hosting panels recognized** (24, e.g. cPanel/WHM, Plesk, DirectAdmin, CyberPanel, HestiaCP, Coolify, Easypanel) and **LiteSpeed / OpenLiteSpeed** — InfraFence never edits a configuration a panel or LiteSpeed manages
- **Monitor mode** (Learning) — detect everything, block nothing: automatic bans already in place are suspended and come back with Protection if they have not expired; bans you added yourself stay in force
- **System metrics** — CPU, memory, disk and network

---

## Beyond detection

What InfraFence adds on top of the detectors above, each with its page in the [docs](https://infrafence.com/docs):

- **Hardening, vulnerabilities and security score** — about 40 hardening checks, with one-click fixes for the safe ones; known vulnerabilities (CVE) of the installed packages in order of real risk: exploited in the wild (CISA KEV) first, then exploit probability (EPSS); a security score from 0 to 100. The SSH checks read the configuration sshd really uses (`sshd -T`, or the files in sshd's own order) and name the file and line that set each value: a drop-in in `sshd_config.d`, such as cloud-init's `50-cloud-init.conf`, wins over `sshd_config`. The SSH fixes never edit `sshd_config`: they go in a drop-in read first and are undone if sshd still uses another value. [Hardening and vulnerabilities](https://infrafence.com/docs/hardening-cve)
- **PHP hardening** — finds risky PHP settings in every runtime and pool, and fixes the safe ones. Fixes go in a file of its own (`zz-infrafence-hardening.ini`), are tested and undone if a site stops answering; `cgi.fix_pathinfo` and `disable_functions` need approval. The agent also watches the PHP configuration and reports a risky value as soon as it appears. This is configuration hardening and watching: nothing is loaded into PHP, and it is not a protection running inside your applications. [PHP hardening](https://infrafence.com/docs/hardening-cve#php-hardening)
- **Close exposed ports, block bad destinations** (Pro · AutoMode) — each change is checked and undone if it breaks something. Egress is never blocked to an address logged in over SSH; a connection to SSH that has not logged in protects nobody. A destination the server talks to regularly (on 3 of the last 7 days, such as a customer's API) is never blocked automatically when it shows up on a threat list: the block waits for your approval. A database or admin port is never closed while one of its regular clients is not on your whitelist: an address connected to it on 3 of the last 7 days (the agent looks at the established connections once a minute, read only), or on cPanel/WHM an Additional MySQL Access Host, which counts from the first minute. Learning takes a few days: on a new server, whitelist your application and backup servers and start in monitor mode. [Ports and egress blocking](https://infrafence.com/docs/ports-egress)
- **Virtual patches for exploited vulnerabilities** (Pro · AutoMode) — a targeted ModSecurity rule shields vulnerable software until you install the update; Apache with ModSecurity. Magento and Adobe Commerce are covered (CosmicSting, CVE-2024-34102; SessionReaper, CVE-2025-54236), and the Magento installations found in the web roots are listed with their release in the software inventory, so the dashboard can check their vulnerabilities too. [Virtual patches](https://infrafence.com/docs/virtual-patches)
- **Emergency mode** — one red button: for 24 hours InfraFence responds to the attack by itself, with the same safe catalogue and limits as AutoMode (Basic and higher). [Emergency mode](https://infrafence.com/docs/emergency-mode)
- **Alerts** by email, Slack, Discord, Telegram or webhook, plus a weekly summary email. [Alerts](https://infrafence.com/docs/alerts)
- **AI analysis** — an instant analysis of every incident on every plan, computed in the dashboard; an AI analysis with one-click safe fixes on Pro and higher. [Events and activity](https://infrafence.com/docs/events-activity)
- **InfraFence network and attack map** — optional sharing: addresses that attack several customers are flagged, and network figures are shown only where 3 or more organizations contributed. [The InfraFence network](https://infrafence.com/docs/infrafence-network) · [Attack map](https://infrafence.com/docs/attack-map)
- **Trust badge** — the “Monitored by InfraFence” badge links to a public trust page with the last check, the attacks blocked in the last 30 days and the protections active. To prove the domain is served by your server, the agent places a verification file, `/.well-known/infrafence-verification.txt`, in the site's document root, and removes it when the badge is turned off. A site in a container behind a reverse proxy (Coolify, Traefik, Caddy) has no document root on the host: the agent writes nothing there and the dashboard verifies the domain with a DNS TXT record, `_infrafence.<domain>`, instead. It is not a certificate. [Trust badge](https://infrafence.com/features#trust-badge) · [See an example trust page](https://infrafence.com/trust/demo)
- **Protection when the dashboard is unreachable** — bans, the allow list and country blocks stay in force, new attacks are still banned, and events wait in a queue. Attack events may fill at most four fifths of it and are dropped first, so a flood never pushes out malware, quarantine, update or agent events; when their share is full, those of one type and address within a minute are merged into one with `aggregated_count` and `aggregated_since`. From 1.0.53, after 30 seconds without the dashboard the events go to a journal on disk (`/var/lib/infrafence/event-journal`, root only), so an outage of days or weeks, or a restart meanwhile, loses none of them; when the dashboard is back they are sent in their original order, 100 at a time, while new urgent events go first. The journal takes at most 256 MB and never more than 5% of the free space on its disk; when it is full, attack events are merged and then the oldest dropped, never malware, quarantine, update or agent events, and one warning event reports what was dropped and merged. [When the dashboard is unreachable](https://infrafence.com/docs/dashboard-unreachable)
- **Next to CSF and other tools** — InfraFence keeps to its own chains and never edits CSF's files or another tool's rules; after `csf -r` it puts its own rules back within seconds. [Coexistence with other security tools](https://infrafence.com/docs/coexistence) Next to Imunify360, which recreates its rules every minute and puts its own chains first, InfraFence moves its jump back ahead within seconds (expected: logged once an hour, never an alert) and also drops its bans in the raw table, before Imunify360's chains, so they hold meanwhile. A ruleset saved while the agent runs (`netfilter-persistent save`, `service iptables save`, HestiaCP) restores at boot: `infrafence-ipsets.service` creates the agent's ipsets, empty, before the restore.
- **cPanel & WHM plugin** (available) **, DirectAdmin plugin** (available) **and Plesk extension** (available), included in the Basic, Pro and AutoMode plans and in the free trial — protection status, bans, findings, events and per-site scans inside the panel. [cPanel & WHM](https://infrafence.com/integrations/cpanel-whm) · [Hosting panels](https://infrafence.com/docs/hosting-panels) · [WHM plugin](https://infrafence.com/docs/whm-plugin)

---

## Safe on production servers

- **Checks before it changes** — `infrafence-agent preflight` is a read-only scan of the server (firewall and other security tools, web servers, hosting panels, configuration management, package operations, resources). The installer runs it before changing anything; the agent runs it at start and daily.
- **Your own SSH access is known from the first minute** — at start and once a day the agent reads, read only and within fixed limits, the successful SSH logins of the last 30 days from the auth logs (rotated and gzipped ones too), the SSH service's journal and `wtmp`. Those addresses, and every login seen afterwards, are never banned by the agent (brute force, port scan, country, threat lists, bans from the dashboard or the InfraFence network) and are listed in the dashboard. A login older than what the logs keep is unknown: the whitelist stays the guarantee. Deploy and automation accounts (a user that logged in from more than 10 networks in 30 days, or one listed in the dashboard) protect no address. [Known SSH logins](https://infrafence.com/docs/ssh-brute-force#known-ssh-logins)
- **A customer who just logged in is not banned at the first suspicion** — an address with a successful login to cPanel, WHM, webmail (cPanel's), DirectAdmin, mail (Dovecot, authenticated SMTP in Exim and Postfix) or FTP in the last 7 days is reported but not banned for a forgotten mail client with an old password, a burst of 404s or failed SSH, database or site logins; AutoMode's and the network's bans wait too. Event details say `not_banned: customer_login`. It is not a free pass: a web shell, code or SQL injection, configuration probe or scanner bans at once, and the protection ends after failed logins on 5 accounts that never logged in from that address within a day, 300 failed logins in an hour, or the third other detection within a day. Blocked countries, threat lists and your own firewall rules still apply. Only logs your customers cannot write to count; logins to mail and FTP servers that log through syslog are read from the systemd journal. Plesk: mail and FTP logins, not yet the panel's own.
- **Your database clients are not cut off** — on every server, from agent 1.0.43, the database watcher never bans the clients your database authorizes by address (MySQL/MariaDB account hosts, `pg_hba.conf`) or WHM's Additional MySQL Access Hosts, from the first minute, nor, after 3 days, a regular client that keeps a connection open, however many logins fail; a dropped connection never counts toward a ban. Whitelist any other client, such as an application allowed only by a `%` grant
- **Conservative defaults** — web server changes and inbound threat-list blocking are off until you turn them on; agent updates are notify-only until you choose automatic updates, which are then installed only inside your update window (e.g. 02:00-05:00 in your time zone; an update you ask for with "Install now" and a security release are installed at once), and only cosign-signed releases are installed.
- **IPv6 like IPv4** — from 1.0.49 bans, the allow list, threat lists, blocked countries, blocked bots (web ports), closed ports, blocked destinations and your firewall rules are enforced over IPv6 too, in the same chains in `ip6tables` (iptables-legacy or iptables-nft) with sets of their own (`infrafence-bans6`, `infrafence-allow6`, `infrafence-threat6`, `infrafence-geo-xx6`, `infrafence-webblock6`, `infrafence-egress6`). Neighbour discovery, "packet too big", loopback and private sources always pass. **A rule without a source address that blocks applies to IPv4 and IPv6; a rule without a source that allows stays IPv4 only**, so an update never opens a port over IPv6: to open one over IPv6, give the rule an IPv6 source. Over IPv6 a rule that blocks everyone spares the allow list and the addresses with an SSH session open or an SSH login the agent protects. On a server without IPv6 or with IPv6 disabled nothing changes and nothing fails; there an IPv6 ban is refused instead of being shown as active. Without `ipset` usable by `ip6tables`, IPv6 bans and blocked destinations are one rule each, and threat lists and countries apply over IPv4 only.
- **Dedicated firewall chains** — every rule lives in the agent's own `INFRAFENCE` chains, jumped to from `INPUT` (and `DOCKER-USER`), rebuilt atomically and repaired automatically within seconds if another tool (ufw, firewalld, CSF) removes them. A tool that rewrites the same rules on a timer is repaired every time but summarized once an hour, not reported every minute. Your existing rules are never modified. Whitelisted IPs are exempted, never opened.
- **Clean uninstall** — removes the agent and everything it added: firewall chains, web server changes, the service. A saved ruleset that still holds InfraFence's chains is named, with the command that saves it again.

---

## How it works

```
SSH, web, mail, database and FTP logs · DNS packets · connections · files
    │
    ▼
Detectors (per log line, per packet, periodic scans)
    │
    ▼
Per-IP scoring (web) / thresholds (SSH, mail, DB, FTP)
    │
    ▼
Ban → ipset "infrafence-bans" in the INFRAFENCE chain
      (without ipset: one rule per IP in the chain, up to 500)
    │
    └──► event and ban reported to the dashboard (HTTPS)

Dashboard changes (settings, bans, whitelist, rules, scans)
    └──► pushed to the agent in about a second (real-time channel),
         checked on every heartbeat (60 s), full sync every 5 minutes
```

The agent **never bans** reserved or private IPs, the server's own addresses, the dashboard's address, or whitelisted IPs — even if it's asked to.

---

## Install

### Linux

```bash
curl -fsSL https://github.com/infrafence/infrafence-agent/releases/latest/download/install.sh | sudo bash -s -- --token <YOUR_TOKEN>
```

| Option | Effect |
|---|---|
| `--dry-run` | Check the server and print the plan; change nothing. No token needed |
| `--no-ipset` | Don't install `ipset` (bans still work, up to 500; country and threat-list blocking need it) |
| `--fips` | Run the agent in FIPS 140-3 mode ([FIPS 140-3](#fips-140-3)); kept on re-runs and updates, `--no-fips` turns it off |
| `--skip-checksum` | **Unsafe.** Install even when the release checksum or signature can't be downloaded (the binary is not verified at all). Only for a network that blocks the `.sha256` and `.sig` files and nothing else |
| `--uninstall` | Remove the agent and everything it added |

The agent is downloaded only from GitHub Releases, and the installer stops if the release's checksum or signature is missing or doesn't match. The Let's Encrypt root certificate it may need (ISRG Root X1) is built into the script, with a pinned fingerprint, instead of being downloaded. [What the installer does](https://infrafence.com/docs/what-the-installer-does)

**Requires:** x86-64 or ARM64, root access, `iptables`; systemd, upstart or sysvinit. The installer uses `apt`, `dnf` or `yum` for missing dependencies and installs `ipset` only when the server check says it's safe.

**Tested before every release** on 15 distributions: Ubuntu 20.04, 22.04, 24.04 and 26.04, Debian 12 and 13, Rocky Linux 8 and 9, AlmaLinux 8 and 9, CentOS Stream 9, Oracle Linux 9, Fedora 41 and 42, Amazon Linux 2023. Each one runs the real installer, detects an SSH brute-force attack, bans it at the firewall and uninstalls cleanly. Other Debian- and RHEL-family distributions usually work: run the installer with `--dry-run` first. See [Supported distributions](https://infrafence.com/docs/supported-distributions).

### Docker

```bash
docker run -d --name infrafence-agent --restart unless-stopped \
  --privileged --network host --pid host \
  -v /var/log:/var/log:ro \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -v infrafence-config:/etc/infrafence \
  -e INFRAFENCE_TOKEN=<YOUR_TOKEN> \
  ghcr.io/infrafence/infrafence-agent:latest
```

Multi-arch image (amd64 + arm64) published with every release. A Docker Swarm stack is in [docker-compose.swarm.yml](docker-compose.swarm.yml).

### Kubernetes

Create a cluster key in the dashboard (Settings → Kubernetes), then:

```bash
helm install infrafence-agent oci://ghcr.io/infrafence/charts/infrafence-agent \
  --namespace infrafence --create-namespace \
  --set apiKey="IFK-..." --set clusterName="production"
```

Every node registers as its own server. All the values, upgrades and GitOps: [Kubernetes](https://infrafence.com/docs/kubernetes) in the docs, and the [chart README](charts/infrafence-agent/README.md).

### Uninstall

```bash
curl -fsSL https://github.com/infrafence/infrafence-agent/releases/latest/download/install.sh | sudo bash -s -- --uninstall
```

---

## OPNsense firewalls

The same dashboard also protects a network from the OPNsense firewall in front of it. The firewall connects like a server, with its own install token.

The `os-infrafence` plugin installs the agent on the firewall. It fills only its own pf tables (bans, threat feed, blocked countries) behind block-only rules on the interfaces you choose, never adds a pass rule and never changes your rules or `config.xml`. It reads the firewall log, Suricata, SSH, GUI and VPN logins, and checks the firewall configuration read-only. In Learning it reports and blocks nothing; it never blocks private addresses, the firewall's own addresses and networks, gateways, DNS servers, VPN peers, the dashboard, the addresses administrators logged in from or the allow list.

**Supported:** OPNsense 26.1 and 26.7, amd64 and aarch64.

In the dashboard open **Servers → Add server → OPNsense** for a token, then on the firewall, as root (over SSH or *Diagnostics → Command Prompt*):

```sh
fetch -o - https://pkg.infrafence.com/opnsense-install.sh | sh
```

It checks the repository key against the fingerprint built into the script, adds the signed InfraFence repository and installs the plugin; updates then arrive from *System → Firmware* like any plugin. Open *Services → InfraFence*, choose the interfaces, paste the token and connect. Uninstalling the plugin empties its tables and removes its aliases. Details: [OPNsense](https://infrafence.com/docs/opnsense).

---

## Configuration

Almost everything is configured from the dashboard and reaches the servers in about a second: brute-force thresholds, ban duration, monitor mode, WAF rules, bot choices, whitelist, blocked countries, malware scan schedule, DNS inspection, web server changes, threat-list blocking, auto-updates. Full reference: [Configuration](https://infrafence.com/docs/configuration).

On the server:

| Environment variable | Effect |
|---|---|
| `AUTH_LOG_PATH` | SSH log file to read instead of the systemd journal (default: the journal on systemd hosts, otherwise `/var/log/auth.log` or `/var/log/secure`) |
| `WEB_LOG_PATH` | Web access logs, comma-separated (default: auto-detected from nginx, Apache, LiteSpeed, Caddy, HAProxy, Traefik, panels, Docker) |
| `MAIL_LOG_PATH`, `DB_LOG_PATH`, `FTP_LOG_PATH` | Override the detected mail, database and FTP logs |
| `MODSEC_AUDIT_LOG` | ModSecurity audit log |
| `GEOIP_DB_PATH` | Country database (MaxMind DB format) to use instead of the one downloaded from the dashboard to `/etc/infrafence/geoip-country.mmdb`; when set, nothing is downloaded |
| `INFRAFENCE_CONFIG` | Agent config file (default `/etc/infrafence/config.json`) |

Set them with `sudo systemctl edit infrafence-agent` (`[Service]` → `Environment=...`), then restart the service.

**Docker labels** on your containers: `infrafence.monitor` (`true`/`false`), `infrafence.log-path` (host paths), `infrafence.domain` (domains). From 1.0.35 the agent also lists the domains of the containers behind a reverse proxy, read only from the labels the proxy itself reads: Traefik's `traefik.http.routers.<name>.rule` (`Host(...)`; `HostRegexp` is skipped) and Caddy's `caddy` / `caddy_<n>` site addresses. That covers Coolify (`coolify-proxy`, Traefik or Caddy) with no label to add. They are refreshed every 2 minutes, reported with the heartbeat, and the agent never runs anything inside the proxy container.

**Traefik, Caddy, HAProxy and web servers in containers.** The same rules also read Traefik's access log (JSON or Traefik's default format), from the file set with `--accesslog.filepath` (found from the container's command, environment or static configuration file and its mounts) or from the container's output; Caddy's JSON access log (a host Caddyfile's `log { output file ... }`, or a Caddy container's output); HAProxy's HTTP log (`option httplog`) in `/var/log/haproxy.log`; and the output of nginx, Apache (httpd, WordPress) and LiteSpeed containers that publish port 80/443, or sit behind a proxy whose log is not read. Behind a proxy container the client is taken from `X-Forwarded-For` only for requests from the proxy's own address. In Traefik's and Caddy's JSON logs the client is the address that connected (`ClientAddr`, `remote_ip`); the client the proxy took from a forwarded header (`ClientHost`, `client_ip`) is used only for a connection from a private network address (a load balancer in front) or a Cloudflare edge, and then only the address that hop added (the rightmost of `X-Forwarded-For`). A Cloudflare edge address is never banned: the visitor is taken from `CF-Connecting-IP`, and a request without it is skipped. All of it is read only, through the Docker API; the agent never changes a proxy's configuration. Traefik writes no access log by default, Coolify's included: the agent then logs once what to add and reports it with the heartbeat, so the dashboard shows it. In Coolify, open **Servers › your server › Proxy › Configuration**, add these lines to the proxy's `command`, save and restart the proxy:

```yaml
      - '--accesslog=true'
      - '--accesslog.format=json'
      - '--accesslog.filepath=/traefik/access.log'
      - '--accesslog.fields.headers.names.User-Agent=keep'
```

The file is `/data/coolify/proxy/access.log` on the host and Coolify does not rotate it: add a logrotate rule with `copytruncate`. Behind Cloudflare also add `--accesslog.fields.headers.names.Cf-Connecting-Ip=keep`. Elsewhere (Dokploy, plain Traefik) `--accesslog=true`, `--accesslog.format=json` and the User-Agent line are enough: the agent reads the container's output.

**Commands:** `infrafence-agent preflight [--json]` (read-only server check), `infrafence-agent status [--json]` (local status, see below), `infrafence-agent version` (installed version), `infrafence-agent check`, `infrafence-agent uninstall --clean`. All commands: [Command reference](https://infrafence.com/docs/cli).

**When the dashboard can't be reached** (from 1.0.53), the agent keeps protecting with the last copy it received, however old: bans, allow list, blocked countries, monitor mode, firewall rules, WAF settings, bot policy, malware signatures and scan schedule, the threat feeds, bot lists, country database and YARA rules. Each is kept on disk (0600, replaced atomically), loaded again at start without the network, and replaced only by a newer copy, never dropped for its age. Events are queued and sent when the dashboard is back; bans made meanwhile are reported then. `sudo infrafence-agent status` prints whether the dashboard is reachable (or since when it is not), the last sync and heartbeat, the bans (own and from the dashboard), allow list, countries, event queue and the age of every list; `--json` gives the same as JSON. Exit status: 0 healthy, 1 offline or degraded (a stale list, protection switched off, the agent not running), 2 no status file. The agent writes it every 30 seconds to `/var/lib/infrafence/status.json` (OPNsense: `/var/db/infrafence/status.json`). After 15 minutes without the dashboard it logs one `WARNING` to the journal, a reminder every 6 hours at most, and on recovery one line with the outage's length and what was done locally. Two optional keys in `/etc/infrafence/config.json` (OPNsense: `/usr/local/etc/infrafence/config.json`), read at start:

| Key | Effect |
|---|---|
| `offline_alert_after_minutes` | Minutes without the dashboard before the warning (default 15, 1 to 10080) |
| `offline_alert_command` | Absolute path to an executable run at the warning, each reminder and the recovery: no shell, no arguments, 30-second limit (its whole process group is killed). It must be a regular file owned by root and writable by no one else, in directories owned by root and writable by no one else; symlinks are resolved and the target is checked and run. Checked at start and again before each run, or it is refused (logged). Its environment: `INFRAFENCE_EVENT` (`offline`, `offline_reminder`, `online`), `INFRAFENCE_AGENT_ID`, `INFRAFENCE_HOSTNAME`, `INFRAFENCE_OFFLINE_SINCE`, `INFRAFENCE_OFFLINE_SECONDS`, `INFRAFENCE_LOCAL_BANS`, `INFRAFENCE_EVENTS_QUEUED`, `INFRAFENCE_EVENTS_DROPPED`; never the agent token. Default: none |

Details: [docs/offline.md](docs/offline.md).

**Air-gapped servers** (from 1.0.54 on Linux, 1.0.55 on OPNsense firewalls): `install.sh --standalone --binary <file> [--policy <file>]` installs without token or network (monitor mode until a policy is set). With `"standalone": true` and a local `policy` in `config.json` the agent never contacts the dashboard, GitHub or any list publisher; events go to the journal and to an optional `alert_command`. Lists, signatures, YARA rules, the country database and agent updates arrive as Ed25519-signed offline bundles: `sudo infrafence-agent bundle verify|import <file>.ifbundle` checks everything before it changes anything and refuses downgrades. List imports on standalone agents need a signed offline licence (`infrafence-agent license install|show`); without one, protection and binary updates go on. `infrafence-agent policy check` checks a policy. On OPNsense, `opnsense-install.sh --standalone --repo <copy of the repository> [--policy <file>]` installs from a signed local copy of the package repository, the policy goes into the firewall's pf tables, and bundles carry the agent package (`bundle build --pkg`, the release's package with its signature, checked before pkg reads it), installed with pkg and rolled back if the new agent does not start. Details: [docs/airgapped.md](docs/airgapped.md).

**Peer mesh** (from 1.0.54, off by default): agents on the same network share bans directly, with no dashboard, so an attacker banned on one server is banned on its peers within seconds, also during a dashboard outage or on an air-gapped site. Each agent lists its peers (`host:port`, no discovery) and a shared key file in the `mesh` section of `/etc/infrafence/config.json`; create the key with `sudo infrafence-agent mesh keygen --out /etc/infrafence/mesh.key` and copy it to every peer (root, mode 0600). Peers talk over **TCP 27946** (open it between them only; the agent never opens it). Every message is authenticated with HMAC-SHA256, with a ±120-second clock window and replay protection; only the configured peers' addresses may connect. A peer's ban goes through the same checks and ban path as the agent's own (allow list, private and own addresses, the dashboard's and the peers' addresses, recent SSH and customer logins, the server's DNS resolvers, NTP servers, gateways and upstream connections, CDNs, shared VPN exits, verified crawlers, monitor mode), with per-peer rate and total limits and at most 24 hours, and is reported as `mesh:<reason>`. `sudo infrafence-agent mesh status [--json]` shows the peers, last seen, and sent/received/rejected counts. The mesh is an Enterprise feature: from the release after 1.0.54 it starts only with an installed licence that includes `mesh` (`sudo infrafence-agent license install <file>`), and an expired licence never stops a running mesh, it only warns. Details: [docs/mesh.md](docs/mesh.md).

**Hosting panels (cPanel/WHM, Plesk, DirectAdmin):** the panel plugins run `infrafence-agent panel <command> --json` as root and read one JSON object from stdout (`{"ok": true, ...}` or `{"ok": false, "error": "<code>", "message": "..."}`, exit status 0 only when ok). Commands: `status`, `bans [--limit N]`, `unban <ip>`, `allow <ip> [--note ...]`, `allowlist`, `disallow <ip>`, `findings [--limit N]`, `events [--limit N] [--since 24h]`, `coexistence`, `sites`, `scan <document root>`, `map [--hours 24|168]`, `score`, `ssh-logins [--limit N]`, `db-clients`; the ones that change something need `--actor <panel user>` and are reported to the dashboard as events with source `panel`. The command talks to the running agent over `/run/infrafence/panel.sock` (root only, mode 0600, no network listener); without a running agent it still answers, with `"agent_running": false`. The plugins are for the Basic, Pro and AutoMode plans (agent 1.0.34 or later): `status` always answers, with `"entitled"` and `"entitlement"` (`ok`, `plan_required`, `unpaid`, `unknown`); every other command answers only that error, with no data, when the organization is not entitled (a plan without the plugins, protection switched off after 24 hours of refusal, or a plan not known yet). The plan of the last successful sync is kept across restarts, so a dashboard outage doesn't blank the plugin. `map` (this server's attacks by country and category) and `score` (its security score and 30-day trend) come from the dashboard, need agent 1.0.33 or later, and are cached by the agent: at most one request every 5 minutes for the map and 15 minutes for the score, with `"stale": true` when the dashboard can't be reached. Every field of every reply: [docs/panel-json.md](docs/panel-json.md).

**Open or resolved:** every problem event the agent reports (an exposed database port, a changed system file, a risky PHP setting, malware...) carries `details.subject` (`port:tcp/3306`, `file:/etc/passwd`...). From 1.0.34, `panel events` and `panel findings` say whether each problem is still `open` or `resolved` (`subject`, `state`, `resolved_at`, `resolved_how`): resolved in the dashboard, or fixed by the agent itself (a port its firewall closed, a fix applied and verified, a file quarantined, a package updated). A database port the agent's firewall closes is no longer reported as exposed when the agent restarts. Details: [docs/panel-json.md](docs/panel-json.md#problems-and-resolution).

**Who reaches the server, event details:** from 1.0.41, `panel ssh-logins [--limit N]` lists the addresses with an SSH login in the last 30 days (users, first and last login, count, read from the logs and/or seen live, country when the agent's country database has it) and `panel db-clients` the regular clients of the database, cache and admin ports (seen on 3 or more of the last 7 days, first and last seen) and the declared ones (cPanel's Additional MySQL Access Hosts); each says whether it is on this server's allow list now (`allowed`). Each SSH login also says whether the login guard protects the address (`protected`), and when not, why (`not_protected`: only SSH service users logged in from it). Both are answered on the server from the lists the agent already keeps, without asking the dashboard. `panel events` also gives each event's `details` the plugins show: the mailbox, protocol, login method and attempts of a mail attack, the CVE, attack type, rule set and site of a WAF block, the database and addresses of an exposed database (`bind_address`). Details: [docs/panel-json.md](docs/panel-json.md#ssh-logins).

**Plugin version:** the panel plugin is updated from the dashboard (Panel plugins), not with the agent. From 1.0.35 the agent reads the installed WHM plugin's version (read only: `/usr/local/share/infrafence-whm/VERSION`, else the `infrafence-whm` package; at start, at most hourly, and again as soon as its VERSION file changes) and sends it with the heartbeat (`panel_plugin`). `panel status` shows it as `plugin_installed`, next to `plugin_latest`, the latest release the dashboard sends in the sync, so the plugin can say when an update is available. From 1.0.50 it does the same for the DirectAdmin plugin (`/usr/local/directadmin/plugins/infrafence/VERSION`, there is no package), and from 1.0.58 for the Plesk extension (`/usr/local/psa/admin/plib/modules/infrafence/VERSION`). Details: [docs/panel-json.md](docs/panel-json.md#status).

---

## Not available yet

Honest list of what isn't there today:

- **SSH detection patterns per server** from the dashboard

These are being worked on; the [changelog](CHANGELOG.md) says when they land.

---

## Architecture

```
┌──────────────────────────────────────────────┐
│              InfraFence dashboard             │
│   web app + API · Postgres · real-time push   │
└───────────────────────┬──────────────────────┘
                        │ HTTPS (agent → dashboard)
                        │ real-time channel (dashboard → agent)
        ┌───────────────┼───────────────┐
        ▼               ▼               ▼
   ┌─────────┐    ┌─────────┐    ┌─────────┐
   │  Agent  │    │  Agent  │    │  Agent  │
   │  (VPS)  │    │ (Docker)│    │  (...)  │
   └─────────┘    └─────────┘    └─────────┘
```

The agent is a single static Go binary (~9 MB, no dependencies), running as a systemd (or upstart/sysvinit) service or a Docker container. On the demo server it uses about 25 MB of memory and under 1% CPU.

---

## Security & trust

| | Detail |
|---|---|
| **Source-available** | The agent is licensed under BSL 1.1: free for production use on your own and your customers' servers, fully transparent, and you can audit every line before installing. |
| **What it reads** | System and web server logs, website files for the malware scan (including `.env` and configuration files), WordPress posts and users for the WordPress scan, and the server's DNS traffic and network connections. |
| **What it sends** | Security events only: attacker IP, type, time and the details needed to understand them — for a web attack the single log line that triggered it, for malware the file path and the matched text. Full logs and files never leave your server. No telemetry, no third-party sharing. |
| **Firewall** | Its own `INFRAFENCE` chains; your existing rules are never modified. |
| **Signed binaries** | Every release is built by GitHub Actions with [Cosign](https://github.com/sigstore/cosign) signatures and [build provenance attestation](https://github.com/infrafence/infrafence-agent/attestations). |
| **Clean uninstall** | `install.sh --uninstall` removes the agent and everything it added. |
| **FIPS 140-3** | The agent uses a FIPS 140-3 validated cryptographic module (the Go Cryptographic Module v1.26.0, CMVP certificate #5581); FIPS mode is opt-in. See below. |

Details in [SECURITY.md](SECURITY.md).

### FIPS 140-3

Release builds (Linux amd64 and arm64, the Kubernetes builds and image, and the FreeBSD/OPNsense build) are compiled against the frozen **Go Cryptographic Module v1.26.0** (snapshot `v1.26.0-cd900eea`, Go 1.27.5 or later), NIST CMVP certificate [#5581](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581): the agent uses a FIPS 140-3 validated cryptographic module. FIPS mode is **off by default**, so the agent behaves as before; turn it on with:

| Install | Option |
|---|---|
| Linux (`install.sh`) | `--fips` (a systemd drop-in, `infrafence-agent.service.d/fips.conf`, with `GODEBUG=fips140=on`; kept on re-runs and agent updates; `--no-fips` removes it) |
| Docker / Compose / Swarm | `-e INFRAFENCE_FIPS=true` |
| Helm | `--set fips.enabled=true` |
| OPNsense | `infrafence_fips="YES"` in `/usr/local/etc/rc.conf.d/infrafence`, then restart the service |

In FIPS mode TLS uses only FIPS-approved versions, cipher suites, key exchanges and certificates (TLS 1.2 and 1.3 with AES-GCM, NIST curves and ML-KEM hybrids), and the agent's cryptography runs the module's self-tests and approved algorithms. The agent logs the mode and the module version at start (`[fips] FIPS 140-3 mode on; Go Cryptographic Module v1.26.0 (v1.26.0-cd900eea)`). The validation covers the cryptographic module, not the agent or InfraFence as a product. More in [docs/fips.md](docs/fips.md).

---

## Contributing

Contributions are welcome. Please [open an issue](https://github.com/infrafence/infrafence-agent/issues) before large changes.

```bash
go build -o infrafence-agent ./cmd/infrafence-agent
go test ./...
bash scripts/firewall-integration.sh   # real firewall tests in Docker
```

## License

The agent is source-available under the [Business Source License 1.1](LICENSE) (licensor: ComCart S.r.l.). Production use with the InfraFence dashboard is free on any number of servers, including your customers' servers, as long as you don't use it to build a competing product. From version 1.0.56 the Enterprise features (standalone/offline or air-gapped operation, offline bundles, the peer mesh and management by an on-premises dashboard) need, in production, a commercial licence issued by ComCart S.r.l. under an agreement with you; removing or bypassing the licence check to use them is not permitted. Evaluation, testing and development stay free. Four years after each release, that version becomes available under the Apache License 2.0.

<p align="center">
  <a href="https://infrafence.com">infrafence.com</a>
</p>
