# Changelog

All notable changes to the InfraFence Agent.

## v1.0.47
- **fix: only requests ModSecurity stopped are reported as ModSecurity blocks.** The audit log also holds requests that were let through and matched a rule that only logs (Imunify360 has many, for example one that tracks logins to the WordPress REST API); until now each was reported as `modsecurity_block`, whatever the answer. A block is now an entry whose rule denied the request (`Access denied ...`, with any status, a redirection or a closed connection) or with `Action: Intercepted`; the response status alone does not count, as a site can answer 403 on its own. A request let through is no longer reported, unless the rule names a kind of attack (OWASP CRS tags, Comodo WAF messages): then it keeps its type (`sql_injection`, `xss_attempt`...) with severity `info`, so it does not count towards AutoMode bans. Every event from the audit log has `blocked` (`true` or `false`) in its details.
- **fix: a request ModSecurity let through no longer hides other events of its address.** It neither keeps the web log rules from reporting for 30 seconds nor uses up the limit of one ModSecurity event every 10 seconds per address, so a block right after it is reported.
- **fix: normal `admin-ajax.php` requests are no longer a WordPress brute force.** Ten POSTs to `/wp-admin/admin-ajax.php` in 30 seconds scored as `wp_bruteforce` whatever the answer, so visitors on a checkout page, editors and the site's own background jobs could be reported and banned. Only refused requests (400, 401, 403) that the log shows without a Referer count now; log formats that do not have the Referer never count here. The `wp-login.php` and `xmlrpc.php` rules are unchanged, and floods are still covered by `http_flood`. Password guessing through a plugin's own AJAX form that answers 200 to a wrong password is no longer detected from the access log.
- **fix: Facebook's crawler and iMessage link previews are no longer banned as false bots.** Meta publishes no reverse DNS for part of its networks, so its real crawler failed the check and was reported as `bot_spoofed`; it is now recognised by Meta's own networks too. Link previews that iPhones and Macs request with Facebook's and Twitter's names in the User-Agent are recognised as previews and not banned. Naming Facebook in the User-Agent does not exempt a client from the other rules.
- **fix: IPv6 bans no longer break the restore of the IPv4 ones.** The bans were loaded in one batch into an IPv4 set: the first IPv6 address stopped it, so after a rebuild of the set the bans could be incomplete and lifted ones could stay. IPv6 addresses are now left out of that set. They are still not blocked by the firewall.
- **performance: the real-time malware watcher reads only the upload directories that changed.** Every 30 seconds it checked every file in them, images included: on a server with 2.4 million uploaded files that took about 40% of one CPU core all the time. New and modified PHP files are still found within about 30 seconds; on network file systems that do not update directory times, a new file can take up to 10 minutes.
- **fix: rotated access logs are not held open.** The first file opened for each access log stayed open after it was rotated and deleted, and kept its disk space until the agent restarted.

## v1.0.46
- **security: files in web roots are read safely and in bounded amounts.** Framework detection (WordPress, Laravel, Symfony, CakePHP, Joomla, Node), the framework checks, the plugin and theme inventory, the WordPress core file check and the `.env` check read only regular files, never through a symbolic link, never a FIFO or a device, and never more than a fixed size (1 MiB for configuration and version files, 16 MiB for `composer.lock`). A marker file that is a symbolic link no longer counts, and, as for the malware scan, nothing is read through a directory symlink a site user owns that leads out of their own directory (a site laid out that way is reported without its framework version or inventory). Until now a crafted file in a web root could make the agent run out of memory and restart repeatedly, or wait forever. Reported by @arhuman (KwalitAI).
- **security: long lines no longer end the signature check of a file.** The signature pass now checks every line of a file (files up to the 2 MiB scan limit), whatever its length; until now the part of a file after a very long line was not checked by the signatures. Line numbers and matches are otherwise unchanged. Reported by @arhuman (KwalitAI).
- **security: quarantine works only inside the web root.** The web root is opened as a directory reached without any symbolic link, the file is opened through it without following a symbolic link and checked to be the file that was validated, its content is copied into quarantine (mode 0400, synced to disk, a new file that never replaces an earlier copy) from that open file, and the original is removed only if its name, in the same open directory, still leads to the same file; otherwise the copy is kept and the request fails, and nothing is removed. Files over 256 MiB are refused. Until now a directory changed between the check and the move could make the quarantine reach a file outside the web root. Restore uses the same web root opening. Reported by @arhuman (KwalitAI).
- **security: access logs and container log paths.** Access logs are opened only as regular files, read at most 16 MiB at a time (a backlog read over several passes is not counted for `http_flood`, from its first part to its last), and a line over 1 MiB is dropped up to its end; a log path from a container's configuration can no longer lead out of its mount, and files found in a container's mounts are used only when they are regular files. cPanel `.user.ini` files are no longer read through a symbolic link.
- **security: memory ceiling for the service.** `infrafence-agent.service` gets `MemoryHigh=1G` and `MemoryMax=2G` (`MemoryLimit=2G` before systemd 231): new installs from install.sh, and existing units at the first start of the updated agent, unless the unit already sets a memory limit (or is a symbolic link). `Restart=always` is unchanged, so a runaway agent is restarted instead of pressing on the host's memory.
- **security: SSH, database, FTP and mail log patterns take the client's address where the server writes it.** The SSH patterns apply only to sshd's own messages (an `sshd`, `sshd-session` or `sshd-auth` tag ending the line's header) and are anchored on the whole message; a user name holding " from " is not counted. MySQL and vsftpd lines are anchored on the server's text after the address, ProFTPD and Pure-FTPd lines are read only as their own program's, PostgreSQL failures count for the client of the backend's own "connection received" line (with `log_connections` and `%p` in `log_line_prefix`), and older MongoDB lines only when they hold one address. A name a client chose can no longer get another address banned. Addresses are checked as such, so IPv6 and `::ffff:` clients of SSH, databases and FTP are detected too. Pure-FTPd's real log format is now recognised.
- **security: sshd's messages are trusted only from sshd.** The journal is read as JSON: a message that names sshd is used only when journald saw it come from an sshd process running as root. The 30-day SSH login history protects an address only on a login sshd itself recorded (its journal messages, a login record with the client's address); a login found only in a log file counts only for an address the journal or the login records also have, and a live login read from a log file only once its SSH session is seen open. The session tracker reads each program's own message, anchored. `SSH_CONNECTION` in a process's environment counts only for a connection an OpenSSH server process running as root holds, on a port sshd listens on. A journal entry over 1 MiB no longer stops the SSH follower.
- **security: every log is followed within bounds.** The SSH, session, database, FTP, mail and ModSecurity tails read only regular files, never waiting on a FIFO, a bounded amount at a time, and drop an over-long line up to its end. ModSecurity audit log entries are read with their own boundaries only, keep only the sections parsed (64 KiB each) and need a valid source address.
- **security: file integrity reads bounded, monitors on their own deadlines.** Monitored files are read only if they are regular files of at most 10 MiB, without blocking; a user's `authorized_keys` is never read through a symbolic link. Each security monitor runs with a deadline, so one stuck read never stops the others (a late result is still reported).
- **security: only root's programs and sockets.** `yara`, the Docker CLI and `mysql` are run only from the system's program directories, and only if root alone can change them; the search of `/opt` and `/snap` is gone. A Docker or Podman socket is used only if root owns it in directories only root can change. At start, `PATH` keeps only directories root alone can change, and `DOCKER_HOST` only such a socket. The WordPress database check runs `mysql` with a minimal environment, so root's own MySQL options never apply.
- **security: DNS inspection reads only answers to this server's queries.** An answer is analysed only if it matches a query the server sent in the last 5 seconds, once; the analyzer's state, the answers read per packet, the packets per source address and the queue of events are bounded.
- **security: malware findings never quote a secret.** A value assigned to a secret's name and long mixed-case tokens are replaced with `[redacted]` in the excerpt sent with a finding, and an excerpt mentioning a private key is replaced whole. Credential files (SSH keys, `~/.ssh`, `~/.aws`, `~/.kube`, `~/.gnupg`, `.my.cnf`, `.pgpass`, shell histories) are not scanned by the signatures, a YARA match in one keeps no excerpt, and a custom scan path inside a directory of credentials is refused.
- **security: port scan and flood monitors count only clients' connections.** They read half-open connections (`SYN_RECV`) and established ones to ports the server listens on, over IPv4 and IPv6; the server's own outgoing connections no longer count.
- **security: smaller fixes.** The shared address range 100.64.0.0/10 is never banned, nor reported as a port scanner. Registration secrets go to `infrafence-agent register` and `curl` through stdin or a private file, never a command line, and the container's registration response is kept in a private temporary directory. The real-time channel's auth endpoint must be on the dashboard's host. GeoIP database metadata is checked within a fixed budget. The router agent's state directory in `/tmp` must be its own (root, 0700, not a symlink) and its files are written through temporary files of their own. The upload watcher's memory is bounded. Unused credential-scan code is removed.
- **tests:** regression tests and fuzz targets for the SSH, database, FTP, session and journal parsers, crafted user names and real log formats, forged journal entries, FIFOs and devices in place of monitored files and logs, untrusted sockets and binaries, spoofed DNS answers and secret redaction; regression tests for symbolic links, FIFOs and devices in place of marker, version, inventory and `.env` files, bounded reads, a signature match after a 300 KiB line, line numbering, quarantine with a directory, the web root or the file swapped between the check and the move or before the removal (nothing outside the web root touched, no other file of the web root removed), the same file quarantined twice in one second, a file over the limit, a backlog over several reads, access logs that are FIFOs or devices, container log paths with `..`, symlinked `.user.ini`, and the memory lines added to a unit. The distribution matrix's rotated-log login (198.18.7.8) now also has its record in a rotated wtmp, as sshd writes it, so the confirmed path is tested, and a forged login (an sshd line for 198.18.7.9 written with `logger`, confirmed by nothing) must not be imported and a brute force from it must be banned (`loginhist_forged=ok`). The FTP client of the port scan test uses 198.18.8.2 instead of an address of the shared range, which is never reported.
- **security: bot patterns are checked before they are used.** A User-Agent pattern from the public bot lists or the dashboard that matches ordinary browsers (a corpus of desktop, mobile and in-app browsers), is a generic browser word, or is too short to name one bot is not used, whatever its action. A downloaded bot list with an entry that matches ordinary browsers, with fewer than 200 entries, or that changes more than a quarter of the list in use is refused and the previous list kept (a list refused only for its change and downloaded unchanged three days in a row is taken).
- **security: web server UA blocking writes only safe patterns.** A pattern is written into the Apache or nginx configuration only when it is made of printable characters from a fixed set, with no quote, brace, comment, variable or control character, no unsafe escape and no nested repetition, and at most 200 bytes; nginx entries are always quoted. The generated file is checked line by line before it is written, written through a temporary file, tested, and on failure restored only to a previous file that passes the same check. A file written by an earlier version that does not pass it is replaced with an empty list.
- **security: an access log line can no longer stop the agent.** A line ending right after the request's closing quote crashed the access log tail; every line is now processed under a recover (a failing line is skipped and logged). Status and size are parsed in linear time, and `vhost_combined` lines with a port (`example.com:443 203.0.113.5 ...`) now give the client address.
- **security: access logs a site user controls never ban.** Logs under `/home/*/logs`, `/var/www/*/logs`, Plesk subscriptions and OpenLiteSpeed vhosts, and any log a login user owns or can replace, are read by their real path without following a symbolic link, at most 2,000 of them (20 per directory); their requests raise events (at most 30 a minute per log) but never a ban, are not counted for `http_flood`, and are counted apart for the thresholds.
- **security: CDN edges are never banned by the web rules.** A request whose client is a Cloudflare, Fastly, Akamai, Sucuri, Imperva, CloudFront, Google Cloud or QUIC.cloud edge address is counted for `http_flood` (which reports an edge instead of banning it) and otherwise not checked; the log is named once with what to change (mod_remoteip, real_ip). The client field of a host's combined log must be an address, used in its canonical form.
- **security: web rule fixes.** `http_flood` counts a backlog's lines by their own time when it is within the window (a tail that fell behind during a flood no longer leaves it uncounted). A request is static only by its path's extension and never with a script in its path. URLs are decoded escape by escape (an invalid escape no longer stops the decoding). A bot that is not blocked still goes through the Shellshock, header injection and login brute force rules. `bot_unknown` is reported once an hour per address; reverse port scans run a few at a time and never for reserved addresses. A ModSecurity report no longer switches the log rules off for an address. Per-site thresholds use the site name in lower case without port or trailing dot.
- **security: bounded YARA and hash reads.** Files over 32 MiB are not given to YARA (and yara 4.2+ gets `--skip-larger`); matches printed before a YARA timeout are kept. File hashes for findings are computed for files up to 256 MiB. Web root walks list directories through the open root, never by path.
- **Web logs:** a log rotated by renaming it is read from the start of the new file; custom log paths are read and set without a data race.
- **tests:** regression tests for symbolic links, FIFOs and devices in place of marker, version, inventory and `.env` files, bounded reads, a signature match after a 300 KiB line, line numbering, quarantine with a directory, the web root or the file swapped between the check and the move or before the removal (nothing outside the web root touched, no other file of the web root removed), the same file quarantined twice in one second, a file over the limit, a backlog over several reads, access logs that are FIFOs or devices, container log paths with `..`, symlinked `.user.ini`, and the memory lines added to a unit; malicious and browser-matching bot patterns against both generators (with fuzz targets that parse the output as Apache and nginx do), bot list sanity checks, access log lines that crashed the parser (with fuzz targets for every format), untrusted logs, CDN edges, the backlog by line time, WAF evasions, rotation by rename, a directory swapped during a walk, and sparse files for YARA and hashing.

## v1.0.45
- **feat: HTTP flood rule (`http_flood`).** One address that sends 600 requests or more in 60 seconds (10 per second) is banned at once, counted across every access log the agent reads together: all vhosts, cPanel domlogs, nginx, Apache and LiteSpeed. Until now only concurrent connections were counted (`internal/monitor/flood.go`), and keep-alive kept them low: on a cPanel server one address sent about 42,000 requests in a few minutes without a reaction. Static files served as such (by extension, status below 400, no `.php` in the path) are not counted; a request logged both by nginx and by the Apache behind it counts once, and a log file reachable under two names (a symlink) is read once. A chunk of more than 8 MB read at once (a replay, a tail held up) is not counted. It is a direct threshold rule, not a score, so the flood stops within the minute: the first ban lasts 30 minutes, one within 24 hours of the end of the previous lasts 6 hours, the next ones 24 hours (the ban is reported with its `expires_at`, also when it is reported later from the outbox). The threshold is `waf_config.thresholds["http_flood"]` in requests per minute, clamped to 120-10,000 (logged once). A type missing from an explicit `enabled_types` list is off, as for every rule: the dashboard must add `http_flood` to saved lists. `detect_only_types` makes it report only, as does Learning. One event per ban, at most one an hour per address when only reported. Event details (all strings, as for every event): `requests`, `window_seconds`, `threshold`, `top_hosts` and `top_paths` (JSON objects, at most 3 entries, `{"example.com":451}`), `status_mix` (JSON object by status class, `{"2xx":580,"4xx":20}`), `sampled_requests` (the requests those counts cover, from a quarter of the threshold on), `user_agent`, `method`, `uri`, `action` (`banned` or `reported`), `not_banned` (`learning`, `detect_only`, `dns_unavailable`, `cdn_edge`), `ban_level`, `ban_seconds`, `ban_until`, `fcrdns_verified`, and for a CDN edge `cdn` and `hint`; `action`, `not_banned` and `cdn` come from the agent only, never from the log. Values from the log are cut to 256 bytes with control, format and line separator characters replaced. Never banned, logged once: whitelisted addresses (dashboard and panel), loopback, private, link-local and CGNAT addresses, the server's own and the protected ones, addresses with an SSH login in the last 30 days, and search engine crawlers confirmed by forward-confirmed reverse DNS. An impostor is banned; when DNS cannot decide, the first crossing is only reported (`not_banned: dns_unavailable`) and a flood still going on within the hour is banned, so a reverse zone made to fail does not shield it. A CDN edge (Cloudflare, Fastly, Akamai, Sucuri, Imperva, Amazon CloudFront, Google Cloud, QUIC.cloud) is never banned either: the site logs the CDN instead of the visitor, so one `http_flood` event per log file a day says so (`not_banned: cdn_edge`, `cdn` with the provider's name, `hint`: turn on `mod_remoteip` or `real_ip`). Bounded: 50,000 addresses counted at once (≈100 bytes each, 12 five-second buckets); when full, the counter with the fewest requests of a few is dropped, never one past a quarter of the threshold; details recorded for at most 1,024 addresses; O(1) per request.
- **fix: cPanel HTTPS requests are read.** The domlogs' `<domain>-ssl_log` files were skipped, so on cPanel only plain HTTP requests reached the web rules; they are read now, as are the logs in the per-account directories (`domlogs/<user>/`, written in the last 7 days, only regular files and directories owned by root and not writable by group or others), each file once. Compressed and rotated copies (`.gz`, a name ending in a number), bandwidth and FTP logs are still skipped.
- **Bans are also dropped in the raw table, before NAT and any other tool's chain.** A new chain, `INFRAFENCE-RAW`, jumped to from raw `PREROUTING`, drops the agent's ban set (`infrafence-bans`) before conntrack, NAT and every filter chain, so a ban holds whatever the order of the rules in `INPUT`. Until now another tool could put its own chain first for the 0 to 3 seconds before the guard moved InfraFence's jump back: Imunify360 does it every minute, and its chain accepts graylisted and captcha traffic on its webshield ports, so an address InfraFence banned and Imunify360 graylisted could pass its captcha to the sites meanwhile. The chain holds only the bans: loopback and the agent's allow set (protected addresses, the server's own public addresses, the dashboard whitelist) return first, as in the `INFRAFENCE` chain; nothing is ever accepted there; threat feeds and country blocks stay in the filter table. Forwarded traffic passes raw `PREROUTING` too: a banned address reaches no container or VM on the server either (Docker's published ports were already covered through `DOCKER-USER`). IPv4 only (there is no IPv6 ban set), with ipset only, and only while protection is active: none in Learning (monitor mode) or while the agent is suspended, removed by `uninstall --clean` and when protection is switched off; an agent restart leaves it in place until the saved mode is known. Where the raw table or the set match is missing (old kernels, some containers, OpenVZ), the agent logs it once and keeps the bans in the filter table as before.
- **Imunify360's rule recreation is expected, not a conflict.** Imunify360 recreates its iptables rules every minute ("Rules and sets successfully recreated" in `/var/log/imunify360/console.log`, with or without InfraFence) and puts its `INPUT_imunify360` and `OUTPUT_imunify360` jumps first; the guard moves InfraFence's jumps back ahead within seconds, which is right: Imunify360's chain can accept traffic, so InfraFence's bans must come first. When a restore only does that, behind the chains of an Imunify360 installed on the server, the agent now logs the first one at once and then one line an hour ("jump order restored 60 times in the last hour after Imunify360 recreated its rules (expected)") instead of a line a minute, and reports them to the dashboard as one `firewall_rules_restored` event an hour with severity `info` and `expected_after` (never a `firewall_conflict`; a `warning`, still at most one an hour, only where the raw-table early drop is not available, since banned traffic Imunify360 accepts then gets through for those seconds); they do not slow the guard down. A restore counts as expected only when every rule that could accept ahead of InfraFence's jump is a jump to an Imunify360 chain, at least 30 seconds after the previous one. Any other restore (a jump or chain removed, another tool's chain first) is logged and reported at once as before. CSF, firewalld, ufw and Plesk Firewall rebuild only when asked and remove the agent's jumps rather than reorder them, so their restores stay reported as they happen. `panel coexistence` says so for Imunify360.

## v1.0.44
- **feat: free server audit, no account needed.** `curl -fsSL https://infrafence.com/audit.sh | sh` (as root) downloads the latest agent, verifies its checksum and its cosign release signature with `openssl` (without `openssl` or `base64` it stops before downloading anything and says how to install them), runs `infrafence-agent audit` once, and deletes the binary and its temp directory: it installs and changes nothing (no service, no firewall rule, no package, no configuration file). `audit.sh` is POSIX sh (dash, busybox sh, bash), caps every download's size (100 MB for the binary, 4 KB for the checksum and the signature), says why it needs root, runs the agent from a temp directory that allows execution (`/tmp`, else `/var/tmp`, else `/dev/shm`), and is a signed release asset (`audit.sh`, `audit.sh.sha256`, `audit.sh.sig`). `infrafence-agent audit [--upload URL | --no-upload] [--json]` is read-only and bounded: at most a minute (collection stops at 40 s, a watchdog ends the run at 58 s), nice 10 and the lowest best-effort I/O priority, the last 24 hours of the auth log or journal (at most 32 MB per file, 64 MB of journal) and of the access logs (8 MB per file, 64 MB, 50 files); pending updates come from the package manager's cache only (`apt-get -s` without locking or writing its cache, `dnf -C` with its log in the audit's temp directory; no `apt update`, nothing downloaded). Commands, including those the shared checks run by name, come only from `/usr/sbin`, `/usr/bin`, `/sbin` and `/bin` (the audit's PATH is pinned to them), never from root's PATH. It reuses the agent's checks (preflight, the hardening scanner's SSH, account and permission checks, the database-exposure rules, the SSH and web watchers' patterns, the PHP checks) and reports them as the stable ids of report schema 1 (`ssh.password_auth`, `ssh.root_login`, `ssh.default_port_open_to_world`, `services.db_public`, `services.admin_public`, `updates.security_pending`, `updates.reboot_required`, `os.eol`, `firewall.none`, `bruteforce.no_protection`, `users.uid0_extra`, `users.empty_password`, `files.world_writable_system`, `php.dangerous_settings`, plus `files.sensitive_permissions`, where a world-readable `sshd_config` such as Ubuntu's default 0644 is not a finding, only one writable by group or others or not owned by root; the agent's own hardening check is unchanged), with the listening ports, the pending updates, the attacks of the last 24 hours (failed SSH logins, suspicious web requests, the top attacking addresses) and the protection in place. A privacy filter runs last: no host name, server address, user name other than root, path under `/home`, file content or secret can be in the report; facts are at most 200 characters, `os.version` and `os.kernel` one short token (else redacted); an attacking address that is on one of the server's interfaces is dropped. `RELEASE_BASE` and `INFRAFENCE_AUDIT_URL` override where `audit.sh` downloads from and uploads to, and it prints a line when either is set. It prints an English summary and every field that is sent; when standard output is a terminal it says "Uploading in 5 s, press Ctrl+C to cancel (or run with --no-upload)" and waits 5 seconds (no wait when the output is not a terminal); then it POSTs the report to `https://infrafence.com/api/v1/audit/report` and prints the private result link (the token is in the URL fragment); `--no-upload` sends nothing and prints the report as text and JSON. The distribution matrix runs it on all 15 distributions before installing anything, and checks that no file, firewall rule, unit or process changed.
- **The hardening check's end-of-life list is current:** Ubuntu 20.04, 24.10 and 25.04, Debian 11, Fedora up to 42 and Amazon Linux 2 are reported as no longer supported (`VER_OS_EOL`). `USERS_UID0` and `USERS_EMPTY_PW` now carry their count in `details.count` (never the account names).

## v1.0.43
- **fix: the database watcher no longer bans legitimate clients.** Only failed logins count toward a database ban (5 in 5 minutes). A dropped connection (`db_suspicious`: MySQL/MariaDB `Aborted connection`, PostgreSQL `could not receive data from client`), logged whenever a client goes away without saying goodbye, times out or a pool resets, is never counted and is reported at most once per 5 minutes per address, with `lines` (the dropped connections since the last report); a port scanner that leaves only such lines is no longer banned by the database watcher (the port-scan detector is unchanged). On every server, with or without a hosting panel, a regular client that holds its connections open is never banned by the database watcher, not for its country either: an address seen on 3 of the last 7 days on a database, cache or admin port the agent samples (MySQL, PostgreSQL, MongoDB, Redis and the rest of its closable list, published container ports included) with, on each of those days, one connection (same client port) established for 3 consecutive one-minute samples, so at least 2 minutes: longer than MySQL's `connect_timeout` and PostgreSQL's `authentication_timeout` defaults, so a host that only opens connections without logging in does not qualify. A connection pool, a replica, a long-running job do; a client that connects for a moment (a PHP page) does not: whitelist it. On cPanel/WHM the addresses in the Additional MySQL Access Hosts (addresses, ranges, `a.b.c.%` patterns) are protected too, from the first minute. An application with a wrong or just changed password is reported once per window as `db_brute_force` (critical) with `action=not_banned`, `not_banned=regular_client` or `declared_mysql_host` and `attempts`, and logged as `[dbwatcher] not banning X: known database client (...)`; a country ban it is spared is reported once per window too (`reason=geoblock_xx`). The guard's answer is kept for the window. Unknown addresses are banned as before, also for their country. Held connections are counted from this version on, so after the update a client is known only once it has been seen on 3 days: until then, and for any new client, whitelist it. Accepted residual risk: a host that keeps an unauthenticated connection open (an idle Redis or MongoDB connection, which those services allow) on 3 of 7 days becomes known. The check before closing a port (`regular_clients`) is unchanged: it still counts every connection, short ones included. The client log (`/var/lib/infrafence/db-clients.json`) gains a `held` count per day; nothing new goes to the dashboard.
- **feat: the database declares its clients, on every server.** Besides the WHM access hosts, the agent reads hourly, read only, the clients the database itself authorizes: the hosts of the MySQL/MariaDB accounts (`SELECT DISTINCT Host FROM mysql.user` through the local socket as root, with `--defaults-file=/root/.my.cnf` when it exists, else the socket's own authentication; `mysql` or `mariadb`, 5 s connect and 10 s overall timeout, never a prompt; on cPanel this includes each account's Remote MySQL hosts) as clients of 3306 (`source` `mysql_grants`; locked and expired accounts count too: an administrator granted them), and the `host`, `hostssl`, `hostnossl`, `hostgssenc` and `hostnogssenc` lines of PostgreSQL's `pg_hba.conf` (the file `SHOW hba_file` names via `runuser -u postgres -- psql -w`, else `/etc/postgresql/*/main/pg_hba.conf`, `/var/lib/pgsql/*/data/pg_hba.conf`, `/var/lib/pgsql/data/pg_hba.conf`) as clients of PostgreSQL's port (`pg_hba`; `SHOW port` in the same call, else `port` of the `postgresql.conf` next to the file, else 5432; `include` directives are not followed). The clients are run from fixed system directories (`/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`, `/usr/local/bin`, `/usr/local/mysql/bin`), never `$PATH`, with a fixed environment (`PATH` of those directories, `LANG=C`, `HOME=/root`, `PGCONNECT_TIMEOUT=5`: no `PG*` or `MYSQL_*` of the agent's), at most 1 MiB of output (a partial last line dropped), and a client that leaves a background process holding its output is not waited for more than a second after it exits; reads never overlap. Only addresses, ranges, address/netmask and `a.b.c.%` patterns of public networks count: never `%`, `localhost`, loopback, private ranges, `all`, `0.0.0.0/0`, `::/0`, `samehost`, `samenet`, `reject` lines or host names (not resolved; the ignored names are logged once). A source that cannot be read (no client, access denied, a timeout under load, a restart, no file) keeps the entries of its last read, still reported, so a short outage neither drops the protection nor removes them in the dashboard; logged once per failure streak and when it is read again. These declared clients are never banned by the database watcher for a failed login on their own database, from the first minute and whatever their connections, so a PHP application that opens one short connection per page is protected when its address is in a grant or in `pg_hba.conf` (`not_banned` `mysql_grant` or `pg_hba`); declared ranges wider than a /16 (IPv4) or /48 (IPv6), from any source, are left out (logged once each): they neither protect from bans nor hold back closing a port. They go to the dashboard with the WHM hosts (`declared`, with their port and source), `panel db-clients` lists them, and a port is not closed while one of its declared clients is not whitelisted (5432 included). Databases in containers are not read (no exec into a container): their published ports are covered by held connections and the allow list only. Everyone else, for example an application allowed only by a `%` grant, needs the allow list.
- **tests:** unit tests for dropped connections (MySQL and PostgreSQL lines, never counted, one event per window with the line count, the bounded map), a regular client against an unknown address at the threshold (MySQL and PostgreSQL), a server with no hosting panel (no access hosts file) whose PostgreSQL and MongoDB clients are protected, a declared host not banned for its country while an unknown address is (reported once), the guard asked once per window, the ban state forgotten after the window and the guard asked again, monitor mode, the held-connection rule (a pool against a client that reconnects with a new port every minute and a connection with a gap; saved and loaded), the sampler's established connections with the client port, and the guard's matching of regular clients, an IPv4-mapped address, declared addresses, a CIDR range and the addresses just outside it, and a `%` pattern, the grant hosts and `pg_hba.conf` parsers with every excluded form, the MySQL client path with a fake client (missing, access denied, root's option file), `pg_hba.conf` found through PostgreSQL, the usual paths or not at all, a short-lived client declared in a grant or in `pg_hba.conf` protected on its own database only, a wide declared range ignored, the declared clients reported with port and source, and a source that fails leaving the others. The distribution matrix installs no database server, so these are unit tests only.
- **fix: a ruleset saved while the agent runs restores at boot.** `netfilter-persistent save` (iptables-persistent), `service iptables save` (iptables-services) and HestiaCP, whose `v-update-firewall` saves to `/etc/iptables.rules` (`/etc/sysconfig/iptables` on RHEL) after every firewall change and restores it at boot with `hestia-iptables.service`, save the agent's chains too, and their rules match the agent's ipsets (`-m set --match-set infrafence-bans`, `infrafence-allow`, `infrafence-threat`, `infrafence-geo-*`, `infrafence-egress`). At boot the restore runs before the agent has created those sets, and `iptables-restore` refuses the whole file (`Set infrafence-allow doesn't exist`): the server came up without any of its saved rules, the customer's included, until someone loaded them again (netfilter-persistent even reports success). Reproduced on Debian 12 (iptables-persistent and HestiaCP's unit) and Rocky Linux 9 (iptables-services) across a real reboot. Now `infrafence-ipsets.service` (oneshot, `DefaultDependencies=no`, after `local-fs.target`, before `network-pre.target`, `netfilter-persistent.service`, `iptables.service`, `ip6tables.service` and `hestia-iptables.service`, wanted by `sysinit.target`) runs `infrafence-agent boot-sets`: it reads the saved rulesets (`/etc/iptables/rules.v4` and `rules.v6`, `/etc/sysconfig/iptables` and `ip6tables`, `/etc/iptables.rules`, `/etc/iptables/iptables.rules` and `ip6tables.rules`) and creates, empty, each `infrafence-*` set a rule there matches and that doesn't exist yet, with the type and size the agent gives it (`hash:ip` for bans and egress, `hash:net` otherwise, family `inet` like every set the agent makes; IPv6 files are not read for sets, the agent's IPv6 rules use none); it changes no rule and no existing set, and does nothing when no saved file references the agent. The restore then loads, and the agent fills the sets and rebuilds its chains when it starts. Without systemd, an `/etc/network/if-pre-up.d/infrafence-ipsets` hook does the same before ifupdown's own restore hooks (under `timeout 20` where available; it always exits 0). install.sh installs the unit (`boot-sets --install`), and the agent installs it at start on a host install.sh set up, so servers updated by the agent itself get it too; nothing is installed in a container or on Kubernetes. The agent installs it once (`/var/lib/infrafence/boot-sets-installed`): a unit the administrator later disables, masks or removes (or a hook removed) is left so, logged once per boot and agent version with what it means, and a symlink at the unit's path (`systemctl mask`) is never replaced; `boot-sets --install` puts it back. At start this runs in the background, with a 20 s timeout on every `systemctl` call, so a wedged systemd or D-Bus never holds up the agent. The agent never edits a saved ruleset.
- **fix: uninstall names the saved rulesets to save again.** `uninstall --clean` (and `install.sh --uninstall`) first stops and disables `infrafence-agent.service` (so a restart cannot put the chains or the unit back), removes the unit or hook and its markers (an administrator's mask is left), and then names each saved ruleset that still holds InfraFence's chains, with the command that saves it again (`netfilter-persistent save`, `service iptables save`, `v-update-firewall` on HestiaCP): restored at boot without the agent's sets it would fail as a whole, or bring the agent's rules back. The files are not changed.
- **fix: preflight says what happens to a saved ruleset.** The finding "Saved iptables rules are restored at boot" (now also for `ip6tables.service` and `hestia-iptables.service`) said InfraFence's rules in a saved ruleset are "simply re-checked", which was wrong: it now explains the boot order and the unit, and is a warning when a saved ruleset references the agent's sets and the unit is not installed.
- **tests:** unit tests for the sets read from saved rulesets (types, `inet` only, duplicates, other tools' sets left out), their creation (existing sets untouched, failures reported), the unit and hook (written once, enabled, removed; only on hosts install.sh set up, never in a container; a masked symlink never replaced; disabled or removed after the first install: not re-enabled or recreated; a read-only `/etc` logged once per boot), stopping the agent before an uninstall, the uninstall warning and the preflight finding. The distribution matrix (all 15) installs iptables-persistent with HestiaCP's save and boot unit (Ubuntu, Debian) or iptables-services (RHEL family, Fedora, Amazon Linux), checks that the agent's restarts leave the unit disabled, then removed and masked, by the administrator, that `boot-sets --install` puts it back, and that a server without the unit and its marker (set up before it existed) gets it, enabled, at the agent's next start (the unit the reboot below runs); adds a customer rule (IPv4, and IPv6 where ip6tables works), saves while the agent runs, shows that the saved file is refused in a network namespace with no sets and loads after `boot-sets`, then restarts the container (a real boot in a new network namespace) and checks that every restore service loaded its file after `infrafence-ipsets.service`, the customer's rules are back, the uninstall names each saved file, and the file saved again restores without any set (`boot=ok`).
- **docs: one mailbox per topic.** Vulnerability reports go to security@infrafence.com (SECURITY.md, like the site's security.txt); the installer's error messages point to support@infrafence.com.

## v1.0.42
- **feat: web attack detection behind Traefik, Caddy and HAProxy, and for web servers in containers.** The web watcher feeds the same rules (built-in patterns, dashboard WAF rules and virtual patches, scanners, bots, brute-force thresholds, scoring and bans) with more access log formats, each log parsed in its web server's formats only (a request cannot make its line look like another format; a log of an unknown server, such as a `WEB_LOG_PATH` file, is tried in all of them): Traefik JSON (`ClientHost`/`ClientAddr`, `RequestHost`, `RequestMethod`, `RequestPath`, `DownstreamStatus`, `request_User-Agent` when kept, `RouterName`) and Traefik's default format (the router's host taken from the containers' Traefik labels), Caddy JSON (`logger` `http.log.access*`; `request.client_ip`, else `remote_ip`; `request.host`, `uri`, `method`, headers; `status`; Caddy's other log lines are skipped) and HAProxy's HTTP log (`option httplog`, with or without the syslog header; absolute HTTP/2 URIs split into host and path). nginx, Apache and LiteSpeed lines in the combined format are parsed exactly as before. New sources: a Traefik container's access log, found through the Docker API (inspect, read only) from its static configuration file (`--configfile` or `/etc/traefik/traefik.{yml,yaml,toml}` through its mounts), else its command line (`--accesslog`, `--accesslog.filepath`, any `--accesslog.*`), else its environment (`TRAEFIK_ACCESSLOG*`): a file mapped to the host through the container's bind mounts and volumes (Coolify: `/traefik/access.log` is `/data/coolify/proxy/access.log`), or the container's output when there is no file; a Caddy container's output; a host Caddy's `log { output file ... }` files (`/etc/caddy/Caddyfile`); `/var/log/haproxy.log` and `/var/log/haproxy/haproxy.log`; and the output of nginx, OpenResty, Apache (`httpd`, `php:*-apache`, `wordpress`), and LiteSpeed containers (by the image's repository name: `apache/superset` is not a web server) whose log is not a file found on the host, when they publish port 80, 443, 8080 or 8443 or sit behind a Traefik or Caddy proxy whose log is not read (at most 20 such containers). A container's output is read like `docker logs -f --since now` through the Docker (or Podman) socket, read only, lines over 64 KiB dropped, the stream reopened after 5 s, the wait doubling up to 5 minutes while it keeps failing (each error logged once); a failed Docker API call keeps the last sources. Paths taken from a container (Traefik's config file and log file) are read only when they stay inside its mount, symlinks included. The `infrafence.log-path` label and `WEB_LOG_PATH` still override, now in any of these formats. Hot reload (every 5 minutes) also picks up an access log turned on later; the web watcher now runs even when no log is found at start, and the heartbeat's `monitored_log_paths` lists the logs read now.
- **feat: client address behind proxies.** For the new sources, a request from a proxy container in front of a web server container (its addresses on the Docker networks) has its client taken from the rightmost `X-Forwarded-For` address (the nginx image's `main` format logs it as a fifth quoted field); from any other address `X-Forwarded-For` is ignored. A request from a Cloudflare edge address (Cloudflare's published ranges) is attributed to `CF-Connecting-IP` when the log has it, and skipped otherwise: the edge is never banned (logged once per log: keep `Cf-Connecting-Ip` in Traefik's log). The combined-format files of host web servers keep their address as before. Bans go through the existing firewall path, which already covers containers' published ports (DOCKER-USER).
- **feat: what to turn on when a proxy writes no access log.** A Traefik container with its access log off (as Coolify's `coolify-proxy` by default) is logged once, with the lines to add: in Coolify (Servers > server > Proxy > Configuration) `--accesslog=true`, `--accesslog.format=json`, `--accesslog.filepath=/traefik/access.log`, `--accesslog.fields.headers.names.User-Agent=keep`; elsewhere the same without the file (the output is read). Also reported: a log file no mount shows on the host, or not there yet. The agent never edits a proxy's configuration. `waf_disabled` is sent when no log is read and a proxy has a hint (a host with no web server sends nothing, as before), with the proxy's reason (`access_log_off`, ...), `server`, `container` and that hint.
- **feat: heartbeat `web_detection`.** `{"state": "on"|"off", "sources": [{"server", "format", "path" or "container", "requests"}], "hints": [{"server", "container", "reason", "platform", "path", "settings"}]}`: the logs read (format of the last line parsed, requests parsed since start; at most 50) and the proxies whose requests are not seen. The startup log says where each log comes from (`reading docker://coolify-proxy: traefik access log from the output of container coolify-proxy`). Older dashboards ignore the field.
- **feat: Medusa login brute force.** 10 failed (401) `POST /auth/user/emailpass` or `/auth/customer/emailpass` from one address within 2 minutes on one site score `cms_bruteforce` (`cms=medusa`). Medusa's store, admin, auth and webhook API (`/store/*`, `/admin/*`, `/app`, `/auth/*`, `/hooks/*`) and Next.js storefront requests (`/_next/static`, `/_next/image`, `/_next/data`, `?_rsc=`) raise nothing.
- **tests:** unit tests with real-looking Traefik JSON (IPv4, IPv6, `ClientAddr` with a port, IPv4-mapped, no User-Agent, Traefik's own log lines) and default-format lines (with and without a router), Caddy JSON, HAProxy (syslog and raw, IPv6, HTTP/2 absolute URI, a tcplog line), the combined format parsed as before, a day of Medusa and Next.js traffic with no event, attacks reported with their site and banned, router-to-host mapping, Medusa brute force, Cloudflare edges, `X-Forwarded-For` only from the proxy, Traefik's configuration from the command line, environment, YAML and TOML files, the hints (off, missing file, file not on the host, output), the container output framing and the inspect parsing. The distribution matrix (all 15) runs a real Traefik (the v3.7.14 release binary, checksum pinned) shown as Coolify's `coolify-proxy` by the fake Docker API: with the access log off the agent logs what to add in Coolify; with the JSON file in `/data/coolify/proxy/access.log`, and then with the default format read from the container's output, a shopper's Medusa/Next.js requests raise nothing while an attacker's SQL injection and Log4Shell probe are reported with the site and banned, and the attacker is then blocked; the heartbeat reports the source and its format (`traefik=ok`).
- **change: built with Go 1.27.** The release binaries and the distribution matrix use Go 1.27, like the container image (Go 1.27, Alpine 3.24, from #102). The minimum Go version for building from source stays 1.26.
- **fix: a plugin update shows in the dashboard at once.** The agent read the WHM plugin's version at start and at most hourly, so after updating the plugin the dashboard kept offering the update for up to an hour. Now each heartbeat also checks the VERSION file's modification time and size (one `lstat`, read only) and reads the version again as soon as the file changes; removing the plugin is seen the same way.

## v1.0.41
- **feat: panel ssh-logins.** `infrafence-agent panel ssh-logins [--limit N] --json` (N 1–500, default 50) lists, for the WHM plugin's "Known SSH logins", the addresses with a successful SSH login in the last 30 days, the most recent first: users (at most 5, cleaned of control characters), first and last login, count, `imported` (found in the logs) and `live` (seen as it happened), the country when the agent's country database knows the address, `allowed` (on this server's allow list now: the dashboard's whitelist or the panel's own entries), and `protected` (the login guard never bans the address by itself) with `not_protected` when it does not (`reason` `service_user` or `listed`, and the service users of the address with their network counts), taken from the guard itself (`loginhistory.Store.Protected`, `ServiceUsers`), with `total`, `days` (30) and `scanned_at`. It is the login history the agent already keeps for the login guard (`/var/lib/infrafence/ssh-logins.json`), read on the server: nothing is asked of the dashboard.
- **feat: panel db-clients.** `infrafence-agent panel db-clients --json` lists the regular clients of the database, cache and admin ports the agent may close (seen on 3 or more of the last 7 days: port, address, days, first and last seen) and the declared ones (cPanel's Additional MySQL Access Hosts on 3306: range and the panel's own entry), each with `allowed` (the whole address or range on this server's allow list now), at most 500, from the agent's own client log; nothing is asked of the dashboard.
- **feat: panel events carry the details the plugins show.** Each event of `panel events` has `details`, only with the keys the event has (`{}` otherwise): `target_user`, `protocol`, `auth_method`, `attempts`, `recipient`, `recipient_domain` and `mta` of mail attacks, `cve`, `cves`, `attack_type`, `waf_ruleset` and `domain` of WAF blocks, `service` and `bind_address` of `db_exposed`. Values are cleaned of control characters and cut (254 bytes for a mailbox or recipient); no other detail (URLs, user agents, log lines) is kept for the panel. Plugins built for older agents ignore the new field.
- **tests:** unit tests for both commands (order, limit, cleaned user names, country, allow-list state, protected and not protected by service users counted or listed, the same answer as the guard, empty lists) and for the event details (only the listed keys, cleaned, cut, a copy per answer); `docs/panel-json.md` and `testdata/panel/` have the new examples. The distribution matrix checks that `panel ssh-logins` lists the administrator's login read from the logs before the install as imported and not allowed, that `panel db-clients` lists the regular client of 5432 (not allowed yet) and the declared 198.51.100.0/24 range of 3306, and that `panel events` carries the mailbox, protocol and MTA of a Dovecot attack and the `bind_address` of an exposed database.
- **feat: SSH service users protect no address.** Since 1.0.40 every address with an SSH login of the last 30 days is never banned; a deploy account that logs in from CI runners (GitHub Actions on Azure, for example: a new shared cloud address at almost every run) made hundreds of such addresses unbannable. Now a user name that logged in from more than 10 different networks (/24 for IPv4, /48 for IPv6) in the last 30 days (`loginhistory.ServiceUserNets`, the same value as the dashboard's `_ssh_service_user_nets`) is a service user, and so is a user the dashboard lists in **Settings › Network › SSH service users** (optional `config.ssh_service_users` in the sync, at most 50 names; absent from an older dashboard, which keeps the list the agent has; an empty list clears it). The logins of service users protect no address: such an address is banned like any other by the local detectors, dashboard bans of it are applied, and it is no longer left out of the threat-feed and country sets. An address stays protected when another user that is not a service user logged in from it too, and when its user is unknown. The session events of a service user's login do not protect its address either. Outbound blocks still never target an address any SSH login came from. Whitelisted addresses are unchanged: the whitelist stays the guarantee. After each scan the agent logs `[ssh-logins] service users (their logins protect no address): deploy (214 networks), ops (listed in the dashboard); N address(es) only they logged in from can be banned`, and a change of the dashboard's list `[ssh-logins] the dashboard lists N SSH service user(s) ...`; the `never banned` count of the scan line counts protected addresses only. Past 1000 addresses the history drops the addresses only service users logged in from first, and the report to the dashboard (at most 500) sends the protected addresses first, so a busy deploy account cannot push the administrators out.
- **tests:** unit tests for the service users (11 networks against exactly 10, 12 addresses of one IPv6 /48, an address shared with the administrator, an unknown user, a session event, the dashboard's list with invalid names, nil and empty lists, the 1000-address bound, the report order, the scan log line). The distribution matrix (all 15) also logs in before the install as `ci-deploy` from 11 /24 networks (namespace `ci`, 198.19.N.9): the agent must log it as a service user and ban a brute force from one of those addresses, while the administrator's address stays protected (`loginhist_service=ok`).

## v1.0.40
- **feat: the administrators' SSH access is known from the first minute after install.** At start (waiting up to 20 s on the first run, before the first sync and the detectors) and once a day, the agent reads, read only, the successful SSH logins of the last 30 days (`Accepted password|publickey|keyboard-interactive/... for USER from ADDRESS`, sshd and sshd-session) from `/var/log/auth.log*` and `/var/log/secure*` (rotated and `.gz` files included, `AUTH_LOG_PATH*` too; files not modified in 30 days are skipped), the journal of the SSH units (`journalctl -u ssh.service -u sshd.service -u ssh@*.service -u sshd@*.service --since=-30d -o short-iso`: `_SYSTEMD_UNIT` is set by journald, so a message logged under the name sshd by another program does not count) and the login records (`/var/log/wtmp*`, USER_PROCESS records of an SSH terminal (`pts/*`, `ssh*`; FTP servers' records are left out) with a remote address, parsed directly; `last -i --time-format iso --since -30days` where there is no wtmp file, as with wtmpdb). Bounds: 64 MiB per log file (the newest part of a larger one), 256 MiB in all, 128 MiB of journal, 32 MiB per wtmp file, 30 files per pattern, a 20 ms pause every 4 MiB, 10 minutes per scan. Per address it keeps the users (at most 5), first and last login and the count (the same login in two sources counts once), at most 1000 addresses, in `/var/lib/infrafence/ssh-logins.json` (0600, replaced atomically; removed by the uninstaller). Every successful login the auth watcher sees afterwards is added, also while the session tracker is off. The agent logs `[ssh-logins] read N file(s) ... M address(es) with an SSH login in the last 30 days, never banned`.
- **feat: login guard.** An address with an SSH login in the last 30 days is never banned by the agent: not by the SSH, web/WAF, mail, database or FTP brute-force detectors, the port-scan detector or a country seen on an attack (`banAndReport`); dashboard bans of it (AutoMode, bans propagated from the organization's other servers, Network shared bans, the real-time `ban.created` push) are not applied, and a ban already in force is lifted (`[guard] lifted the ban of X`); it is left out of the threat-feed set (an entry covering it is skipped) and of every country set (the sets are reloaded when a new address appears). A firewall rule a person adds in the dashboard for that exact address (Firewall rules, block) is still applied: that is a person's explicit decision. Each refusal is logged at most once an hour per address: `[guard] not banning X: SSH login on <date>`. The SSH watcher reports the attack as `brute_force` with `action=not_banned` and `not_banned=ssh_login` instead of a ban. Outbound blocks keep their own refusal (`ssh_login`), now reading the history too. A login from an address that reached the brute-force threshold within the window just before (the auth watcher's count) is not added, so a guessed password does not make the attacker unbannable, and at most 50 new addresses an hour are added from live logins. Only the exact address is protected on the server (the dashboard protects its /24 for AutoMode); a login older than what the server's logs keep is unknown, so the whitelist stays the guarantee. Anyone able to write to the system log could add a fake login line; the effect is only that an address is not banned automatically.
- **feat: login history to the dashboard.** The list (at most 500 addresses, the most recent first, each marked `imported` and/or `live`) goes to `POST /api/v1/agent/ssh-logins` after each scan and, for live logins, at most every 10 minutes; a failure is retried 10 minutes later. Not events: nothing reaches the activity feed. A dashboard without the endpoint (404) is logged once and ignored; the history stays on the server.
- **fix (security): a login hidden in a client's user name is not a login.** sshd logs the user name a client sends (`Invalid user NAME from ...`, `Failed password for invalid user NAME ...`), and it can hold spaces, so a name such as `x sshd[1]: Accepted password for root from A port 22` put a fake successful login of address A in the line. The session tracker took it for one (an `ssh_session` event, which the dashboard's AutoMode treats as an administrator's address). Now an SSH login, for the session tracker and the login history, is only sshd's own message: the program tag of the syslog line is `sshd[PID]` or `sshd-session[PID]` and the message starts with `Accepted `.
- **change:** the hourly `last -i --since -30days` call (outbound blocks' login check) is replaced by the daily history scan, which reads wtmp directly. Lines over 1 MiB are skipped without stopping the file.
- **tests:** unit tests with real-looking auth.log (traditional and RFC 3339 timestamps, year rollover), secure, gzipped rotations, journal short-iso output, a wtmp fixture (IPv4, IPv6, host-only, console and dead records, a partial record), `last` output, the size bounds, the store (merge, 30-day expiry, 1000 addresses, 0600 file) and the guard (bans, dashboard bans, egress check, log once an hour, the SSH watcher's `not_banned` event). The distribution matrix (all 15) logs in over SSH with a key from 198.18.7.7 before installing the agent, and on hosts with a log file adds a gzipped rotated log with a login of 198.18.7.8 from 10 days ago; after the install both must be reported as imported, and 8 failed logins from 198.18.7.7 must not be banned (guard line in the agent log, `not_banned` event, SSH still reachable), while the usual attacker is banned as before (`loginhist=ok`, `loginhist_rotated=ok|skip`).
- **feat: regular clients of a database port are never cut off.** Once a minute the agent reads, read only, which public addresses are connected to a database, cache or admin port it may close (established, or closing or just closed, so a client that queries for a second and leaves is still seen) (3306, 5432, 6379, 27017, 9200, 11211, 2375, 2376, 5984, 8086 and the rest of its closable list): the socket table, and `/proc/net/nf_conntrack` for published container ports (read line by line, at most a million lines; the `conntrack` tool, where that file does not exist, at most every 5 minutes, with a 10 s timeout). Per port, address and UTC day it keeps the first and last time seen and the number of samples (no client ports, no traffic): 7 days, at most 200 addresses per port and day and 1000 per port, in `/var/lib/infrafence/db-clients.json` (0600, removed on uninstall). An address already seen on an earlier day is always counted, so a flood of new addresses cannot keep a real client from becoming regular; past 1000 addresses on a port a new one replaces the least seen one-day address. An address seen on 3 or more of the last 7 days is a **regular client**. On cPanel/WHM the Additional MySQL Access Hosts (`/var/cpanel/mysqlaccesshosts`, read hourly: addresses, CIDR ranges, `a.b.c.%` patterns, address/netmask, host names resolved with a 3 s timeout, at most 20, the last good answer kept when DNS fails; private, loopback and `%`-only entries left out) are **declared clients** of 3306 from the first minute. The Remote MySQL hosts a cPanel account adds exist only as MySQL grants, which the agent does not query: they are learned by observation. A `close_port` (any requester: AutoMode, emergency mode, a person) is refused with reason `regular_clients` while a regular or declared client of the port is not on the allow list; the result carries `clients` (at most 50, comma-separated) and the message names up to 10. A port already closed is not reopened when a client stops being whitelisted. Every 15 minutes the counts the dashboard does not have yet go to `/api/v1/agent/db-clients` (at most 2000 entries per request) with the declared clients; a dashboard without the endpoint (404) is asked again an hour later, the counts are kept.
- **tests:** the distribution matrix has a regular-clients case (test builds shorten the day): a client from another network namespace holds a connection to a database-like port over several "days", closing the port is refused with `regular_clients`, after whitelisting the client it closes, the client still reaches it and another address does not; a WHM access hosts file makes closing 3306 refused from the start (`dbclients=ok`, `dbdeclared=ok`).

## v1.0.39
- **security: Go dependencies updated.** golang.org/x/net 0.47.0 → 0.62.0, golang.org/x/sys 0.38.0 → 0.49.0, k8s.io/client-go and k8s.io/apimachinery 0.35.3 → 0.37.2 (Kubernetes build). No behaviour change.
- **build: release workflow actions updated** (docker/build-push-action 7, docker/login-action, setup-buildx-action and setup-qemu-action 4, actions/attest-build-provenance 4). The binaries, checksums, cosign signatures and provenance attestations are published as before.
- **tests:** the distribution matrix also runs when only `go.mod` or `go.sum` change, so dependency updates are tested on all 15 distributions before merge.

## v1.0.38
- **feat: mail attacks from the systemd journal.** Where there is no syslog mail log (`/var/log/mail.log`, `/var/log/maillog`), as on Debian 12+, Fedora and Amazon Linux without rsyslog, Postfix and Dovecot log only to the journal; the mail watcher now follows the journal's mail messages there (`journalctl --follow` in the `short` format, the mail syslog facility plus the `dovecot`, `exim` and `exim4` identifiers, new messages only, read only), with the same events and details as the log file and the same bounds (1 MiB per half second, lines over 8 KiB skipped). journalctl is restarted when it exits, after 5 s doubling up to 5 minutes. The journal is also used when the syslog mail log has not been written for 24 hours while the journal has mail messages in that time; never both, so no line is counted twice. Exim's main log and `/var/log/dovecot.log` are still read as files, and journal messages from Exim or Dovecot are skipped while their own file is read (they can log to both); `MAIL_LOG_PATH` still overrides everything. Messages logged while journalctl is down are not read. The agent logs `[mailwatcher] watching the systemd journal (mail)`. A journal alone does not make a host a mail server: a mail service or a mail log file is still needed.
- **tests:** the distribution mail case waits up to 60 s (was 30 s) for the agent to start watching the mail logs and for the events; a new case stops rsyslog where present, sets the mail log files aside and checks that Postfix (mail facility) and Dovecot (by name) messages in the journal give the same events and details, each exactly once (`mail_journal=ok|skip|fail`).

## v1.0.37
- **feat: WAF blocks name the CVE they stop.** A ModSecurity block (`modsecurity_block` and the attack types mapped from CRS tags) carries `details.cve` when a matched rule is one of the agent's virtual patches (by rule id, 9920001–9920008) or a rule with a tag that is exactly a CVE id (`CVE-YYYY-NNNN`, any case, or `cve/cve-…`; text inside messages or longer tags never counts, since it can carry request data); with more than one, `cve` is the first (virtual patches first) and `cves` lists them all (comma-separated, at most 10). A dashboard WAF rule matched in the web logs carries `cve` when the dashboard sends one with the rule (optional `cve` field, ignored when malformed). Old dashboards ignore the new fields.
- **fix: a ModSecurity audit entry without a rule match no longer uses up its address's 10-second rate limit.** Such an entry (a request logged for its 403 status alone, like the agent's own virtual-patch probe) is no event, but it used to hide the next real block from the same address.
- **feat: mail events say what the log line says.** `mail_brute_force`, `mail_relay_scan` and `mail_suspicious` carry, when the line has them: `target_user` (the mailbox or login tried: Dovecot `user=<...>`, Postfix `sasl_username=` where the version logs it, Exim `set_id=`, Roundcube), `protocol` (`smtp`, `submission` for Postfix's submission and smtps services, `imap`, `pop3`, `managesieve`, `roundcube`), `auth_method` (`plain`, `login`, `cram-md5`...), `recipient` and `recipient_domain` for relay probes, `mta`, and `attempts`, the failures from that address in the window. Fields the line does not contain are left out. An Exim or Roundcube line with a second, different address in the client's own text (a HELO, a user name) is not counted, so it cannot get another address banned. Mail logs are read at most 1 MiB per half second and lines over 8 KiB are skipped. Dovecot 2.3's `Login aborted: ... (auth failed ...)` and `Disconnected: Connection closed (auth failed ...)` lines and auth lines with a session id are now matched, and a Roundcube address followed by a full stop is read without it.
- **feat: Exim.** The agent also reads Exim's main log (`/var/log/exim_mainlog` on cPanel, `/var/log/exim4/mainlog` on Debian/Ubuntu, `/var/log/exim/main.log`) next to the syslog mail log: `authenticator failed ... 535` lines (with `set_id` when present; the method from the authenticator name, e.g. cPanel's `dovecot_login`) are `mail_brute_force`, `rejected RCPT <...>: relay not permitted` lines are `mail_relay_scan` with the recipient. An active `exim` or `exim4` service counts as a mail service.
- **feat: exposed databases, from the socket table and every 10 minutes.** `db_exposed` is now read from `/proc/net/tcp` and `/proc/net/tcp6` (read only, no connection made, no `ss`): MySQL/MariaDB, PostgreSQL, Redis or MongoDB listening on `0.0.0.0`, on `[::]` (unless the socket is IPv6-only next to an IPv4 listener and the host has no public IPv6 address) or on a public address of the host. The event gains `bind_address` (`0.0.0.0:3306`, `[::]:5432, 203.0.113.10:5432`). The check runs at start and every 10 minutes; a port is reported again only when its addresses change or the agent's firewall no longer closes it.
- **feat: impostor crawlers are scored, real search engines are never banned by a bot rule.** A request whose user agent claims a crawler with known rDNS domains (Googlebot, Bingbot, Applebot...) that fails forward-confirmed reverse DNS goes through the normal WAF scoring as `bot_spoofed` (40 points by default, so a second request reaches the block threshold; `fcrdns_verified=false`, `fcrdns_hostname`), instead of only being logged. With a bot set to **block**, the Google, Bing, Yahoo, DuckDuckGo and Apple crawlers are banned only once FCrDNS shows they are not the real one: the verified crawler gets `bot_detected` with `fcrdns_verified=true` and `not_banned=verified_crawler`. Only the resolver failing (timeout, temporary failure) is neither: not banned, retried after 5 minutes; any answer of the address' own DNS (no name, a refusal, malformed records) counts as an impostor. Every PTR name is checked, the forward lookup is fully qualified. Each lookup times out after 5 s, results are cached 24 h per address and bot, at most 32 verifications run at once and one per address.
- **feat: Comodo WAF matches get an attack type.** ModSecurity audit log entries from Comodo WAF rules (`COMODO WAF: ...` messages, `CWAF` tag), which carry no `attack-*` tags, are classified from the rule message: SQL injection, XSS, RCE / command injection, PHP injection, local and remote file inclusion / traversal, session fixation, information leakage. Anything else stays `unknown`. The event gains `waf_ruleset=comodo`.
- **feat: install.sh reports where it stopped.** Every progress report to `/api/v1/install/status` carries `phase` (`start`, `ssl`, `deps`, `download`, `preflight`, `ipset`, `install`, `register`, `service`). A failed dependency install is reported (`deps_failed`, with the package manager's error), and any other stop with an error, under `set -e` or through `error`, is reported once as `failed` with the phase and exit status, never the failed command (it can hold the token). Still only the token's first 16 characters are sent; error, OS and architecture are now JSON-escaped. Temporary files are removed on every exit.
- **feat: the malware scan reads every enabled site's document root** from the Apache (`DocumentRoot`, following `Include`), nginx (`root` in every server block), OpenLiteSpeed/LiteSpeed (`docRoot` of each virtual host) and Plesk configuration. The configuration is only read: at most 5000 files of 1 MiB and 2000 roots, cached 10 minutes. Roots with variables, relative roots, `/`, top-level and system folders are skipped.
- **feat: scan exclusions per server** (`malware_scan_config.exclude_paths`: absolute paths or globs, at most 200, each matching the path and everything under it; applied to the walk, the realtime watcher, YARA and framework findings) and a **time limit per scan** (`max_scan_hours`, 1–72, default 6; the scan then completes with `status: timed_out` and `roots_scanned`/`roots_total`). Each scan has its own `scan_id` on every chunk, event and completion, announces itself with a `started` chunk and sends a `heartbeat` every 10 minutes. A cancelled scan completes with `status: cancelled`; a partial scan sends no security score. Old dashboards ignore `status` and `stage`.
- **feat: `php_runtimes` in the software inventory:** the PHP versions that serve the sites (exact version from `<binary> -v`), their SAPI, FPM pools and the sites and roots mapped to them. At most 50 runtimes, 100 pools and 200 sites.
- **change: up to 1000 synced signatures, kept by priority** (highest first; 4 KiB per pattern, 1 MiB in total). Synced IDs no longer need a `DYN_` prefix.
- **fix: fewer malware false positives.** `wp-content/` is no longer compared with the WordPress core checksums; TCPDF/FPDF font definition files (recognised by shape) and empty or "Silence is golden" `index.php` stubs are not reported as PHP in uploads or recent PHP. Signatures and YARA still read them.
- **tests:** the distribution matrix checks that the block by the Log4Shell virtual patch is reported with `cve=CVE-2021-44228` where the distribution's ModSecurity writes an audit log (`vpatch_cve=ok|skip`).
- **tests:** the distribution matrix checks the install reports (phases, a failed checksum reported once, valid JSON, the token never sent whole), and a new mail case: Dovecot, Postfix and Exim lines give events with the mailbox, protocol, method and recipient domain, and listeners on `[::]:5432` and a public address give `db_exposed` with `bind_address`.
- **tests:** a malware case in the distribution matrix: two Apache vhosts and an nginx server block; a test sample in each is found, an excluded copy is not, and the chunks and completion share one `scan_id`.

## v1.0.36
- **fix: a passive-mode FTP client is no longer banned as a port scan.** On a cPanel server a customer using FileZilla was banned for 24 hours: the control connection to 21 plus one passive data port per listing or transfer made 15 ports in 10 minutes. Ports in the FTP server's passive range no longer count for an address connected to the FTP server, or that reached a listening FTP control port (21, 990 or the configured one) in the last 2 minutes, so a session already over when the agent looks is still recognised. The range is read, read only and every minute, from the Pure-FTPd (including Debian's `/etc/pure-ftpd/conf/`), cPanel (`/var/cpanel/conf/pureftpd/`), ProFTPD (`PassivePorts`, following `Include`) or vsftpd (`pasv_min_port`, `pasv_max_port`) configuration, clamped to 1024 and above; with an FTP server listening and no range configured, 49152–65534 down to the kernel's ephemeral range. Port 22 and mod_sftp's port are never FTP control ports. Other ports tried by the same address, and a sweep of the passive range from an address with no FTP connection, are still reported. The agent logs the configuration it uses (`[portscan] FTP server: control ports …, passive ports …`).
- **change: only connection attempts nothing on the server answered count as a port scan.** Each SYN is checked about 100 ms later against `/proc/net/tcp` and `/proc/net/tcp6` (read at most once a second, only while attempts are waiting, less often when the table is slow to read): a port with a listener on a non-loopback address, or where the same address has a connection a listener accepted, never counts. When the table can't be read every attempt counts, as before.
- **tests:** the distribution matrix runs a real passive FTP session (Pure-FTPd on apt distributions, vsftpd on rpm ones; 20 uploads and 20 listings) with no port-scan event and no ban, then the same client tries 20 closed ports and must be banned.

## v1.0.35
- **fix: only a logged-in SSH session shields an address.** An egress block or a country block used to be refused for any address with a connection to an SSH port, so a brute force still authenticating (seen on a production host: `Failed password`, `Timeout before authentication`) protected its own source. An address now counts as connected only with an authenticated session: `SSH_CONNECTION` in a session process, or an established connection held by a logged-in OpenSSH process (binary in a system directory, post-auth title `user@pts/N`, `user@notty` or an existing user name). The `[priv]`, `[net]`, `[preauth]` and `[listener]` processes never count. Where no OpenSSH process is visible (dropbear, sshd in its own container) any connection to an SSH port still shields its address, as before. A live session is checked before the 30-day `ssh_login` memo and gives the reason `ssh_client`.
- **fix: the SSH hardening checks read the configuration sshd really uses.** They read `/usr/sbin/sshd -T` (10 s timeout, read only) or, when it can't run, parse the files in sshd's order (Include where it stands, globs sorted, Match blocks skipped, regular files of at most 1 MiB, sshd's defaults). A finding names the file and line that set the value, e.g. `PasswordAuthentication is 'yes' (set in /etc/ssh/sshd_config.d/50-cloud-init.conf:1)`, also in `source`, `source_file`, `source_line` and `effective_from`, and says to change it there. The automatic fixes (X11Forwarding, MaxAuthTries) still write `00-infrafence-hardening.conf`, which wins over cloud-init's drop-in; a rollback names the file that wins.
- **feat: a destination the server talks to regularly is blocked only with approval.** The egress detector keeps, per public IPv4 address, how many outbound connections the server made each day (7 days, at most 5000 addresses, `/var/lib/infrafence/egress-destinations.json`, 0600, removed on uninstall). When an address first matches a threat list it is judged regular if there were 5 or more connections on 3 or more of the 7 days before; the verdict is kept 30 days, so a C2 already listed when the server first reached it never becomes regular. `egress_threat_match` carries `regular_destination`, `regular_connections`, `regular_days` and `direction` (`outbound`, or `inbound` for a client of a local service). A `block_egress` for a regular destination is refused with reason `regular_destination` unless the dashboard sends `"approved": true`; a block already in force stays.
- **feat: recurring automation is not scored as a person.** SSH logins with the same user, address and key fingerprint at a regular cadence (series older than 6 hours, at least 6 logins from a private address or 12 from a public one, 75% of the gaps within 10% or 1 minute of the median, 60% from a private address) are recorded with the factor `recurring_automation` and without the context factors (unknown address, night, Sigma correlation); their commands still count. `risk_score_unadjusted` and `risk_factors_unadjusted` keep the original score. A new key, a new address or a password login keeps the normal scoring. `ssh_session` and `system_audit` ssh_login carry `key_fingerprint`. The series are kept in `/var/lib/infrafence/ssh-automation.json` (0600, a week, 24 logins and 500 keys at most, removed on uninstall).
- **feat: Coolify, Traefik and Caddy domains.** The agent lists the domains of the containers behind the proxy from their labels, read only, through the Docker or Podman API it already uses: Traefik router rules (`Host`, `HostHeader`; `HostRegexp`, `HostSNI` and negated rules skipped), Caddy site addresses (`caddy`, `caddy_<n>`) and `infrafence.domain`, refreshed every 2 minutes, at most 1000 containers, 50 domains per container and 500 in all. They are added to `monitored_domains` as `{"domain","source","verify":"dns"}`, so the trust badge can be enabled for them with a DNS TXT record. No verification file is ever written into a container: such a domain is reported `trust_token_failed` with reason `dns_only`.
- **fix: the web watcher no longer runs `nginx -T` in Traefik or Caddy proxy containers** (`coolify-proxy`), matched on exact image repositories.
- **feat: the panel plugin's own version.** The agent reads the installed WHM plugin's version, read only and at most hourly, from `/usr/local/share/infrafence-whm/VERSION` or the `infrafence-whm` rpm or deb package, and sends it with every heartbeat (`panel_plugin`, null when there is none). `panel status` gains `plugin_installed` and `plugin_latest`, the latest release the dashboard sends in the sync (`panel_plugin_latest`), so the plugin can say that an update is available from Dashboard › Panel plugins. A malformed value is ignored and never fails the sync.
- **tests:** Ubuntu 26.04 LTS joins the distribution matrix (15 distributions). New cases: the SSH guard (a held pre-auth connection does not shield, a logged-in key session does), cloud-init's sshd drop-in, a regular destination refused and then blocked with approval, Coolify container domains from a fake Podman API (`coolify=ok`), the plugin version, and per-server blocked countries in the sync. Each distribution may run an hour locally and 65 minutes on GitHub.

## v1.0.34
- **feat: the panel plugins are for paid plans only.** `panel status` gains `entitled` and `entitlement` (`ok`, `plan_required`, `unpaid`, `unknown`). When the organization is not on Basic, Pro or AutoMode, or its protection is switched off for non-payment, every other panel command answers that error with no data and changes nothing. The plan of the last successful sync is kept in `/var/lib/infrafence/protection-state.json` across restarts and while the dashboard is unreachable, so an outage doesn't blank the plugins; the gate never changes the server's protection.
- **feat: problems are open or resolved.** Problem events carry `details.subject` (`port:tcp/3306`, `file:<path>`, `php:<check_id>`, `malware:<path>`, `cve:<id>`, `package:<name>`, `hardening:<check_id>`); `db_exposed` also sends `port`, `proto` and `service`, and `php_config_risk` sends `check_id`. `panel events` and `panel findings` say for each item whether the problem is `open` or `resolved` (`subject`, `state`, `resolved_at`, `resolved_how`). Resolutions come from the dashboard's sync (top-level `resolutions`) and from what the agent fixed itself: a port closed (unless still reachable over IPv6: a listener on IPv6, no ip6tables rule and a public IPv6 address), a fix applied and verified, a file quarantined, a package updated. Kept 30 days in the panel state file (0600).
- **fix: a database port closed by the agent's firewall is no longer reported as exposed when the agent starts** (saved closed ports get up to a minute to be in force first).
- **feat: `infrafence-agent version`** (also `--version`, `-v`) prints the installed version.
- **tests:** the distribution matrix covers the paid-plan gate, a port resolved after `close_port` and not reported again after a restart, an IPv6-reachable port that stays open, and waits for php-fpm before the PHP checks; GitHub's distro jobs may run 45 minutes.

## v1.0.33
- **fix: the firewall is repaired within seconds after `csf -r`, not up to a minute later.** `csf -r` (and `csf -s`, `csf -f`, lfd's restarts of csf) flushes every chain and, with `LF_IPSET`, destroys every ipset, so no ban was enforced until the agent's once-a-minute firewall check put its chains back (56–60 s in the new test). The agent now also looks at `INPUT` every 5 seconds (one `iptables -S INPUT`) and restores its chains, jumps and sets as soon as its jump is gone or no longer ahead of the first rule that can accept traffic, in 1–5 s, with a second check 2 s later so a tool still adding ACCEPT rules cannot get ahead of it. On a host with CSF it never repairs while csf holds its restart lock (`/var/lib/csf/csf.lock`, seen read-only in `/proc/locks`; device and inode, inode alone on btrfs and overlayfs), so it cannot race csf between its flush and its rebuild; after 2 minutes under the same lock holder it repairs anyway (a hung csf does not leave the server without bans). Errors and repairs less than 30 s apart back off from 5 s to 60 s, reset after 5 quiet minutes; `firewall_rules_restored` is reported at most once a minute with a `count`, and back-to-back repairs raise one `firewall_conflict` an hour. Every command the firewall code runs now times out after 15 s (never leaving the firewall state locked), and iptables waits up to 5 s for the xtables lock (`-w 5`, where the version supports it). A check that is slow on a very large rule set spaces the next ones out; the full check still runs every minute. **tests:** the distribution matrix installs CSF 15.10 (the maintained GPLv3 fork `Aetherinox/csf-firewall`, pinned by SHA-256; ConfigServer's own download closed in August 2025), bans an address, runs `csf -r` with `LF_IPSET` off and on, and checks that the agent's chains, jumps, sets and ban are back within 15 s, that CSF's own chains and ipsets are exactly as csf left them, that SSH answers throughout and that `panel coexistence` reports CSF in mode `coexist` (`csf=ok|fail|skip`).
- **fix: bans after CSF on Fedora, and iptables backend switches.** CSF's installer switches `iptables` to `iptables-nft` when that is installed (`update-alternatives --set`), and on Fedora `dnf install iptables` (what `install.sh` asked for) gives `iptables-legacy`: the agent then rebuilt its rules in nf_tables, and its legacy copy stayed behind. That copy kept the ipsets referenced, so `csf -r` with `LF_IPSET=1` (flush every set, then destroy it) left the ban set existing but empty, and the agent only refilled a set that was missing: **no ban was enforced until the next ban was added.** The agent now refills a ban, threat-feed or country set that exists with fewer entries than it should hold, and, when `iptables` is the nf_tables backend and the legacy filter table is loaded, removes its own legacy jumps and chains (only for the family whose rules are in force in nf_tables, and not while Docker still runs on legacy; never another tool's rule, a policy or a table); uninstall removes them all. A ban recorded in the last 30 s and not in the set yet is added without counting as a repair. `install.sh` installs `iptables-nft` on rpm systems where it exists (plain `iptables` otherwise). **tests:** the CSF case passes on fedora-41 and fedora-42, with the current installer and with the old one (legacy first); the test exempts its client from OpenSSH 9.8+'s `PerSourcePenalties`, which refuses a source that keeps connecting without authenticating, as the banner probes do.
- **feat: the WHM and Plesk plugins show this server's attack map and security score.** New `panel map [--hours 24|168]` and `panel score` commands ask the dashboard (`/api/v1/agent/map`, `/api/v1/agent/score`) with the agent's token and cache the answer in the running agent: at most one request per 5 minutes per map range and per 15 minutes for the score, sent from the panel socket handler, never from a protection loop, never starting or extending the refusal backoff. Answers are bounded (10 s, 64 KB), validated and rebuilt field by field (country codes, categories, counts, grade, a safe character set for score details); `stale: true` when the last request failed or the answer is more than an hour old, `not_connected` when nothing was received yet. See `docs/panel-json.md`.
- **fix: country blocking works without a database installed by hand.** The agent used to read a GeoLite2 database that nothing installed, so no country was ever blocked. While a country is blocked, and only then, it now downloads the DB-IP "IP to Country Lite" database (CC BY 4.0) from the dashboard to `/etc/infrafence/geoip-country.mmdb`. It checks for a new edition at most once a day (304 when it is current) and verifies every file before an atomic swap (metadata checked before parsing, its own bounded walk of the tree, 32 MB cap); on any failure it keeps the previous file. `GeoLite2-Country.mmdb` is still read when present, and `GEOIP_DB_PATH` (your own database) turns the download off. SSH sessions that are logged in when a country is blocked stay connected. Large countries now load: the United States, with more than 131,072 networks, used to overflow its set (sets now grow up to 524,288 entries). The United States now extracts in about 40 ms instead of 0.4 s. A country problem is logged once instead of at every sync.
- **security: malware scans never follow a symbolic link.** A symlink a site user plants in a web root (to `/etc/shadow`, say) is skipped and counted, and is never read or quoted to the dashboard. This covers YARA too.
- **security: the WordPress database check no longer puts the database password on the mysql command line**, where `ps` showed it. It uses a temporary 0600 option file.
- **security: quarantine and restore only act inside detected web roots**, never in custom scan paths or in system directories (`/etc`, `/usr`, `/lib*`, `/root`, `/var/lib`…). Custom scan paths must be absolute, clean and outside system directories.
- **security: YARA Forge rules are installed only if the download matches the SHA-256 GitHub publishes for the release asset.** Otherwise the previous rules stay.
- **fix: CSF port changes from the dashboard edit `csf.conf` directly**, with strictly validated values, and change nothing in monitor mode.
- **fix: a firewall rule deleted from the dashboard is removed from the server at once**, and every sync removes any rule the dashboard no longer lists.
- **feat: PHP hardening (level 1).** The agent finds every PHP runtime (distribution, ondrej, remi, cPanel EA4, Plesk, CloudLinux) and its PHP-FPM pools. It reports risky settings with the file and line they come from (allow_url_include, display_errors, expose_php, cgi.fix_pathinfo, disable_functions, open_basedir, session cookies, allow_url_fopen) and raises `php_config_risk` when a dangerous value appears. It can fix allow_url_include, display_errors and expose_php automatically, and cgi.fix_pathinfo and disable_functions with approval, through a PHP `.ini` drop-in of its own that is verified, reloaded gracefully and rolled back if a site stops answering. It never writes PHP-FPM pool configuration: values a pool sets itself, and open_basedir, come with a manual fix. On hosting panels it only reports. Panels can't overwrite its files unnoticed: their hashes are kept in `/var/lib/infrafence/php-dropins.json`, and every change is reported as `php_dropin_changed`.
- **feat: trust badge domain verification.** When the dashboard lists a domain in `trust_tokens`, the agent places `/.well-known/infrafence-verification.txt` in the document root serving exactly that name (hosting panel sites, nginx, Apache, HestiaCP), owned by the site, written atomically without following symlinks, never over a file it did not write, and removes it when the domain is no longer listed (events `trust_token_placed`, `trust_token_failed`, `trust_token_removed`).
- **fix: large uploads (malware findings, scan reports) reuse the existing connection to the dashboard** instead of opening a new TCP connection and TLS handshake for the next request.
- **installer: the Let's Encrypt root CA (ISRG Root X1) is built into the script** with a pinned fingerprint instead of being downloaded without verification.
- **installer: the release checksum is required.** A missing or wrong checksum stops the install; the new `--skip-checksum` flag (unsafe) overrides it.
- **installer: `--dry-run` works on RHEL-family hosts** (AlmaLinux, Rocky, CentOS, cPanel servers) and no longer needs an install token. It no longer breaks the GitHub download by replacing curl's CA bundle.
- **installer: the retired infrafence.com download mirror is no longer tried.** A failed download points to https://infrafence.com/docs/troubleshooting.
- **docs:** READMEs in six languages, the Helm chart README and `values.schema.json`, SECURITY.md and the installer's messages match the site (14 tested distributions, localized links, docs at https://infrafence.com/docs). SECURITY.md has a new "Who can ask for a change" section: actions AutoMode can't take on its own wait for an approval that only an owner or admin signed in with two-factor authentication can give.

## v1.0.32
- **feat: protection is switched off after 24 hours of explicit refusal.** When every answer of the dashboard for 24 hours in a row is a refusal (401, or 403 on the agent endpoints such as `{"error":"suspended"}`; any success resets the clock, which is kept in the state file across restarts), the account is suspended or the subscription ended and the agent switches its protection off cleanly: its own iptables/ip6tables chains, jumps and ipsets go (bans, allow list, country blocks, threat feeds, closed ports, egress blocks), its ModSecurity rules (virtual patches included) and user-agent blocking are taken out of the web server, the realtime malware watcher stops and the watchers only monitor. Other tools' rules are never touched and no table is flushed. SSH is checked afterwards with the same verification as closing a port. The agent keeps running, asks the dashboard every 30 minutes, and switches protection back on at the first successful sync. A login notice is written to `/etc/motd.d/infrafence` where the distribution uses `/etc/motd.d` ("InfraFence no longer protects this server: the account is suspended or the subscription ended. Reactivate it at https://infrafence.com/billing", also logged once as a warning) and removed when protection is back. **An unreachable dashboard (network errors, timeouts, 5xx, DNS) is never a refusal: protection then stays on indefinitely.**
- **panel status:** new fields `protection` (`active`, `refused`, `disabled`), `refused_since` and `disabled_at` (timestamps or `null`), see `docs/panel-json.md`; the plugins can show a red banner on `disabled`.
- **fix: protection survives a restart while the dashboard is unreachable or refuses the agent.** The allow list, the blocked countries, monitor mode and the brute-force settings of the last successful sync, and every active ban with its expiry, are kept in `/var/lib/infrafence/protection-state.json` (0600, replaced atomically). At startup the bans and the allow list are put back before the firewall is set up (without ipset every ban used to be wiped by a restart), and the allow list, monitor mode and country blocks before any watcher runs, so a restart during an outage can no longer ban an address the customer allowed. A corrupt file is set aside (`.corrupt`) and the agent starts without it. The first successful sync replaces all of it with the dashboard's state.
- **fix: bans expire on time without the dashboard.** Bans used to expire only at a successful sync, so a refused agent never lifted one. They are now lifted on the server every 30 seconds at their expiry (the dashboard's `expires_at`; 24 hours for the agent's own detections until the dashboard sends one), from the ipset or the chain and from ModSecurity's list. A sync no longer re-applies a ban that already expired.
- **fix: the ban set never fills up silently.** At most 65,000 bans with ipset (the set holds 65,536, so an add can no longer fail) and 500 without (the capacity the heartbeat reports). Past that the oldest bans make room and one `ban_capacity_reached` warning (at most every 10 minutes) says how many; a sync listing more bans than the capacity is applied up to it.
- **fix: bans made while the dashboard can't be told are reported later, not lost.** Bans the agent makes while the dashboard is unreachable or refuses it wait in the state file and are reported, oldest first, at the next successful sync; that sync's cleanup spares them until the dashboard lists them (or for 10 minutes after the report, after which the dashboard's state wins). A ban that expired or was lifted meanwhile is dropped instead of reported. The same now protects a ban reported moments before a sync that didn't list it yet.
- **fix: backoff when the dashboard refuses the agent.** After a 401 or 403 the heartbeat, sync, events and the websocket used to retry at fixed intervals (every minute, every 30 seconds). Now nothing is sent until a shared backoff ends: 1 minute, doubling up to 30 minutes, with jitter; the first accepted request resets it. `403 {"error":"suspended"}` (organization suspended) is logged once as a warning and asked again every 30 minutes. Queued events wait for the backoff and are kept. A refusal does not remove local protection (bans, allow list, country blocks, closed ports), for a 401 as for a 403, until it has lasted 24 hours (see above). A 403 starts the backoff only on the agent endpoints (heartbeat, sync, events, bans): elsewhere it may only refuse a feature. The websocket backs off on its own when its channel auth is refused.
- **tests:** the distribution matrix also switches protection off after a (shortened, test builds only) refusal: no InfraFence chain or set left, another tool's chain and set untouched, SSH reachable, the login notice present, then protection back and the notice gone once the dashboard accepts the agent. It also runs the dashboard refusing the agent (403 suspended) across a restart with the chains emptied: the allow list and the country block (from a generated one-network GeoIP database) come back, an allowed address is never banned, a ban expires locally, the refusal is logged once with only a handful of requests, and a ban made meanwhile is reported once the dashboard answers. Uninstall removes the new state file.
- **feat: hosting panel commands for the cPanel/WHM and Plesk plugins.** `infrafence-agent panel <command> --json` answers the panel plugins with one JSON object (`ok`, or an error code and a message; exit status 0 only when ok): `status` (version, last heartbeat, connected, agent id, plan and AutoMode when the dashboard sends them, the server's dashboard link), `bans`, `unban <ip>`, `allow <ip>`, `allowlist`, `disallow <ip>`, `findings`, `events`, `coexistence`, `sites` and `scan <document root>`. The command asks the running agent over a local Unix socket, `/run/infrafence/panel.sock`: created by the agent in a 0700 directory with mode 0600, only root may connect (checked with the kernel's peer credentials), removed on shutdown, nothing listens on the network. Without a running agent `status`, `coexistence` and `sites` still answer, read-only, and every answer says `"agent_running": false`. Addresses (single IPv4/IPv6 only; unspecified, broadcast and multicast refused), paths, the panel user and notes are validated by the command and again by the agent; text taken from logs and file names is cleaned of control characters and capped (the plugins still escape everything they show). A change that can't be saved is refused and nothing is changed.
- **Unban, allow and disallow from the panel** go through the same firewall and allow-list code as the dashboard's bans and allow list. Each is logged and reported to the dashboard as an event (`panel_unban`, `panel_allow`, `panel_disallow`, `panel_scan`) with `source: panel` and the panel user; when the dashboard can't be reached the event waits in an outbox and is sent after the next sync. An unban from the panel lifts the ban **on this server only** (`scope: server`), whatever its source (local, network, AutoMode, manual): the ban stays in the dashboard and on the organization's other servers, and the `panel_unban` event only records the local lift (no ban ids, nothing for the dashboard to delete). The lifted ban is left out of this server's syncs until the dashboard stops sending it or for at most 30 days, after which a ban the dashboard still sends is enforced again; a new detection of the address bans it again. Loopback addresses are refused; allowing one of the server's own addresses works but the reply flags it (`own_address`). Addresses allowed from the panel are added to the dashboard's allow list on this server until they are disallowed; entries of the organization's allow list can only be removed in the dashboard. Both are kept in `/var/lib/infrafence/panel-state.json` (0600), written only once the panel changes something.
- **Coexistence report.** `panel coexistence` lists the other security tools found, read-only: CSF/lfd, Imunify360/ImunifyAV, cPHulk, fail2ban, CrowdSec, the Plesk Firewall extension, BitNinja, Monarx, firewalld, ufw, and ModSecurity with its vendors and rule sets (cPanel vendors, Plesk WAF rule set, OWASP CRS, Comodo, Imunify, Atomicorp), with what InfraFence does next to each. The mode is `coexist` when another active tool writes firewall rules (InfraFence keeps to its own chains and never edits theirs), `primary` otherwise.
- **Sites.** `panel sites` lists cPanel accounts and domains (`/var/cpanel/users`, userdata, `/etc/trueuserdomains`), Plesk domains (a read-only query of the Plesk database, or `plesk bin site --list`) and DirectAdmin domains, with document roots and whether the malware scan covers them. `panel scan` queues a malware scan of one site's document root, nothing else. After resolving symlinks it must sit inside the account's home (or `/var/www/vhosts/<domain>` on Plesk) and be owned by the account's uid; a document root its owner pointed elsewhere (a symlink to `/`, `/etc`, another account) is refused (`not_scannable`, and `sites[].scannable` is false). The directory is opened once without following a symlink and checked again by device and inode before the walk. The scan follows no symlink (files or directories; YARA with `-N`), reads nothing but the files under the root, runs no server-wide check and leaves the server's security score alone. Its `malware_scan_started` event carries `scope: panel`.
- **JSON reference for the plugins:** `docs/panel-json.md` lists every field of every reply (type, values, whether always present) with a real example per command; the same examples are in `testdata/panel/`. Both are produced by a test that runs the CLI against the real socket and fails when the output changes without them. Every documented key is always present; an unknown value is `null`.
- **Only on hosting panel servers.** The socket, its goroutine and every panel hook (copies of the sync, recent events and findings, lifted bans, the panel allow list, the outbox) run only when cPanel/WHM or Plesk is detected, or with `"panel": true` in `/etc/infrafence/config.json`. On every other server nothing of it runs, even if a panel state file is left on disk.
- Nothing changes for servers whose panel never uses these commands. Uninstall removes the panel state file and the socket.
- **tests:** the distribution matrix also runs the panel commands (socket mode, non-root refused, unban not reapplied by the sync or after a restart, allow/disallow, validation, answers without the agent).
- **perf: events reach the dashboard in batches.** Urgent events (critical severity, bans and brute force, malware and quarantine, high-severity web attacks, failed or rolled-back changes, updates) are still sent at once, at most one request per second during a burst; all others are sent every 5 seconds or 100 at a time in one request. Events are never merged: each keeps its own type, details and time. About 90% fewer requests at 2 events per second, 99% at 20. Blocking on the server never waits for delivery.
- **fix: no events lost while the dashboard is unreachable.** Failed batches are retried in order with backoff (honouring Retry-After); a batch the dashboard keeps refusing is split so one bad event can't block the others. On shutdown and before an update the queue is flushed, and urgent events that still can't be sent are kept in the state directory and sent at the next start.
- **security: bounded memory under an event flood.** At most 5,000 queued events and a byte budget, with long values (URLs, user agents) truncated; when full, the oldest non-urgent events are dropped and one `event_queue_overflow` warning reports how many.

## v1.0.31
- **feat: closing exposed database and admin ports.** The dashboard can ask the agent to close a port such as MySQL, PostgreSQL, Redis, MongoDB, Elasticsearch, Memcached or the Docker API to public addresses (its own `INFRAFENCE-PORTS` chain, mirrored to IPv6 with ip6tables; loopback and allowlisted addresses keep access). The agent closes only ports on a fixed list of database, cache and admin services and always refuses SSH ports (including ports set by `ssh.socket` and the ports of live SSH sessions), 80 and 443, and ports with a live public connection. Without ip6tables it says the port is still reachable over IPv6. Closed ports are kept in `/var/lib/infrafence/firewall-state.json` and stay closed across restarts and while the dashboard is unreachable.
- **feat: blocking outbound traffic to a threat.** The agent can block outbound connections to an IPv4 address (`INFRAFENCE-EGRESS` chain, ipset `infrafence-egress`), but only to an address it flagged itself as a threat in the last 24 hours. It always refuses the dashboard, DNS resolvers, addresses that logged in over SSH in the last 30 days, addresses with a live connection to the server and allowlisted addresses.
- **feat: every change is checked, and undone if it breaks something.** Before closing a port, blocking outbound traffic, applying a hardening fix or a virtual patch, the agent records which SSH ports accept connections and how the configured sites answer (HTTP and HTTPS); afterwards it checks again for up to 20 seconds and undoes the change by itself if SSH or a site stopped answering. The result is sent with the change.
- **feat: virtual patches for exploited vulnerabilities (Apache with ModSecurity).** A small built-in set of narrow ModSecurity rules for actively exploited web vulnerabilities (path traversal in Apache 2.4.49/50, Log4Shell lookups, Confluence OGNL, Struts content-type, Joomla API, PHP-CGI argument injection) can be applied on request; the agent tests the configuration, reloads gracefully, checks that the rule actually blocks (it refuses when ModSecurity is in DetectionOnly) and rolls back on any failure. Rules go only between the agent's markers in `infrafence-dynamic.conf`.
- **feat: restoring a quarantined file.** A file quarantined by mistake can be put back on request, with its original owner and mode (execute bits removed), only inside a web root and never over an existing file.
- **feat: SSH logins carry their address and country.** `ssh_session` events now set the source IP, and events with a public source IP carry its country from the local GeoLite2 database. The heartbeat reports the SSH and web ports.
- **fix: uninstall stops the agent before cleaning up**, so the firewall guard can no longer put chains back while they are being removed.

## v1.0.30
- **fix: Kubernetes clusters can register.** The Helm chart passed its key to the agent as a single-use install token, so only the first node could ever register, and the container's cluster registration called an `api.` subdomain that isn't the dashboard. The DaemonSet now passes the key as a **cluster key** (`INFRAFENCE_API_KEY`, created in the dashboard under Settings → Kubernetes) and registration goes to the dashboard URL itself (override with `INFRAFENCE_API_URL`). Every node registers as its own server; a node that registers again (rebuilt node, wiped `/etc/infrafence`) keeps its server and gets a new token. Nothing changes for servers installed with `install.sh` or Docker with an install token.

## v1.0.29
- **feat: automatic updates only for those who choose them.** The agent installs a new version by itself only when the dashboard setting "Agent updates" is "Install automatically"; with no choice made, "Notify only" or anything else it only reports the new version. The dashboard now defaults to "Notify only" and sends the new version only to organizations that chose automatic updates.
- **security: only signed InfraFence releases are installed.** Updates are downloaded only from the official GitHub release of that version (the address sent by the dashboard is ignored, the unversioned infrafence.com mirror is gone) and installed only if the cosign release signature matches the InfraFence public key built into the agent. The signature is checked on the downloaded bytes, and those same bytes are tested and installed. Download sizes are capped.
- **security: the recovery script verifies what it installs.** When the agent binary is damaged at startup, the recovery script used to download the latest release and install it with an optional checksum and no signature check, whatever the update setting. It now requires both the checksum and the signature (checked with openssl) and downloads nothing when it can't verify. Running agents rewrite the script with this version.
- **security: Kubernetes updates use the signed image.** The update used to restart the pods on the DaemonSet's image tag, which the Helm chart pins to the installed version, so nothing was actually updated. The agent now resolves the new version's image, checks its cosign signature for that exact digest, and pins the agent container to that digest. A DaemonSet using another registry (a private mirror) is left alone and the new version is only reported.
- **security: rollback state is root-only.** The crash counter that triggers a rollback and the recovery marker moved from /tmp, where any local user could write them, to /var/lib/infrafence (0700).

## v1.0.28
- **fix: the agent follows the dashboard when it moves to another server.** The agent kept its HTTPS connection to the dashboard open and reused it for every request; with a heartbeat every minute plus events and syncs it never stayed idle long enough to close, so the dashboard's address was never looked up again. When infrafence.com moved to a new server, the demo agent kept talking to the old one and, once that was switched off, got "503: no available server" for every request and showed as offline until it was restarted. Connections to the dashboard are now renewed every 5 minutes, closed after 30 seconds of inactivity, and closed right after a network error or a 502/503/504, so the next request connects again and finds the new address — within a minute in that case. Nothing changes on the host.

## v1.0.27
- **feat: distributed port scans.** On the demo server, v1.0.26 reported no scan: they came spread over many addresses of one network, each trying only 2–6 random ports, so no single address stood out. The agent now also reports a network (/24 for IPv4, /64 for IPv6) from which at least 3 addresses tried 30 or more distinct ports within 10 minutes, with the network, how many addresses and how many ports (one report per network per 30 minutes). Replaying 3 minutes of the demo's real traffic: two such scans (29 and 14 addresses), no false positive. Banning, when turned on, still applies to single scanning addresses only, never to a whole network.
- **change: slow scans.** One address trying 15 or more distinct ports is now a scan within 10 minutes instead of 1, catching slow scanners; normal clients never use more than two or three ports.

## v1.0.26
- **fix: port scans are actually detected.** The detector looked at the connection table once a minute for half-open connections to listening ports. Scans mostly hit closed ports, which leave no trace there, and a half-open connection lasts milliseconds: on a server with a handful of open ports it could never reach its threshold of 15, and the demo server — scanned all day — never reported one. The agent now sees every incoming connection attempt (TCP SYN, IPv4 and IPv6) through a filter run in the kernel, read-only like the DNS inspection, and reports an address that tries 15 or more ports, open or closed, within 60 seconds (one report per address per 10 minutes; at most 5,000 attempts analyzed per second). Reserved, own, protected and whitelisted addresses are never reported. Port scans also raise the risk of open SSH sessions (Sigma correlation). Detection is on by default and can be turned off in the dashboard; **banning scanners is off by default** (monitoring services and search engines such as Shodan scan too) and can be turned on. Where packet capture isn't available, the previous check stays.
- **tests:** the distribution matrix now also runs a 30-port scan and requires the port_scan event.

## v1.0.25
- **feat: install security updates from the dashboard.** For packages with a known vulnerability that has a fix, the dashboard can ask the agent to upgrade them. Only installed packages built from the requested source packages are upgraded (`apt-get install --only-upgrade`, `dnf upgrade <names>`, `yum update <names>`): nothing new is installed or removed; configuration files you changed are kept (`--force-confold`); the agent refuses while another package operation (apt, dpkg, dnf, unattended-upgrades) is running; it never reboots the server and restarts no service itself (needrestart in list mode). The result lists each package's old and new version, the services still running old code and whether a reboot is needed, and the software audit runs again. A package's own upgrade script may restart its service (e.g. nginx, OpenSSH); the dashboard says so before asking for confirmation. Tested for real on Ubuntu 24.04 (apt) and Rocky Linux 9 (dnf): only the requested packages changed.
- **feat: SSH detection reads the systemd journal.** Authentication messages now come from the journal (its auth and authpriv facilities — the same lines, in the same format, that rsyslog copies to `/var/log/auth.log` or `/var/log/secure`). Two real failures this fixes: Debian 12 and 13, Fedora and Amazon Linux 2023 don't install rsyslog, so there was no log file and SSH brute force went undetected; and when rsyslog stops copying (its journal reader stuck — seen on Rocky Linux 9 in our tests, `/var/log/secure` stayed empty while the journal had every failed login) the agent read an empty file. A log file is still used where there is no journal (agent in a container, non-systemd hosts) or when `AUTH_LOG_PATH` names a custom file. The installer no longer writes a non-existent `AUTH_LOG_PATH`.
- **fix: SSH sessions on OpenSSH 9.8 and later.** Logins and logouts are logged by `sshd-session` instead of `sshd` (Debian 13, Fedora 41+, recent Ubuntu); the session tracker only recognized `sshd` and missed them.
- **fix: no more "FTP service detected" on servers without FTP.** `/var/log/auth.log` was treated as an FTP log, so every Debian/Ubuntu server with rsyslog reported an FTP service. It is used for FTP only when Pure-FTPd, which logs there, is installed.
- **fix: the malware scan's security score reaches the dashboard.** It was sent only when the dashboard returned a scan id for the results, which it never did, so the score was computed and dropped. It is now always sent at the end of a scan.
- **tests: distribution matrix.** `test/distro/run.sh` runs, for each distribution in a container with systemd, the real installer, an SSH brute force from another network namespace, and checks detection, the firewall ban, the blocked connection and a clean uninstall.

## v1.0.24
- **feat: hardening checks, software audit and one-click fixes from the dashboard.** The agent's ~40 hardening checks (SSH, file permissions, open ports, users, firewall, processes, web server, exposed credentials, software versions) and the software inventory could only be started by an old channel nobody used. They now run on request from the dashboard and once a day on their own; the inventory includes each package's source package and the OS, so the dashboard can match it against vulnerability databases (CVE).
- **feat: safe automatic fixes.** For 10 checks the dashboard offers a fix: `X11Forwarding no` and `MaxAuthTries 4` for SSH, stricter permissions on `/etc/shadow`, `/etc/passwd`, `sshd_config` and root's `authorized_keys`, and hiding the nginx/Apache version (`server_tokens`, `ServerTokens`, `ServerSignature`, `TraceEnable`). Each fix lives in a file of its own (`sshd_config.d/00-infrafence-hardening.conf`, nginx `conf.d/zz-infrafence-hardening.conf`, Apache `zz-infrafence-hardening.conf`), main configuration files are never edited; the service's config test must pass and the value must actually be in effect (`sshd -T`), otherwise the change is undone before any reload; services are reloaded, never restarted. Fixes that could lock people out (root login, password login, SSH port) or change how sites behave (directory listing, security headers, TLS versions) are never automatic. Nothing but permissions is changed on servers managed by a hosting panel or configuration management. Fixes can be reverted; uninstall removes them. The previous fixer code (never called) edited main files and restarted sshd without a config test; it was replaced.
- **fix: hardening checks read the configuration actually in effect.** SSH settings come from `sshd -T` (they ignored `sshd_config.d`, so a server hardened there was reported as not hardened); `MaxAuthTries` was compared as text (`10` passed as "≤ 4"); nginx is read with `nginx -T` (every included file); Apache files are read in load order and the last value counts (Debian's `conf-enabled/security.conf` was ignored); with nginx in front of Apache both are checked.
- **feat: SSH detection patterns per server from the dashboard.** Custom patterns are added to the 15 built-in ones (before, a synced list would have replaced them); a pattern must have a capture group for the IP; an empty list removes them.
- **feat: bans enforced by ModSecurity too.** Where InfraFence set up ModSecurity (Apache, web server changes allowed), active bans are also written as ModSecurity rules, so visitors behind a proxy or CDN — which the firewall sees as the proxy's address — are refused when Apache knows their real address (mod_remoteip). Addresses are validated before reaching Apache's configuration, the file is only rewritten when the list changes, Apache's config test must pass (otherwise the previous file is restored) and reloads are graceful, at most every 5 minutes.

## v1.0.23
- **feat: DNS inspection at packet level.** The agent now reads the server's DNS packets (UDP 53, IPv4 and IPv6) read-only, through a filter run in the kernel so nothing else reaches it, and attributes each query to its process (name, pid, executable, user). It sees what the previous monitor couldn't (queries from unconnected sockets, single lookups, the domain names and the answers) and reports queries to unconfigured or threat-listed DNS servers, **domains resolving to known malicious IPs**, **possible DNS tunnels** (many long, distinct subdomains of one domain) and **DGA-style lookups** (bursts of non-existent, random-looking domains). Antivirus, anti-spam and cloud names are allowlisted; queries the host answers as a DNS server are ignored; at most 3,000 packets/s are analyzed. On by default; it can be turned off in the dashboard settings. Where packet capture isn't available, the previous monitor stays active.

## v1.0.22
- **fix: no more "unusual DNS resolver" alarms for normal lookups, and the alarm says which process.** Configured DNS servers were read only from `/etc/resolv.conf`, which with systemd-resolved (Ubuntu's default) names just the local stub `127.0.0.53`, so every lookup sent to the real upstream servers was reported. Configured servers now also come from systemd-resolved's and NetworkManager's files, re-read every 5 minutes. Each external DNS query is traced to its process (name, pid, executable, user), which the events now include. Queries made by the server's own DNS service (systemd-resolved, dnsmasq, unbound, BIND, Docker's embedded DNS...) to its upstream or root servers are no longer reported as unusual or as resolver hopping; it must run from a system path. Threat-listed DNS servers are reported whoever queries them.

## v1.0.21
- **feat: 24 hosting panels recognized, with one detection.** Panels were detected in two places that disagreed: the preflight scan (13 panels, decides whether web server edits are safe) and the panel shown in the dashboard (only cPanel, Plesk, DirectAdmin). Both now use the same detection, which also recognizes Easypanel, Dokploy, CapRover, aaPanel, CentOS Web Panel, Webmin, KeyHelp, Froxlor, Enhance, Laravel Forge and Ploi (markers taken from each panel's documentation or install script). The version is reported where the panel records it (cPanel/WHM, Plesk, DirectAdmin, HestiaCP, Webmin/Virtualmin). Every recognized panel prevents InfraFence from editing the web server configuration.

## v1.0.20
- **fix: bot settings apply right after upgrading.** The agent loads the bot list from its cache at startup and re-downloads it once a day; after upgrading to v1.0.19 the cache still carried the old bot ids (`cc` for ClaudeBot), so a setting for `claudebot` didn't apply for up to 24 hours. Ids are now re-derived from the patterns whenever the list is loaded.

## v1.0.19
- **fix: bot identifiers from patterns with case classes.** Bot settings are keyed by the id the agent derives from each list pattern. Patterns like `[cC]laude[bB]ot`, `[Cc]urebot` and `[cC]ludo` all became `cc` (also the id of "CC Metadata Scaper"), `S[eE][mM]rushBot` became `s`, `[wW]get` `ww`: a setting for one of them applied to the others. Case classes are now resolved first (`claudebot`, `curebot`, `semrushbot`, `wget`...). 11 ids change; the reverse-DNS verified crawlers (Googlebot, Bingbot...) are unaffected. The dashboard derives the same ids.

## v1.0.18
- **feat: bot settings from the dashboard.** Bots are recognized from public lists downloaded daily (about 1,500 bots in 12 categories), each with its category's default action: search engines, SEO tools, monitoring, advertising, link previews, feed readers, archivers and research crawlers are allowed; AI crawlers, scanners, HTTP libraries and browser automation are logged. Organizations can now override that per category and per bot (allow, log only, block; a bot's own setting wins over its category's). The agent re-applies the settings whenever they or the lists change, without downloading again; changes arrive within seconds. Blocked bots are banned at the firewall and, when web server changes are allowed, blocked in nginx/Apache too.
- **fix: expired bans are lifted on time.** Bans now have durations (ban policy in the dashboard, or per-ban changes), but an expired ban was only lifted at the next periodic sync, up to 5 minutes late. The agent now syncs right after the earliest ban expiry.

## v1.0.17
- **fix: each ban is reported once.** Watchers remember their bans only for their detection window, so an IP seen again later was reported again although it was still banned, and every report added a ban row (55 rows for one IP on a real server). All ban paths (SSH, web, scored web, mail, database, FTP) now report a ban only when the agent doesn't already ban the IP (its own detection or an active dashboard ban); after the ban expires, a new detection is a new ban, which drives escalation. Whitelisted and protected IPs, which the firewall refuses to ban, are no longer reported as banned.
- **fix: the installer no longer mistakes an idle Ubuntu daemon for a package operation.** `unattended-upgrade-shutdown --wait-for-signal` runs permanently on Ubuntu (process name `unattended-upgr`) and holds no lock, but preflight and `install.sh` counted it as a running package operation: on a fresh Ubuntu server the installer waited 5 minutes and then didn't install missing dependencies or ipset. A package operation now means a package manager process or a dpkg/apt lock actually held (read from `/proc/locks`, without taking it). `packagekitd` no longer counts either.
- **diagnostics:** syncs triggered by a real-time push or by the heartbeat's config version are logged with their reason.

## v1.0.16
Built for production servers: every change InfraFence makes to a host is checked first, isolated, reversible and opt-in.

- **feat: dashboard changes reach servers in real time.** Settings, whitelist, WAF rules, bans, finding actions, "Scan now" and YARA installs used to wait for the next 5-minute sync. Each agent now subscribes to its own Supabase Realtime channel and syncs as soon as the dashboard signals a change (~0.3 s). If that channel is down, a config version in the heartbeat catches it within 60 s, and the 5-minute sync remains the safety net. A push is only a "sync now" hint: the agent never acts on its contents and always fetches its configuration through the authenticated API. All syncs now run one at a time (a websocket-requested sync could previously overlap the periodic one), bursts are merged, at most one sync every 3 s.
- **feat: all firewall enforcement lives in dedicated `INFRAFENCE` chains, and repairs itself.** Bans, threat-feed and country blocks, and dashboard rules no longer insert rules into `INPUT`: one marked jump from `INPUT` (and `DOCKER-USER`, so published container ports are covered) leads to InfraFence's own chains, rebuilt atomically with `iptables-restore --noflush`. The jump is placed before the first rule that can accept traffic, so ufw/firewalld `ACCEPT`s can't bypass a ban. Whitelisted and protected IPs are exempted with `RETURN`, never `ACCEPT`, so InfraFence never opens anything. A guard checks every 60 s and restores the chains and jumps if a firewall reload (ufw, firewalld, CSF, iptables-restore) removed them (`firewall_rules_restored`, `firewall_conflict` when it keeps happening). Rules from older versions are migrated out of `INPUT` only when provably the agent's. Verified with real traffic on nf_tables and legacy backends, with and without ipset.
- **feat: preflight host scan.** `infrafence-agent preflight [--json]` inspects the server read-only: iptables backend, ipset, ufw/firewalld/CSF/fail2ban/CrowdSec/Docker/Kubernetes, web servers, hosting panels, configuration management, running package operations, disk and memory. The installer runs it before changing anything; the agent at startup and daily, reported as `host_preflight` (shown on the dashboard's host compatibility card).
- **feat: conservative defaults for host changes, set from the dashboard.** Web server configuration changes (UA blocking in nginx/Apache, ModSecurity rules) are now **off by default** and never made where a hosting panel or configuration management owns the config; previously every nginx server block was edited at first start. Bots set to "block" are still banned at the firewall. Inbound blocking from threat-intelligence lists is **off by default** (the lists still drive egress/DNS detection). Auto-update can be set to notify-only (`update_available`). Changes made by earlier versions are not removed automatically.
- **feat: LiteSpeed support.** LiteSpeed Enterprise and OpenLiteSpeed are detected (they live outside PATH) and reported as the web server. LiteSpeed Enterprise keeps Apache's `httpd` for its configuration, so the agent used to believe Apache served the sites and could edit and reload Apache under LiteSpeed; while LiteSpeed serves the sites, InfraFence no longer edits any web server configuration. OpenLiteSpeed and CyberPanel per-site access logs are now found from their configuration.
- **feat: `install.sh --dry-run` and a clean uninstall.** The dry run shows the preflight and what would be done, and changes nothing. The installer installs ipset only when preflight says it's safe (`--no-ipset` to skip), waits for running package operations, no longer runs `dpkg --configure -a` or `apt-get --fix-broken` (they can restart unrelated services), and no longer modifies the system CA bundle. `install.sh --uninstall` now runs `infrafence-agent uninstall --clean`, which removes exactly what InfraFence added: firewall chains, jumps and sets, UA blocking, ModSecurity includes (restored if the web server's config test fails).
- **fix: a failed ModSecurity setup could break the next Apache restart.** A failed `apachectl configtest` left the added include on disk. Setup is now transactional.

## v1.0.15
- **feat: threat intelligence and bot fingerprints downloaded on each server, daily.** Egress/DNS threat matching and bot fingerprinting relied on lists the dashboard never sent, so they could not fire. Each server now downloads public lists directly from their publishers once a day (cached across restarts): known-hijacked netblocks (~1,800), the Emerging Threats compromised-hosts list (~670), and ~1,580 bot user-agent fingerprints (crawler-user-agents and ai.robots.txt, MIT). The threat lists always feed egress/DNS detection; inbound blocking uses a single ipset (only when ipset is installed and not in monitor mode) and never covers reserved, local, protected or whitelisted IPs, or anything broader than /8. Known crawlers are allowed (FCrDNS-verified where possible); AI crawlers, scanners, HTTP libraries and browser automation are logged. Bot matching uses a literal-prefix index (~70µs per request instead of ~3ms) and emits at most one event per IP and bot per hour.
- **feat: built-in WAF rule catalog.** Each release now publishes `waf-catalog.json` (every built-in pattern with a stable ID, threshold rules, score points, action levels), which the dashboard's WAF page reads. `waf_config.disabled_patterns` turns off individual built-in patterns, e.g. for a false positive.
- **fix: SSH brute force never showed up as an event outside monitor mode.** The SSH watcher only banned; the attack reached the bans table but not the event stream. It now emits a `brute_force` event alongside the ban.
- **docs:** READMEs no longer name third-party feed providers; the "50+ decoy endpoints" honeypot didn't exist (honeypots are custom WAF rules now).

## v1.0.14
- **feat: real YARA rules, refreshed daily.** YARA was installed on servers but never scanned anything: rules only came from the dashboard, which never sent any. The agent now checks the latest [YARA Forge](https://github.com/YARAHQ/yara-forge) release daily (hourly while none is installed) and keeps only web-relevant rules from sources whose license allows commercial use, verified against each repo's LICENSE: signature-base (Detection Rule License 1.1) and ReversingLabs (MIT). ~920 rules today. A new set is installed only if `yara` compiles it; otherwise the previous one stays. Reports `yara_rules_updated`.
- **feat: richer findings.** YARA matches now carry the rule's description, author (required by DRL 1.1 wherever a match is reported), reference, source, license, a severity derived from the rule's score, the matched text and its line number. Every finding now includes the file's SHA-256.
- **fix: quarantine could move any file on the server.** Requests from the dashboard were executed as root with no path check. The agent now refuses anything but a regular file inside a detected web root, resolved through symlinks.
- **fix: the AniShell signature never matched.** Its pattern was declared as a literal, so the scanner searched for the text `AniShell|Ani-Shell` including the pipe. A new test fails if any literal signature contains regex syntax.
- **docs:** README claims corrected — there were no "229 YARA rules", and the "64,000 MalwareBazaar hashes" lookup was a stub.

## v1.0.13
- **fix: a YARA install request stayed pending forever if YARA was already installed.** The sync handler only acted on the dashboard's install request when YARA was missing; otherwise it skipped it without reporting anything, so the request flag (cleared when the agent reports `yara_installed`) was never cleared. The agent now acknowledges the request with `yara_installed` (`status: already_installed`).

## v1.0.12
- **feat: malware scans can now run on an interval (every 3, 6, 12 or 24 hours).** The scheduler is a plain interval ticker driven by `interval_hours` in the dashboard's malware scan config, replacing the daily/weekly-at-HH:MM model, which no dashboard could ever actually configure. The first scheduled scan fires one full interval after the schedule is enabled; the dashboard's per-server "Scan now" button covers wanting a result immediately (already supported by the sync loop).
- **fix: agents that registered before the server offered real-time push never picked it up.** The Reverb websocket URL was only read during first registration, so those agents stayed on heartbeat/sync polling until someone re-registered manually. The heartbeat response can now carry it: when the agent has no websocket connection and the server starts reporting one, it saves it to its config and connects without a restart.

## v1.0.11
- **fix: Helm chart never got a new version, so Artifact Hub stopped picking up updates.** The release workflow bumped `appVersion` in `Chart.yaml` on every release but never `version` — and `version` is the OCI tag Helm charts get published under, so every release silently overwrote the same "0.6.0" tag with different content underneath. Confirmed on Artifact Hub: its security scanner kept running normally, but its version tracker had been stuck for days, since (from its point of view) there was never a new version to index. `version` now tracks the release tag exactly like `appVersion` already did, so every release is a genuinely new, unique chart version.
- **cleanup: removed a stray, fully orphaned `charts/charts/infrafence-agent/` directory** — a duplicate, unrelated-to-the-real-one chart nested a level too deep, referenced by no workflow or Chart.yaml dependency, just confusing dead weight sitting in the repo.

## v1.0.10
- **fix: dashboard "Uptime" reset on every agent update.** It was computed from the agent process's own start time, so any routine agent restart (an update, a crash-restart, a manual `systemctl restart`) reset it to zero — reported live as confusing since it happens frequently and made the field look broken. Now reads the server's real OS uptime from `/proc/uptime`, independent of the agent process's own lifetime — only a genuine server reboot resets it, matching what "Uptime" means on an operations dashboard.

## v1.0.9
- **diagnostics: WAF score/event decisions and event-reporting failures are now logged.** Investigating a live report of WAF test requests (clear SQLi/XSS payloads, correctly reaching nginx and matching the built-in patterns by inspection) never showing up as events in the dashboard — the code path looked correct end to end but had zero visibility into where it was actually going wrong. `addScore` now logs every scored match and whether it crossed the observe threshold to report an event; the webwatcher's event-reporting callback now logs `ReportEvents` failures instead of silently swallowing them (every other callback already did this — this one was the exception). No behavior change, purely for diagnosing this live.

## v1.0.8
- **cleanup: `go vet ./...` now passes clean across the whole module.** Two pre-existing issues surfaced while testing: `internal/scanner/scanner.go`'s `isPortOpen` built its address with `fmt.Sprintf("%s:%d", host, port)`, which breaks on IPv6 hosts — now uses `net.JoinHostPort`. `internal/malware/wp_database.go`'s `queryForMalware` had a leftover `append([]string{...})` call with nothing actually appended (its result was immediately discarded by the next line, which rebuilt the full arg list by hand) — rewritten to build the mysql args in one straight line without the dead step. Both are behavior-preserving; no functional change.

## v1.0.7
- **fix: the agent could ban its own public IP.** Reproduced live during testing: SSHing into a server from a shell already on that same server (targeting its own public IP) can get logged by sshd with the source IP being the server's own public address — depending on the provider's routing, this doesn't always land on a directly interface-bound address, so `collectLocalIPs()`'s self-protection (which only enumerates local network interfaces) didn't recognize it as "self" and banned the server's own IP after 5 failed attempts. The agent now also explicitly protects its own detected outbound IP (the same one it reports in `agents.ip_address`), the same mechanism already used to protect the InfraFence API server's IP.

## v1.0.6
- **fix: re-running the installer to update an already-running agent never actually restarted it.** Confirmed live on a real server after the v1.0.5 fix: the binary on disk was replaced correctly, but `install_service` called `systemctl start` (and the equivalent for Upstart/SysVinit), which is a no-op on a unit that's already active — the old process kept running in memory, unchanged, indefinitely. All three init systems now force an actual restart (`systemctl restart`, stop-then-start for Upstart, the init script's own `restart` case for SysVinit), so re-running the one-liner now genuinely takes effect.

## v1.0.5
- **fix: the documented one-liner still required `--token` when updating an already-registered server.** The v1.0.4 fix stopped the re-register prompt from hanging the script, but the token requirement check ran before that logic and didn't know about it — so re-running the exact same install command to pick up a new release (with no `--token`, since install tokens are single-use and typically long gone by then) still failed immediately with "Install token is required," before ever reaching the code that would have skipped registration anyway. The token is now only required for a genuinely new registration (no existing config, or `--force-register`).

## v1.0.4
- **fix: install.sh could hang (again) when re-running on an already-registered server.** The "Existing config found — re-register?" prompt used a plain `read`, which reads from the piped script itself (not the operator's keyboard) in the documented `curl | sudo bash` flow — with `set -e` active, the failed read killed the script silently right after printing the warning, with the binary already updated but the service never restarted. The prompt is gone: re-running now always keeps the existing registration, updates the binary, and restarts the service, with a new `--force-register` flag for the rare case you actually want to re-register.

## v1.0.3
- **fix: heartbeat never reported listening ports or agent runtime stats.** `DetectListeningServices()` and the whole `RuntimeStats` payload (uptime, goroutine count, heap, RSS, event queue depth/drops) were fully implemented but never actually called from the heartbeat loop — the dashboard always showed "0 porte" and a blank uptime regardless of what was really running. Both are now populated on every heartbeat.
- **fix: websocket client retried forever with a noisy dial error when the server has no Reverb URL.** Some backends intentionally never implement the Reverb push channel (the agent works fine without it via heartbeat/sync). The agent now skips starting the websocket client entirely in that case instead of logging a reconnect failure every 30s.

## v1.0.2
- **fix: install.sh could hang waiting for input on a real interactive install.** The v1.0.1 fix made the server-URL prompt actually work when a real terminal is attached (reading from `/dev/tty`) — but that meant it now *always* paused to ask, even though a sensible default exists, which contradicts "one command, zero configuration" and was caught immediately on the next real-server test (an operator running the documented one-liner over SSH has a real tty, so it always paused). Removed the interactive prompt entirely: `INFRAFENCE_SERVER_URL` / `INFRAFENCE_AGENT_NAME` env vars still override, otherwise it silently uses the default — never waits for input.

## v1.0.1
- **fix: `install.sh` failed with "Server URL is required" on every real install.** Found during the first real-server test: the documented one-liner (`curl ... | sudo bash -s -- --token <TOKEN>`, no env var) tried to interactively prompt for the server URL, but `read` was reading from stdin — which is the piped script itself when run via `curl | bash`, not the operator's keyboard — so the prompt got nothing and the install aborted immediately. `server_url` now defaults to `https://infrafence.com` (matching the pattern already used elsewhere in the script), and the interactive prompt (still available for custom/self-hosted servers) now reads from `/dev/tty` so it actually works when a real terminal is attached.

## v1.0.0
- **First official InfraFence release.** This agent was forked and fully rebranded from an MIT-licensed upstream codebase (previously versioned up to v1.4.57 under its original name). Version numbering restarts at 1.0.0 for the InfraFence project — entries below this line predate the rebrand and describe the codebase under its original name.
- **Sigma correlation wired up** — cross-detector session risk scoring (WAF, integrity, malware, port scan, egress, DNS signals now credit open SSH sessions with a correlated risk hit; previously a synced config field with no effect).
- **Egress & DNS threat detection** — outbound connections and DNS resolvers are now checked against the same threat feed used for inbound bans, catching an already-compromised host beaconing out.
- **Extended persistence monitoring** — file integrity baseline now also covers `/etc/ld.so.preload`, per-user crontabs, and systemd `.service`/`.timer` units.
- **Release signing** — binaries, container images, and the Helm chart are now signed with InfraFence's own Cosign and GPG keys.

## v1.4.51
- **fix: false positive CORE_FILE_MODIFIED on wp-includes/version.php** — this file changes on every WordPress update and is not a useful injection target. Now excluded from core file integrity checks.

## v1.4.50
- **fix: false positive PHP in uploads** — standard anti-directory-listing `index.php` files (< 120 bytes, "Silence is golden") in `wp-content/uploads/` subdirectories are now skipped by the framework checker. Affects plugins like Astra, Elementor, MainWP, iThemes Security.

## v1.4.49
- **feat: cancel malware scan from dashboard** — new WebSocket event `malware_scan.cancelled` stops the scan between root iterations. Reports partial results before exiting.

## v1.4.48
- **fix: MariaDB deprecation warning causing false positive malware findings** — `CombinedOutput()` mixed stderr warnings ("Deprecated program name") into query results, triggering `WP_DB_INJECTED_POST`, `WP_DB_INJECTED_OPTION`, and `WP_DB_ROGUE_ADMIN` on every WordPress site using MariaDB. Now uses `Output()` (stdout only) and filters any remaining warning lines.
- **fix: false positive HEURISTIC_RECENT_PHP on plugin index.php files** — standard anti-directory-listing files (`<?php // Silence is golden`) in plugin asset directories are now skipped.

## v1.4.47
- **fix: custom scan paths ending in `/` were silently ignored** — a trailing separator makes `filepath.Glob` return zero matches *and* a nil error, so a path like `/home/*/web/*/public_html/` never got scanned and never reported an error. Patterns are now trimmed before matching, and blank entries are skipped instead of resolving to `.` or `/` (which made the scanner walk the whole filesystem).
- **HestiaCP / VestaCP support** — `/home/*/web/*/public_html` is now detected automatically, no custom path needed. The vhost directory is the domain, so each web root is reported with its domain.
- **fix: stop tailing bandwidth accounting logs** — HestiaCP/VestaCP write a second `CustomLog <domain>.bytes` per vhost holding byte counters, not HTTP requests. These are now skipped, removing roughly 40% of watched log sources on those servers.

## v1.4.25
- **fix: iptables rule ordering** — geo DROP rules now use -A (append) instead of -I (insert first), ensuring ACCEPT rules for panel IP and whitelisted IPs always take precedence

## v1.4.24
- **fix: geoblocking never blocks panel IP** — resolves InfraFence panel URL to IP and inserts iptables ACCEPT rule before any geo DROP rules. Also protects all whitelisted IPs from geoblocking.

## v1.4.23
- **fix: WAF disable toggle** — empty `enabled_types` array from panel now correctly disables WAF detection (previously treated as "use all defaults")

## v1.4.22
- **ipset for ALL bans** — BanIP/UnbanIP use `infrafence-bans` hash:ip set (65K capacity)
- Eliminates iptables "Memory allocation problem" — from 1,200+ rules to 3
- Batch `ipset restore` for ApplyBans (sub-second for 1,000+ IPs)
- CleanupStaleBans works with ipset members

## v1.4.21
- **Proactive country geoblocking** — ipset hash:net with full CIDR ranges from MaxMind mmdb
- Blocks ALL traffic from a country at kernel level (not reactive per-IP anymore)
- One ipset set per country, batch-loaded via `ipset restore` (sub-second)
- CIDR extraction cached after first call per country
- IPv4 only filter (ipset hash:net doesn't support IPv6)
- Graceful fallback to reactive blocking if ipset not installed
- Added `firewall.Init()`, `FirewallStatus()`, ipset detection

## v1.2.0
- **ModSecurity inline WAF** — auto-detects Apache + mod_security2, writes 14 static rules (SQLi, XSS, RCE, SSRF, Shellshock, Log4Shell, Spring4Shell), configures Include + graceful reload. Blocks on first request. Zero impact without ModSecurity.
- Reports `modsec_active` in heartbeat

## v1.1.5
- **YARA install from dashboard** — "Install YARA" button auto-detects apt/dnf/yum/apk
- Reports `yara_installed` in heartbeat

## v1.1.4
- **YARA engine** — uses yara CLI if installed, 229 web rules from LMD synced from backend, cached locally

## v1.1.3
- Cap dynamic signatures at 200 to prevent scan stall on large servers
- Disabled LMD HEX regex patterns (need native YARA for performance)

## v1.1.2
- Removed UPLOAD_SHELL_PNG (too many FPs), skip WP <5.0 checksums, core file cap at 10

## v1.1.1
- Cap CORE_FILE_MODIFIED at 10 in scanner walk

## v1.1.0
- **Phase 3 complete** — WP database scanning, malicious process detection, quarantine, security posture score (0-100, A-F grade)

## v1.0.8
- Disabled exe/cmdline mismatch rootkit check (too many FPs on production servers)

## v1.0.7
- Fix rootkit exe/cmdline FPs (cron, php-fpm, redis, postgres, case-insensitive)
- Fix hash lookup empty JSON response

## v1.0.6
- Fix rootkit exe/cmdline FPs (python, busybox, interpreters)

## v1.0.5
- **Credential scan** — .env exposure, SSH key permissions, .git in web root, cloud credentials

## v1.0.4
- Malware scanner fully opt-in — nothing runs until user enables from dashboard

## v1.0.3
- **Phase 2 complete** — entropy analysis, timestamp anomalies, realtime watcher, system integrity (dpkg -V/rpm -Va), rootkit checks

## v1.0.2
- **Hash matching** — 64K+ hashes from MalwareBazaar + LMD, lookup via backend API

## v1.0.1
- **Dynamic signatures** — admin panel management, synced to agents via /sync

## v1.0.0
- **Scheduled malware scans** — configurable frequency/time/intensity from dashboard
- Allowlist sync from backend for user-ignored findings

## v0.9.99
- **Symfony, CakePHP, CodeIgniter** detection and security checks

## v0.9.98
- Framework checks FP prevention — production-only debug checks, line-level parsing

## v0.9.97
- Signature test suite — FP and detection tests for all signatures
- Fixed patterns with | (OR) using IsRegex
- Reduced FPs: MINER_GENERIC PHPOnly, narrowed PHISH_PAYPAL, FilesMan context

## v0.9.96
- Removed OBFUSC_HEX_DECODE and OBFUSC_LONG_BASE64 (getID3, theme configs FPs)
- Cap modified core files at 20

## v0.9.95
- **3-layer FP prevention** — WP core checksums, context-based severity, user allowlist with herd immunity

## v0.9.94
- Reduced malware signatures from 40 to 26 (removed TimThumb, preg_replace, iframe, PHPMailer FPs)
- PHPOnly flag, minified file skip, expanded exclusion dirs

## v0.9.93
- **Malware scanner Phase 1** — 40 signatures, framework detection (10 frameworks), framework security checks, dashboard tab with scan history

## v0.9.92
- **Malware scanner foundation** — scan engine, web root detection, signature matching

## v0.9.90
- Fix: auto-discover ingress logs from `/var/log/pods/` using pod UID

## v0.9.89
- Fix: entrypoint version detection + API URL for K8s registration

## v0.9.88
- Fix: entrypoint curl JSON payload on Alpine — single-line to avoid bad argument error

## v0.9.87
- **K8s API key registration** — multi-use Organization API Key for DaemonSet deployments

## v0.9.86
- Fix: remove `docker.sock` mount from Helm DaemonSet (fails on containerd-only K8s)

## v0.9.85
- **K8s ingress-level firewall** — ConfigMap deny list for nginx-ingress controller

## v0.9.84
- Signed releases with SLSA provenance
- Helm chart bumped to 0.3.0

## v0.9.83
- **Kubernetes Level 5** — K8s API integration, containerd log adapter, request counter
- K8s-aware Docker image with dual binary release (bare metal + K8s)

## v0.9.82
- **FTP brute force detection** — vsftpd, ProFTPD, Pure-FTPd

## v0.9.81
- Helm chart bumped to 0.2.0 (appVersion 0.9.80, mail + DB watchers)

## v0.9.80
- **Database auth watcher** — MySQL, PostgreSQL, MongoDB brute force detection + exposed port detection

## v0.9.79
- **Mail watcher** — Postfix SASL, Dovecot IMAP/POP3, Roundcube brute force detection (11 patterns)

## v0.9.78
- Fix: let backend handle ban escalation instead of agent-side `ExpiresAt`

## v0.9.77
- Fix: geoblocking reads `blocked_countries` from sync config (was silently ignored)

## v0.9.76
- Helm chart README with OCI install instructions, Docker labels docs, values table

## v0.9.75
- Fix: install oras in Helm chart workflow for provenance attach

## v0.9.74
- `values.schema.json` for Artifact Hub validation

## v0.9.73
- Fix: add Docker login for Cosign in Helm chart CI job

## v0.9.72
- **Cosign signing** for Docker images and Helm charts

## v0.9.71
- **Security: upgrade Go from 1.22 to 1.26** — fixes 25 CVEs in stdlib

## v0.9.70 – v0.9.66
- CI: Docker Hub push fixes and repo setup

## v0.9.65
- **Docker Hub dual-push** (`infrafence/infrafence-agent`) + fix GHCR tags

## v0.9.64
- **Kubernetes Helm chart** — DaemonSet deployment + OCI chart published to GHCR

## v0.9.63
- **Docker Swarm support** — `docker-compose.swarm.yml` with `deploy: mode: global` (1 agent per node)
- Docker secrets support (`INFRAFENCE_TOKEN_FILE`) for secure multi-node deployments

## v0.9.62
- **Docker labels autoconf** — `infrafence.monitor`, `infrafence.log-path`, `infrafence.domain`, `infrafence.waf`
- Configure monitoring per container via Docker labels without agent restart

## v0.9.61
- **Docker image published to GHCR** (`ghcr.io/infrafence/infrafence-agent`) — multi-arch (amd64 + arm64)
- Auto-register via `INFRAFENCE_TOKEN` env var, docker-compose snippet included
- Automated build + push on every release tag

## v0.9.60
- **Threat feed blocking** — public threat-intelligence blocklists applied to firewall
- Pre-emptive blocking of known-bad IPs

## v0.9.59
- **Virtual patching** — dynamic WAF rules from panel (regex patterns synced via heartbeat)

## v0.9.58
- Heartbeat reports `auth_watcher_method`, `firewall_mode`, `ban_capacity`, `active_bans_count`
- Fix: enable all WAF types by default when `waf_config` is null

## v0.9.57
- Fix: web log detection for Docker containers with non-standard log paths
- Improved Apache log discovery on cPanel servers

## v0.9.56
- Agent reports all bot actions (allow/log/block) as events for dashboard visibility
- Fix: skip web server reload when UA blocklist unchanged

## v0.9.55
- **UA bot blocking at web server level** — nginx `map+include` / Apache `SetEnvIfNoCase`
- Zero app load, graceful reload on every policy change

## v0.9.54
- `bot_unknown` events for unrecognized bot User-Agents — surfaces unknown crawlers in dashboard

## v0.9.53
- **Restore ipset firewall backend** — `infrafence-bans` hash:ip set (65K capacity)
- Automatic FIFO rotation at 500 bans when ipset absent
- Migrates existing DROP rules on first run

## v0.9.52
- Skip private/reserved IPs (Docker bridge, localhost) in both SSH and WAF watchers

## v0.9.51
- Fix: deduplicate WAF scoring when same request appears in multiple log files

## v0.9.50
- **Cumulative per-IP WAF scoring engine** with configurable weights

## v0.9.49
- Fix: check WAF patterns against both raw and decoded URI to catch encoded attacks
- Private IP filter for WAF

## v0.9.48
- WAF config debug logging to confirm sync applies correctly

## v0.9.47
- Fix: connect WAF config from panel sync to web watcher — WAF detection was completely disabled

## v0.9.46
- Fix: remove duplicate `EventFunc` declaration

## v0.9.45
- User-Agent `InfraFenceAgent/{version}` header on all API calls
- Allowed bots reported as `bot_crawl` events

## v0.9.44
- **Dynamic detection rules** from panel sync — SSH patterns configurable per server from dashboard

## v0.9.43
- **Expanded SSH detection** — 15 patterns (9 auth failures + 6 pre-auth scanning)

## v0.9.42
- **Monitor mode** — detect threats without blocking; new servers default to monitor mode

## v0.9.41
- Bot fingerprint detection with pre-filter gate before WAF scoring

## v0.9.40
- Report allowed bots as events for full visibility in dashboard

## v0.9.39
- **Bot fingerprint detection** from panel sync with allow/log/block policies

## v0.9.38
- Fix: nil pointer crash in `syncAndApply` when WAF disabled and BotFingerprints non-empty

## v0.9.37
- Dynamic WAF rules synced from panel (Phase 1)

## v0.9.36
- **Regex support** for dynamic WAF rules (OWASP CRS compatible)

## v0.9.35
- **Bot management** — pre-filter gate with allow/log/block policies per fingerprint

## v0.9.34
- **Configurable score weights** per server via WAF config from dashboard

## v0.9.33
- **ipset firewall backend** (65K+ ban capacity) with iptables FIFO fallback (500 bans)
- Startup trim for existing rules exceeding capacity

## v0.9.32
- Replace malware detection with WAF bot scoring engine

## v0.9.31
- Expand malware detection with YARA-sourced signatures and multi-language support

## v0.9.30
- Report monitor scan summaries to API
- Port scan detection, SYN flood monitoring, file integrity checks

## v0.9.29
- Add `port_scan`, `flood`, `integrity_change`, `malware` detectors

## v0.9.28
- Report `auth_watcher_method` in heartbeat
- **Honeypot trap detection** (50+ decoy endpoints)

## v0.9.27
- Fix: prefer journald on RHEL-family path (`/var/log/secure`) for CloudLinux 9.7/cPanel

## v0.9.26
- **Auto-remediation** — agent can fix 12 security findings on demand from dashboard

## v0.9.25
- **Security scanner** — 30+ hardening checks (SSH, web server, file permissions, CVEs)

## v0.9.24
- **CloudLinux/cPanel support** — journald fallback, `Invalid user` pattern, domlogs detection

## v0.9.23
- Fix: associate `server_name` domains with global `access_log` in nginx multi-vhost configs

## v0.9.22
- Improved Apache detection for CentOS/RHEL — `ServerRoot` resolution, symlink following, `apachectl -S`

## v0.9.21
- Fix: web container detection matches container port (`->80/tcp`) not host port (`:80->`)

## v0.9.20
- **Docker container detection** — auto-detect Docker, container inventory, web container identification
- Stdout log reader for containers using `docker logs`
- Docker info in heartbeat (`docker_version`, `docker_containers`)
- Bind mount + volume log discovery

## v0.9.19
- Whitelisted IPs are detected (events reported) but **never banned**

## v0.9.18
- Raw access log line included in event details for attack evidence

## v0.9.17
- Fix: Apache `${APACHE_LOG_DIR}` resolution
- Monitored domains and log paths reported in heartbeat

## v0.9.16
- Instant whitelist propagation via `sync.requested` WebSocket event

## v0.9.15
- WAF disabled by default until explicitly configured from panel
- Fix: false rollback on `"signal: terminated"`

## v0.9.14
- Fix: removed `updateServiceFile()` from updater — caused regression loop on every update

## v0.9.13
- Fix: clean up partial `.rollback` staging file on copy failure
- `StartLimitIntervalSec=0` moved to `[Unit]` section

## v0.9.12
- Fix: `ExecStartPre` also restores when binary is not executable
- Improved updater diagnostics, `recent_logs` in failure event payloads

## v0.9.11
- Fix: move `StartLimitIntervalSec` to `[Unit]` and auto-patch service file on update

## v0.9.10
- Fix: prevent binary loss during failed rollback
- Health-check window extended, stale ban cleanup on sync

## v0.9.9
- Fix: prevent `start-limit-hit` during auto-updates
- Fix: cross-device rename failure in updater

## v0.9.8
- Report `waf_disabled` event to panel when no web logs found
- Preflight check uses `check` subcommand; atomic rollback

## v0.9.7
- **Docker container log detection** via bind-mounts

## v0.9.6
- **Web exploit detection** — Spring4Shell, Log4Shell, Struts OGNL, ThinkPHP RCE, Drupalgeddon2

## v0.9.5
- **Atomic binary replacement** + 15s post-restart health check; rollback on crash

## v0.9.4
- Fix: double URL-decode bypass detection
- Reduce 404 flood threshold

## v0.9.3
- **Per-server WAF configuration** — enable/disable types, detect-only mode, custom thresholds

## v0.9.2
- **XSS, SSRF, web shell, header injection** detection

## v0.9.1
- Fix: restore release workflow, LICENSE

## v0.9.0
- **Initial WAF** — SQL injection, path traversal, RCE, shellshock, `.env` probe, config probe, WordPress brute force, XMLRPC abuse, 404 flood, scanner detection

## v0.8.5
- Fix: prevent banning server's own IPs and organization sibling IPs

## v0.8.4
- Fix: prevent banning reserved IPs (loopback, private, link-local)

## v0.8.3
- Include recent service logs in update failure events

## v0.8.2
- Report update outcomes (success/failure) to server via events API

## v0.8.1
- **Robust auto-updater** with backup, preflight check, and rollback

## v0.8.0
- **System metrics collection** — CPU, memory, disk, load, network reported to dashboard

## v0.7.0
- Fix: skip systemd hardening on old kernels

## v0.6.1
- **Force update via WebSocket** command

## v0.6.0
- **Multi-vhost domain mapping** — auto-detect nginx/Apache vhosts, hot-reload every 5 min

## v0.5.2
- Maintenance release

## v0.5.1
- **Multi-log web watcher** — monitor multiple log files simultaneously
- Software version scanner, updater improvements

## v0.3.1
- Fix: support upstart and sysvinit restart in auto-updater

## v0.3.0
- **Software audit collector** and sync via API/WebSocket

## v0.2.2
- Fix: static-link binary + support upstart/sysvinit

## v0.2.1
- Fix: resolve "text file busy" error on auto-update
- Allow ldflags version injection

## v0.2.0
- **IP detection, auto-update via heartbeat, install-only mode**
- DigitalOcean Marketplace support

## v0.1.0
- Initial release — SSH brute force detection, GeoIP blocking, heartbeat, ban enforcement via iptables
