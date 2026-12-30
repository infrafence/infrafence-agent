# Air-gapped servers

From agent 1.0.54 on Linux servers, and from 1.0.55 on OPNsense/FreeBSD
firewalls ([below](#opnsense-and-freebsd-firewalls)). A server or firewall
with no network to the outside can run the agent without the dashboard:
**standalone mode**. The same detection and
blocking engine runs; its settings come from a local policy, and its lists,
signatures, rules and agent updates from **signed offline bundles** carried
in on removable media. Enterprise air-gapped installs also get a **signed
offline licence**.

A standalone agent never contacts the dashboard, GitHub or any list
publisher: the heartbeat, the real-time push, the downloads (threat feeds,
bot lists, YARA Forge, the country database, WordPress checksums), the
automatic updates and the uploads are not started, and its API client
refuses every request without opening a connection.

## Install

Copy in, from the release, `install.sh`, the binary for the server
(`infrafence-agent-linux-amd64` or `-arm64`) and its `.sha256` and `.sig`
files (next to the binary), and optionally a policy file (the `policy` object below).
Then, as root:

```sh
bash install.sh --standalone --binary ./infrafence-agent-linux-amd64 [--policy ./policy.json] [--fips]
```

- No token, no registration, no network: the binary is checked against
  its `.sha256` and, when the `.sig` file is there, against InfraFence's
  release signature (needs `openssl`), the policy file with `infrafence-agent
  policy check` before anything is installed.
- It installs the binary, the service (systemd, Upstart or SysV init, as
  for a connected install) and `/etc/infrafence/config.json` (0600) with
  `"standalone": true` and the policy. **Without `--policy` the policy is
  `{"mode": "monitor"}`**: the agent detects and logs, bans nothing, until
  you set `"mode": "protect"` (an edit applies within 5 minutes).
- Run again (with a newer binary) it updates the agent and keeps the
  config. It never replaces a dashboard registration: on a registered
  server it stops (`--uninstall` first to switch).
- Without `--binary` it downloads the release, as a connected install does.
- `--dry-run` says what it would do. `iptables` must be installed (with no
  network, `install.sh` cannot install packages from the internet).

For FIPS 140-3 mode, `--fips` ([fips.md](fips.md)); bundles and licences
use only Ed25519 and SHA-256, which the validated module provides.

## Configuration

`/etc/infrafence/config.json` (`INFRAFENCE_CONFIG` names another file).
No `server_url` or `agent_token`, no registration:

```json
{
  "standalone": true,
  "policy": {
    "mode": "protect",
    "allowlist": ["10.0.0.0/8", "203.0.113.7"],
    "blocklist": ["198.51.100.0/24"],
    "blocked_countries": ["KP"],
    "bf_threshold": 5,
    "bf_window": 600,
    "monitor_config": {"block_threat_feeds": true, "port_scan_ban": false}
  },
  "alert_command": "/usr/local/sbin/infrafence-alert",
  "alert_min_severity": "high"
}
```

| Key | Meaning |
|---|---|
| `standalone` | `true`: no dashboard, the settings below apply |
| `policy` | the protection settings, read again at every local sync (at start, then every 5 minutes): an edit applies within 5 minutes, no restart needed. Check an edit first with `sudo infrafence-agent policy check` (the config's policy) or `infrafence-agent policy check <file>` (a policy object in a file) |
| `alert_command` | executable run for each security event of at least `alert_min_severity`, at most once a minute (the events in between are counted in `INFRAFENCE_EVENTS_SUPPRESSED`). Same rules as `offline_alert_command` ([offline.md](offline.md#local-alerts)): absolute path, owned by root and writable by no one else, no shell, 30 seconds at most. Environment: `INFRAFENCE_EVENT=security_event`, `INFRAFENCE_EVENT_TYPE`, `INFRAFENCE_SEVERITY`, `INFRAFENCE_SOURCE_IP`, `INFRAFENCE_OCCURRED_AT`, `INFRAFENCE_SUMMARY` (one line), `INFRAFENCE_EVENTS_SUPPRESSED`, `INFRAFENCE_HOSTNAME`, `PATH` |
| `alert_min_severity` | `critical`, `high` (default), `medium` (= `warning`), `low` or `info` |

`policy` keys (all optional; the JSON types are those of the dashboard's
sync):

| Key | Meaning |
|---|---|
| `mode` | `protect` (default) or `monitor` (detect and log, no ban; automatic bans in force are lifted, as in Learning) |
| `allowlist` | addresses and CIDR networks never blocked by InfraFence |
| `blocklist` | addresses and CIDR networks always dropped (firewall rules); not loopback, at least /8 (IPv4) or /16 (IPv6) |
| `blocked_countries` | two-letter country codes, blocked once a country database is installed (from a bundle) |
| `bf_threshold`, `bf_window` | SSH brute force: failures within the window (seconds) before a ban; 0 keeps the built-in values |
| `waf_config` | WAF settings: `enabled_types`, `detect_only_types`, `thresholds`, `score_points`, `disabled_patterns` |
| `bot_policy` | `{"categories": {"ai-crawler": "block"}, "bots": {"gptbot": "log"}}`: actions `allow`, `log`, `block` |
| `monitor_config` | host settings: `block_threat_feeds` (block the threat-feed networks inbound; default off, detection only), `webserver_changes` (UA blocking and ModSecurity in nginx/Apache), `dns_inspection`, `port_scan_detection`, `port_scan_ban`, `custom_log_paths` |
| `malware_scan_config` | scheduled malware scans: `enabled`, `interval_hours`, `intensity`, `custom_scan_paths`, `exclude_paths`, `max_scan_hours` |
| `sigma_config`, `session_config` | SSH session timeline and Sigma correlation (`enabled`, `min_level`) |
| `ssh_service_users` | SSH users whose logins never protect an address |
| `detection_rules` | custom SSH patterns: `[{"id": 1, "service": "ssh", "pattern": "...", "reason": "..."}]` |

An unknown key, a bad address or country, or an unreadable file is refused
as a whole: the agent logs it, `status` shows it, and **the settings applied
last stay in force** (as when the dashboard is unreachable). An agent that
has never applied a policy (its first start with a refused one) stays in
monitor mode, detecting without banning, until one applies. Removing an
entry from `blocklist`, the last one too, removes its firewall rule at the
next local sync. Bans the agent makes last 24 hours, or their own duration
(`http_flood`, shared exits): there is no dashboard to escalate repeat
offenders.

**Events** are written to the log (`journalctl -u infrafence-agent`, and
syslog through journald), one line each (`[event] severity=high
type=brute_force ip=... key="value"...`), at most 30 lines per 10 seconds
with a count of the rest, and stay in the event journal
`/var/lib/infrafence/event-journal` (bounded as always:
[offline.md](offline.md)). The findings of the scheduled malware scan are
events too (`type=malware_scan_finding`, with the file, signature and the
finding's severity; at most 100 per web root, then one event with the
count), so they reach the log and `alert_command` like the rest.

`infrafence-agent audit` sends nothing on a standalone server unless given
`--upload URL`.

### Sharing bans between air-gapped servers

Standalone agents on the same network can share their bans with each other
through the **peer mesh**, which needs no dashboard: add a `mesh` section
at the top level of `config.json` (next to `policy`, not inside it), the
same as on a connected server, and restart the agent. It is off by default.
A ban from a peer follows the policy's `mode` (in `monitor`, or before a
policy has applied, it is logged, not applied) and its `allowlist`. See
[mesh.md](mesh.md).

## Offline bundles

A bundle (`.ifbundle`) is one gzip-compressed tar archive:

| Entry | What |
|---|---|
| `manifest.json` (first entry) | format, bundle `version` (only grows; at most the day after `created_at` as `YYYYMMDDHHMMSS`), `created_at`, `min_agent_version`, signing `key_id`, and every file with its kind, size and SHA-256 |
| `manifest.sig` (second entry) | Ed25519 signature (base64) of the manifest's exact bytes |
| payload files | any of the kinds below |

| Kind | Installed to |
|---|---|
| `sync_lists` | the lists the dashboard's sync delivers: threat feed (`/etc/infrafence/threat_feed.json`), bot fingerprints (`/etc/infrafence/bot_fingerprints.json`), WAF rules (`/etc/infrafence/waf_rules.json`), malware signatures (in `/var/lib/infrafence/sync-cache.json`); also merged into `/var/lib/infrafence/bundle-lists.json`, which a standalone agent's local sync uses (a list a bundle does not carry keeps the one an earlier bundle gave) |
| `threat_feeds`, `bot_list` | the lists the agent otherwise downloads itself: `/etc/infrafence/intel/threat_feeds.json`, `/etc/infrafence/intel/bot_fingerprints.json` (with their real download date, so `status` shows their true age) |
| `yara_rules` | `/etc/infrafence/yara-rules/yara-forge-web.yar` (compile-checked when `yara` is installed) |
| `geoip` | `/etc/infrafence/geoip-country.mmdb` (checked as a download is) |
| `agent_binary` + `agent_signature` | the agent for one OS/architecture, with its InfraFence release signature |
| `agent_pkg` | the agent's FreeBSD package for one architecture (`infrafence-agent-x.y.z-freebsd-<arch>.pkg`, as attached to the release), with its release signature `<file>.sig` (an `agent_signature`), for firewalls: [below](#agent-updates-on-a-firewall). Needs agent 1.0.55 or later to import: older agents refuse a bundle that holds one |

### Import

```sh
sudo infrafence-agent bundle verify /media/usb/infrafence-20261226.ifbundle   # dry run, changes nothing
sudo infrafence-agent bundle import /media/usb/infrafence-20261226.ifbundle
```

`import` checks the **whole bundle before it touches anything**. The
manifest and its signature come first and are checked before any payload
byte is written to disk; then only the files the signed manifest lists are
unpacked, each with exactly its signed size and SHA-256 (no file missing,
none extra), under names the agent chooses, never the archive's, after a
check that the disk has room. Hard limits: 1 GiB read, 2 GiB unpacked,
400 MiB per file, 64 files, only regular files with plain relative names
(an absolute path, `..`, a symlink, hard link, device or directory entry
refuses the bundle). One import or verify runs at a time (a lock in
`/var/lib/infrafence`); staging left by an interrupted run is removed at
the next.

A bundle older than the last one imported with the same signing key is
refused (downgrade), and so is another bundle with the same version and
key; importing the same bundle again is allowed. Each key has its own
sequence, so an organization's own bundles never block InfraFence's. A
bundle made more than 30 days in the future by the server's clock is
refused. The state, in `/var/lib/infrafence/bundle-state.json`, is saved
before anything is installed: an import that is stopped halfway is shown
as incomplete by `status` and can be run again.

Then each payload is written atomically (temporary file, sync, rename) to
the place the agent already reads it from; one that fails (a country
database that does not pass the check, say) leaves the previous copy and
the others are still installed. The agent binary for this server's
platform goes through the updater's own path: it must be newer than the
running agent and carry a valid InfraFence release signature (the same
check as a download), passes the pre-flight `check`, the old binary is kept
as `.bak`, the new one is renamed in place and the service restarted; three
crashes in a row roll back. If lists were installed, `import` restarts the
running agent so it loads them (`--no-restart`: do it yourself). Exit
status 1 if anything failed or nothing could be installed.

### Licence and imports

On a **standalone** agent, the lists, rules, signatures, YARA rules and
country databases of a bundle are imported only with a valid offline
licence, and only from a bundle made before the licence expires. Without
one (missing, invalid or expired, or a config file that cannot be read)
they are refused with a warning, **agent binaries are still installed** (security updates never
wait for a licence) and **protection is not affected**: detection, bans
and the firewall go on with the lists already there. Agents connected to
the dashboard import bundles without a licence.

The peer mesh is the only other use of the licence, on every agent: see
[mesh.md](mesh.md#licence).

### Trusted keys

Bundles are signed with InfraFence's bundle key, built into the agent. An
organization that builds its own bundles can trust one more key: its public
half (PEM or base64) in `/etc/infrafence/bundle-signing.pub`, a regular
file owned by root, mode 0600 or 0644, in directories owned by root and
writable by no one else (checked as `offline_alert_command` is). A file
that fails the checks is ignored with a warning.

### Building bundles (online machine)

InfraFence builds and signs the bundles it delivers with the same command,
on a connected machine that holds the bundle signing key. An organization
can build its own with a key of its own (trusted as above):

```sh
infrafence-agent bundle keygen --out bundle-signing      # once: bundle-signing.key (0600) and .pub
infrafence-agent bundle build --out infrafence-20261226.ifbundle --key bundle-signing.key \
  --from-sync-cache \
  --agent-dir ./release --agent-version 1.0.55 \
  --yara /etc/infrafence/yara-rules \
  --geoip /etc/infrafence/geoip-country.mmdb \
  --pkg ./release/infrafence-agent-1.0.55-freebsd-amd64.pkg
```

- `--from-sync-cache`: the lists an online, connected agent on this
  machine holds (the sync's lists and the downloaded threat feeds and bot
  lists);
- `--agent-dir` with `--agent-version`: the release binaries
  `infrafence-agent-<os>-<arch>` and their `.sig` files, as published;
- `--yara`: a rules directory with `yara-forge-web.yar` (and
  `yara-forge.version`);
- `--geoip`: a country database (checked before it is added);
- `--pkg [arch=]<file>` (repeatable): the agent's FreeBSD package for
  OPNsense firewalls. Each release from 1.0.55 attaches them to its GitHub
  release, `infrafence-agent-<version>-freebsd-amd64.pkg` and `-arm64.pkg`
  (one file serves every FreeBSD major), each with a `.sha256` and a cosign
  signature (`.sig`): check them before building, as for the binaries
  (`cosign verify-blob --key cosign.pub --signature <file>.sig <file>`).
  The `.sig` must sit next to the package: `bundle build` refuses a package
  without it and puts both in the bundle, and the firewall checks it
  before installing. The repository's copies
  (`https://pkg.infrafence.com/opnsense/FreeBSD:14:amd64/latest/All/`)
  have no `.sig`: use the release assets. The version comes from the file name; the
  architecture (`amd64`, `arm64`) from the release file name, else from
  `arch=`, else from the path. A bundle with a package gets
  `min_agent_version` 1.0.55 at least. The release also attaches the
  plugin package, `os-infrafence-<version>.pkg`, for offline installs by
  hand;
- `--version N` (default: the UTC time, `YYYYMMDDHHMMSS`),
  `--min-agent-version x.y.z`.

The private key is read only from a file no one else can read (0600).

## Offline licence

```sh
sudo infrafence-agent license install /media/usb/example-defence.lic
sudo infrafence-agent license show [--json]       # exit 0 valid, 1 not
```

A licence is a JSON file: `{"licence": {"org", "licence_id", "servers",
"features", "issued_at", "expires_at"}, "key_id", "signature"}`, the
signature (Ed25519, InfraFence's licence key, built into the agent and
separate from the bundle key) made over the `licence` object. It is checked
on the server, with no network; `install` refuses a licence that is not
valid now and keeps the one installed. It is stored in
`/etc/infrafence/license.json` (0600). The days left are counted up (a
licence that expires in 10 hours shows 1 day).

InfraFence issues licences on its own machine, which holds the licence
signing key:

```sh
infrafence-agent license issue --key <licence signing key> --org "Example Defence" --id L-7 \
  --servers 10 --features airgapped,mesh --days 365 --out example-defence.lic     # or --expires YYYY-MM-DD
```

### Features

The licence's `features` name the Enterprise capabilities it grants.
`license issue` accepts only these (a typo would issue a licence that grants
nothing; `airgap`, the spelling of the 1.0.54 docs, is written as
`airgapped`):

| Feature | Grants |
|---|---|
| `airgapped` | Air-gapped operation: bundle imports of lists, rules and signatures on a standalone agent. Today any valid licence allows them, whatever its features (licences issued with 1.0.54 keep working). |
| `mesh` | The [peer mesh](mesh.md#licence), on standalone **and** connected agents: the mesh starts only with an installed licence that has this feature. |
| `enterprise` | Every feature, present and future. |

`license show` lists the features and says whether the licence allows the
mesh (`Mesh: yes`). An agent ignores the features it does not know (a
licence from a newer issuer still works for the features it knows).

## OPNsense and FreeBSD firewalls

From 1.0.55 the agent on an OPNsense firewall (or plain FreeBSD with pf)
runs standalone too, with the same guarantees: no heartbeat, real-time
push, threat-feed or country database download and no lookup of the
dashboard's name; the API client refuses every request without opening a
connection.

### Install

Copy in a copy of the package repository: `https://pkg.infrafence.com/keys/infrafence-repo.pub`
and the directory `https://pkg.infrafence.com/opnsense/<ABI>/latest/`
(`FreeBSD:14:amd64` for OPNsense 26.1, `FreeBSD:15:amd64` for 26.7;
`aarch64` on arm64), laid out as on the server, plus `opnsense-install.sh`
and optionally a policy file. Then, as root on the firewall:

```sh
sh opnsense-install.sh --standalone --repo /media/usb/infrafence [--policy /media/usb/policy.json]
```

- The repository key must match the fingerprint pinned in the script, and
  `pkg` checks the repository's signature with it, as for a download.
- It installs `os-infrafence` and the agent, and writes
  `/usr/local/etc/infrafence/config.json` (0600) with `"standalone": true`
  and the policy (checked with `infrafence-agent policy check` first).
  **Without `--policy` the policy is `{"mode": "monitor"}`**. An existing
  standalone config is kept; a dashboard registration is never replaced.
- Then open Services › InfraFence in the GUI, tick **Enable** and **Save**:
  no token. The page says the firewall runs standalone, hides the token
  field and the mode buttons (the mode is the policy's), and **Save and
  connect** is refused (it would replace the standalone config).
- To switch an installed firewall to standalone, remove
  `/usr/local/etc/infrafence/config.json` first (the agent then forgets its
  dashboard registration) and run the script with `--standalone`.

### What applies

The same `policy` keys as on a server, as far as a firewall has them:
`mode`, `allowlist`, `blocklist`, `blocked_countries`, `bf_threshold` and
`bf_window` (brute force on the GUI, SSH and VPN logins), and in
`monitor_config` `block_threat_feeds` and `port_scan_detection` (port
scans in the filter log are reported, never banned: blocked packets can be
forged). The others (WAF, bots, malware scans, sessions) are accepted and
do nothing on a firewall. The policy goes into the agent's own
pf tables, as the dashboard's settings do:

- `blocklist` → the `infrafence_threat` table, always (whatever
  `block_threat_feeds` says), where the plugin's block rules drop it; at
  least /8 (IPv4) or /19 (IPv6) there: a wider network, or one that covers
  the firewall's own, internal or allow-listed addresses, is left out;
- the threat feeds of the last bundle (`sync_lists`, `threat_feeds`) →
  `infrafence_threat` with `block_threat_feeds`;
- `blocked_countries` → `infrafence_geo`, from OPNsense's own GeoIP alias
  data when it is there, else from the country database of a bundle
  (IPv4 only);
- the agent's own bans (brute force) → `infrafence_bans`, 24 hours.

`monitor` (and a first start before a policy applied) is Learning: the
tables hold no blocking entry, the blocklist included. A refused policy
keeps the settings applied last, across restarts
(`/var/db/infrafence/sync-settings.json`).

Events go to the log, which daemon(8) passes to syslog and the plugin to
`/var/log/infrafence/` (the GUI's Log tab), and to `alert_command`, with the
same rules as on a server. `infrafence-agent status` and the GUI's Status
tab show `STANDALONE`.

### Paths on a firewall

| What | Path |
|---|---|
| config, policy | `/usr/local/etc/infrafence/config.json` |
| offline licence | `/usr/local/etc/infrafence/license.json` |
| extra bundle key | `/usr/local/etc/infrafence/bundle-signing.pub` |
| bundle state, lock and staging | `/var/db/infrafence/` (`bundle-state.json`) |
| bundle lists | `/var/db/infrafence/bundle-lists.json` |
| threat feeds | `/var/db/infrafence/intel/threat_feeds.json` |
| country database | `/var/db/infrafence/country.mmdb` |

`bundle import` skips what a firewall does not use (bot lists, YARA rules)
and restarts the agent with `service infrafence restart`.

### Agent updates on a firewall

The agent on a firewall belongs to its package: a bundle updates it with the
package (`agent_pkg`, `bundle build --pkg`), never with the bare binary
(`agent_binary` for FreeBSD is skipped). `pkg` signs repositories, not
single package files, and `pkg add` checks no signature on a local file.
What vouches for the package is, as for `agent_binary`, the release
signature: the bundle carries `<package>.sig`, the cosign signature the
release attaches, and the agent checks it against the InfraFence release
key built into it before `pkg` reads the file or anything is unpacked. The
bundle's Ed25519 signature and the file's SHA-256 in the manifest only say
the bundle is intact, so a site's own bundle key (above) can carry lists
but can never install code. On top of that, before anything changes, the
package must be `infrafence-agent` of the version the manifest says, for
this architecture (`pkg query -F`), newer than the running agent, and its
binary, unpacked aside, must pass `check`. `pkg` wants a file name with an
extension, so the verified package is first copied to
`/var/db/infrafence/pkg-stage/infrafence-agent-<version>.pkg` (directory
0700, file 0600, removed afterwards). Then:

1. the installed package is saved for a rollback (`pkg create`, in
   `/var/db/infrafence/pkg-rollback/`, with a copy of the binary);
2. the new one is installed with `pkg add -I -f` (without its scripts, so
   the agent is not restarted before the checks). `-f` lets `pkg` replace
   the installed `infrafence-agent` whatever its version handling; it
   also skips `pkg`'s own ABI check, which the architecture check above
   replaces. It never reaches another package: name, version and
   architecture are checked first;
3. `pkg` must report the new version and the installed binary pass `check`;
4. the service is restarted (`service infrafence restart`, if enabled) and
   the agent must come back on the new version within 90 seconds.

Any failure reinstalls the saved package (`pkg add -I -f`), or failing that
puts the saved binary back, and restarts the service. `pkg` and `service`
write their output to a temporary file, not a pipe: the service starts the
agent under daemon(8), which keeps the inherited output open, and reading
a pipe would wait for the agent to exit. With a mirror of the
repository on removable media, `pkg upgrade -r InfraFence` (repository
configured by `opnsense-install.sh --repo`) is another way, with `pkg`'s
own signature check: replace the copy with a newer one first.

## `infrafence-agent status`

```
InfraFence agent v1.0.54 (agent 0, server): HEALTHY
  Connection:    STANDALONE (no dashboard); policy applied 2026-12-26 10:00:00 UTC (2m ago)
  Mode:          protect, protection enabled
  Bans:          12 active
  Licence:       Example Defence (L-7), valid until 2027-12-31, 370 day(s) left
  Last bundle:   version 20261226090000, created 2026-12-26 09:00:00 UTC (1h0m ago), imported 2026-12-26 09:40:00 UTC (22m ago)
  Allow list:    2 entries; blocked countries: 1
  Event queue:   0 queued, 0 dropped
  Lists in use:
    bot_fingerprints          1612 entries, updated 2026-12-25 03:10:00 UTC (1d6h ago)
    local_policy           updated 2026-12-26 10:00:00 UTC (2m ago)
    threat_feeds             23456 entries, updated 2026-12-25 08:00:00 UTC (1d2h ago)
  Status written: 2026-12-26 10:02:00 UTC (0s ago)
```

Before the first local sync after a start the connection line says
`policy pending`.

`--json` adds `connection` (`standalone` or `connected`), `policy_error`,
`licence` (`valid`, `org`, `licence_id`, `servers`, `features`,
`expires_at`, `days_left`, `problem`) and `bundle` (`version`,
`created_at`, `imported_at`, `applied`, `refused`, `incomplete`). A standalone agent is
reported degraded (exit 1) when the policy was refused, when the licence is
missing, invalid or expired (protection continues), or when a list is
stale (import a newer bundle); a licence expiring within 30 days is shown
with a warning. Connected agents show no licence (a mesh licence warning, if
any, is on the `Mesh:` line and in `mesh status`).

## Kubernetes

A Kubernetes agent runs from its container image: a bundle cannot replace
the binary inside a pod (the next pod start would bring back the image's).
`bundle import` on a Kubernetes agent (the image's `kubernetes` build, or
any binary running in a pod) therefore skips a bundle's `agent_binary` with
a message pointing here, and imports the lists, rules and signatures as
usual (`kubectl exec -n infrafence <pod> -- infrafence-agent bundle import
/path/in/the/pod.ifbundle`, on each node's pod).

To install or update the agent in a cluster that cannot pull from
`ghcr.io` or Docker Hub, every release (from the one after 1.0.54) carries
the image itself, per architecture, as a `docker-archive` file next to the
binaries:

```
infrafence-agent-image-<version>-amd64.tar   .tar.sha256   .tar.sig
infrafence-agent-image-<version>-arm64.tar   .tar.sha256   .tar.sig
```

1. **Verify** on the machine that carries them in (the same `cosign.pub`
   as for the binaries, in the repository root):

   ```sh
   sha256sum -c infrafence-agent-image-1.0.55-amd64.tar.sha256
   cosign verify-blob --key cosign.pub \
     --signature infrafence-agent-image-1.0.55-amd64.tar.sig infrafence-agent-image-1.0.55-amd64.tar
   ```

2. **Load** it into the private registry the nodes pull from (one archive
   per architecture of your nodes; for a mixed cluster push both and make a
   multi-arch manifest list, or keep each architecture on its own tag):

   ```sh
   skopeo copy docker-archive:infrafence-agent-image-1.0.55-amd64.tar \
     docker://registry.example.internal/infrafence/infrafence-agent:1.0.55
   ```

   or straight into each node's containerd, with no registry:

   ```sh
   ctr -n k8s.io images import infrafence-agent-image-1.0.55-amd64.tar
   ```

   (`docker load -i <file>` also works.) The image is stored under the
   name `ghcr.io/infrafence/infrafence-agent:<version>`; with `ctr import`
   keep that name and `image.pullPolicy=IfNotPresent`.

3. **Point the chart** at it, and turn the agent's own DaemonSet update off:

   ```sh
   helm upgrade --install infrafence-agent ./infrafence-agent-<chart version>.tgz \
     --namespace infrafence --create-namespace \
     --set apiKey="IFK-..." \
     --set image.repository=registry.example.internal/infrafence/infrafence-agent \
     --set image.tag=1.0.55 \
     --set image.pullPolicy=IfNotPresent \
     --set autoUpdate.enabled=false
   ```

   The chart is published as an OCI artifact (`oci://ghcr.io/infrafence/charts/infrafence-agent`):
   `helm pull` it on the connected machine and carry the `.tgz` in with the
   image.

The agent never replaces its own binary in a pod. Its only self-update in a
cluster moves its DaemonSet to the new release image on `ghcr.io`; a
DaemonSet using another registry is left alone anyway, and
`autoUpdate.enabled=false` turns it off completely. An update is the same
three steps with the new release's archive and `image.tag`.

The Helm chart has no standalone mode: the nodes' agents still register with
the dashboard at `serverUrl`. The image archive is for clusters whose nodes
cannot pull public images, not for a cluster with no dashboard at all.
