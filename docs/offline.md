# When the dashboard can't be reached

From agent 1.0.53. The agent protects the server on its own: the dashboard
gives it settings and lists, but every decision to block is taken on the
server. While the dashboard is unreachable (an outage, a network problem, a
firewall in between), for minutes or for weeks, the agent keeps protecting
with the last copy of everything it received, and the administrator can see
that on the server itself.

For servers that never reach the dashboard (air-gapped), see
[airgapped.md](airgapped.md): standalone mode, signed offline bundles and
the offline licence.

## What is kept

Every input is kept on disk, written atomically (a crash or a full disk
leaves the previous copy), loaded again at start without the network, and
replaced only by a newer copy. Nothing is dropped because it is old or
because a refresh failed.

| Input | Kept in | Refreshed |
|---|---|---|
| Bans (the dashboard's and the agent's own, with their expiry), allow list, blocked countries, monitor mode, brute-force settings | `/var/lib/infrafence/protection-state.json` | every sync, every ban |
| Bans the agent made that the dashboard has not confirmed | same file (outbox) | reported at the next successful sync |
| Dashboard firewall rules, custom SSH patterns, WAF settings, bot policy, host settings (threat-feed blocking, DNS inspection, port scans, extra logs), malware signatures, ignored findings, malware scan schedule | `/var/lib/infrafence/sync-cache.json` | every sync that changes them |
| Threat feeds (Spamhaus DROP, Emerging Threats), downloaded by the agent | `/etc/infrafence/intel/threat_feeds.json` | daily, from the publishers |
| Bot lists, downloaded by the agent | `/etc/infrafence/intel/bot_fingerprints.json`, `/etc/infrafence/bot_fingerprints.json` | daily, from the publishers |
| The dashboard's threat feed (older dashboards) | `/etc/infrafence/threat_feed.json` | every sync |
| Dynamic WAF rules (virtual patches) | `/etc/infrafence/waf_rules.json`, ModSecurity files | every sync |
| Country database | `/etc/infrafence/geoip-country.mmdb` | daily while a country is blocked |
| YARA rules | `/etc/infrafence/yara-rules/` | daily (YARA Forge), every sync (dashboard) |
| Closed ports, egress blocks | `/var/lib/infrafence/firewall-state.json` | when they change |
| Events not delivered yet | in memory, then after 30 seconds without the dashboard in the event journal `/var/lib/infrafence/event-journal` (at most 256 MB and 5% of free space; attack events merged, then the oldest dropped, first) | sent in their original order when the dashboard answers; each batch carries `sent_at`, so the dashboard stores events sent more than 15 minutes late without alerting for old attacks (malware and file-integrity findings still alert) |

On OPNsense the state lives in `/var/db/infrafence`: `pf-state.json` (bans),
`sync-settings.json` (allow list, Learning mode, countries, threat-feed
blocking, port scan and brute-force settings), `intel/` (threat feeds) and
`country.mmdb`.

Bans expire on time on the server, with or without the dashboard. The first
successful sync after an outage replaces the settings with the dashboard's;
the bans made meanwhile are reported first and kept.

## `infrafence-agent status`

```
$ sudo infrafence-agent status
InfraFence agent v1.0.53 (agent 42, server): OFFLINE
  Dashboard:     OFFLINE since 2026-12-26 10:00:00 UTC (2h13m ago); last sync 2026-12-26 09:59:30 UTC (2h14m ago)
                 last error: sync: dial tcp: connection refused
                 12 ban(s) made locally since then
  Mode:          protect, protection enabled
  Bans:          1234 active (12 own not yet confirmed, 1222 from the dashboard)
  Allow list:    5 entries; blocked countries: 3
  Event queue:   120 queued, 0 dropped
  Lists in use:
    bot_fingerprints          1612 entries, updated 2026-12-26 03:10:00 UTC (8h53m ago)
    dashboard_settings     updated 2026-12-26 09:59:30 UTC (2h14m ago)
    threat_feeds             23456 entries, updated 2026-12-25 08:00:00 UTC (1d04h ago)
  ...
  Problems:
    - dashboard unreachable for 2h13m: protection continues with the last known settings and lists
```

`--json` prints the status file with a `health` object (`state`: `healthy`,
`degraded`, `offline`, `not_running`; `problems`). Exit status:

| Code | Meaning |
|---|---|
| 0 | healthy |
| 1 | the dashboard is unreachable, a list is stale (kept in use), protection is switched off, or the agent is not running (status not updated for 3 minutes) |
| 2 | no status file (agent not running or older than 1.0.53), unreadable (run as root) or an unknown option |

The running agent writes the status every 30 seconds and at each change of
the dashboard's reachability to `/var/lib/infrafence/status.json` (OPNsense:
`/var/db/infrafence/status.json`), mode 0600. It holds no secret.

A list counts as stale (shown, and logged once a day while its refresh
fails; it stays in use) past: 3 days for the threat feeds, 7 days for the bot
lists, 30 days for the YARA rules, 45 days for the country database (only
while a country is blocked), 24 hours since the last successful sync for the
dashboard's settings.

## Local alerts

After 15 minutes without the dashboard the agent logs one `WARNING` line to
the journal (`journalctl -u infrafence-agent`), then a reminder every 6
hours at most while it lasts, and on recovery one line with the outage's
length, the bans made locally and the events queued. A 429 ("come back
later") from the dashboard does not count as unreachable.

Two optional keys in the agent's config file
(`/etc/infrafence/config.json`; OPNsense:
`/usr/local/etc/infrafence/config.json`), read when the agent starts:

```json
{
  "offline_alert_after_minutes": 30,
  "offline_alert_command": "/usr/local/sbin/infrafence-offline-alert"
}
```

- `offline_alert_after_minutes`: delay before the warning, 1 to 10080
  (default 15). A value out of range is logged and the default is used.
- `offline_alert_command`: an executable run at the warning, at each
  reminder and on recovery. It is run directly, with no shell and no
  arguments, from `/`, with no input, for at most 30 seconds (then killed
  together with any process it started), one run at a time; its first 512
  bytes of output are logged. It must be an absolute path to a regular file
  that is executable, owned by root and writable by no one else, and every
  directory above it must be owned by root and writable by no one else
  (a shared directory with the sticky bit, like `/tmp`, only if the entry
  under it is owned by root). Symlinks are followed and the target is what
  is checked and run. The check is made at start and again right before
  each run: if it fails the command is not used (or not run) and the reason
  is logged. Its whole environment:

  | Variable | Value |
  |---|---|
  | `INFRAFENCE_EVENT` | `offline`, `offline_reminder` or `online` |
  | `INFRAFENCE_AGENT_ID` | the agent's id |
  | `INFRAFENCE_HOSTNAME` | the server's host name |
  | `INFRAFENCE_OFFLINE_SINCE` | start of the outage (RFC 3339, UTC) |
  | `INFRAFENCE_OFFLINE_SECONDS` | its length so far |
  | `INFRAFENCE_LOCAL_BANS` | bans made locally since it began |
  | `INFRAFENCE_EVENTS_QUEUED` | events waiting to be sent |
  | `INFRAFENCE_EVENTS_DROPPED` | events dropped since it began (queue full) |
  | `PATH` | `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin` |

  The agent token and the dashboard's address are never passed. Example,
  sending a mail with the server's own `mail` command:

  ```sh
  #!/bin/sh
  printf 'InfraFence on %s: %s (%s s, %s local bans)\n' \
    "$INFRAFENCE_HOSTNAME" "$INFRAFENCE_EVENT" "$INFRAFENCE_OFFLINE_SECONDS" "$INFRAFENCE_LOCAL_BANS" |
    mail -s "InfraFence dashboard $INFRAFENCE_EVENT" root
  ```

  Install it with `install -o root -g root -m 0700 alert.sh
  /usr/local/sbin/infrafence-offline-alert` and restart the agent.
