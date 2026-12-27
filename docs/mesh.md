# Peer mesh: bans shared between agents

From agent 1.0.54. Agents on the same network can share bans directly with
each other, with no dashboard in between: an attacker banned on one server is
banned on its peers within seconds, also while the dashboard is unreachable
and on an air-gapped site that never reaches it.

The mesh is **off by default**. While it is off nothing listens and nothing
changes. It is configured in the agent's config file only.

**Standalone (air-gapped) agents** ([airgapped.md](airgapped.md)) use the
mesh the same way: the `mesh` section goes at the top level of
`config.json`, next to `policy`. With no dashboard there is nothing to
report a peer's ban to; it is kept with the agent's own bans, follows the
policy's `mode` and `allowlist`, and nothing is banned before a policy has
applied.

## Licence

The mesh is an **Enterprise** feature. From the agent after 1.0.54 it starts
only with an offline licence installed on that server
(`/etc/infrafence/license.json`, see
[airgapped.md](airgapped.md#offline-licence)), signed with InfraFence's
licence key built into the agent, whose `features` include `mesh` (or
`enterprise`, which grants every feature). This applies to standalone
**and** connected agents alike; a connected agent uses the licence for
nothing else.

```
sudo infrafence-agent license install /media/usb/example-defence.lic
sudo infrafence-agent license show        # "Features: mesh", "Mesh: yes"
sudo systemctl restart infrafence-agent   # the licence is checked when the agent starts
```

- **No licence, a broken or forged one, or one without `mesh`:** the mesh
  does not start (nothing listens), the agent logs why once at the start
  (`[mesh] NOT started: mesh needs an Enterprise licence with the mesh
  feature (...)`), and `mesh status` and `status` show it. `status` counts
  it as a problem only when `mesh.enabled` is true in the config. Everything
  else (detection, bans, the firewall, the dashboard) works as before.
- **Only the signature and the feature decide the start, not the dates.**
  A licence that expires while the mesh runs **never stops it**: bans keep
  being shared and received, because protection never stops for a licence.
  `mesh status` and `status` show a warning (a problem in `status`, exit 1),
  and the journal has one `[mesh] WARNING: mesh licence ... expired on ...`
  line at once and then once a day until a new licence is installed. The
  same holds after a restart with an expired licence: the mesh **starts**,
  with that warning. Renew the licence; the warning goes within an hour of
  installing the new one, with no restart.
- **Expiring within 30 days:** a warning in `mesh status` and on the `Mesh:`
  line of `status` (not a problem), logged once a day.
- **A licence removed, or replaced by one without `mesh`, while the mesh
  runs:** the mesh keeps running (reported as a problem, logged once a day),
  but does not start at the next restart.
- The licence's `servers` count is not enforced by the agent (each server
  checks its own licence, with no network): it is the number of servers the
  licence covers under the contract.

## How it works

- Each agent keeps a TCP connection to every peer listed in its config and
  sends it the bans it makes itself (its own detections: SSH, web, mail,
  database, FTP, port scans...), with the reason and the time left.
- A peer applies a ban it receives through the same ban path as its own bans
  (firewall backend, IPv4 and IPv6, ipset, expiry, monitor mode), after every
  check that protects an address on that server (see [Safety](#safety)). It
  is reported to the dashboard as a ban of that server with the reason
  `mesh:<reason>` (for example `mesh:ssh_bruteforce`) and its expiry, so the
  dashboard tells it apart and does not escalate it.
- A ban received from a peer is **never forwarded** again (one hop): every
  agent must list every other agent it should share with.
- When a ban is lifted in the dashboard on the server that made it (real-time
  connection), that server tells its peers, and they lift the ban they took
  from it. A peer never lifts a ban it made itself or got from elsewhere,
  nor one in force here that ends later than the peer's (made here since,
  by a detection or the dashboard).
  While a peer itself reaches the dashboard, its own copy (`mesh:<reason>`)
  is the dashboard's to lift: once reported, it comes back at the peer's next
  sync until it is lifted there too. The mesh's unban matters for peers that
  cannot reach the dashboard and for copies not reported yet.
- Every 30 seconds each agent sends a hello to its peers, so
  `infrafence-agent mesh status` shows which peers are up.
- A dead peer never blocks anything: bans are queued for it (up to 1024),
  sent when it is back, and dropped once they have expired. A ban a peer
  cannot take yet (its per-minute limit) stays queued and is sent again a
  couple of seconds later.

Not shared: country blocks (`geoblock_*`, they are each server's own policy),
the short bans of shared VPN exits (Cloudflare WARP), the dashboard's manual
bans (the dashboard applies those to the servers you choose) and network
ranges (only single IPv4/IPv6 addresses).

## Security

- **Transport:** plain TCP, one JSON message per line. On each new
  connection the receiver first sends a random 128-bit challenge. Every
  message carries a random 128-bit id, the sender's clock, that challenge and
  an **HMAC-SHA256** over all its fields with the mesh key. A receiver
  accepts a message only when the MAC is right, it carries this connection's
  challenge (so a captured message is worthless on any other connection,
  peer or after a restart), the sender's clock is within **±120 seconds** of
  its own, and the id was not seen before (a sender's retry). Messages are not encrypted: someone who
  can watch the traffic between the servers sees which addresses are banned
  and why, nothing else. Keep the mesh on a private network or a VPN if that
  matters to you.
- **Acknowledgements** are authenticated the same way (HMAC over the
  challenge, the message id and the result), and only answers to messages
  that verified are signed: a forged or relayed answer cannot make a sender
  drop a ban. A ban that gets no valid answer, or that the peer refuses for
  its clock or identity, stays queued and is sent again after the backoff
  until it expires; one the peer refuses for its own reasons (its allow list,
  its limits) is not.
- **Peers only:** a connection is accepted only from the addresses of the
  configured peers (host names are resolved in the background at start and
  every 5 minutes; DNS being down never delays the agent's start); any other
  is closed at once and counted. At most 3 connections from one address (or
  one more than the peers sharing it), 2 per peer + 4 in all; a connection
  that sends no valid message within 10 seconds is closed, and when the
  limit is reached the oldest connection that never sent a valid message
  makes room, so another user on a peer's host cannot lock the agent out. A
  connection that proved the key is never evicted.
- **Per-peer budget:** each peer's messages (all its connections together)
  are limited to twice `max_bans_per_minute` plus 120 a minute, and each peer
  has its own share of the replay cache: a peer holding the key cannot crowd
  the others out.
- **FIPS 140-3:** only HMAC-SHA256 and `crypto/rand` are used, both approved;
  the mesh works the same with `GODEBUG=fips140=on`.
- **Why not TLS:** TLS would need a certificate per server or a certificate
  pinned per mesh to distribute and renew; a single shared key file with an
  authenticated, replay-protected message gives the same authenticity with one
  file to copy and nothing to expire. Every key holder is trusted alike: a
  server holding the key can send bans (and lift the bans it is said to have
  sent) in any peer's name, within the limits and protections below.

## Setup

0. **Install the licence** with the `mesh` feature on every peer (see
   [Licence](#licence)).

1. **Create the key** on one server, as root:

   ```
   sudo infrafence-agent mesh keygen --out /etc/infrafence/mesh.key
   ```

   It writes 32 random bytes (hex) with mode 0600 and prints the key's
   **key id**, a fingerprint that reveals nothing about the key. It never
   replaces an existing file.

2. **Copy the key** to every peer over a secure channel, owned by root with
   mode 0600:

   ```
   scp /etc/infrafence/mesh.key root@web2:/etc/infrafence/mesh.key
   ssh root@web2 'chown root:root /etc/infrafence/mesh.key && chmod 600 /etc/infrafence/mesh.key'
   ```

   The agent refuses to start the mesh if the key file is readable by group
   or others, is not owned by root (or the agent's user), or sits in a
   directory others can write to (symlinks are resolved and the target is
   checked), and logs why. Never put the key in a repository or a ticket.

3. **Open the port** between the peers only. The mesh listens on
   **TCP 27946** by default. The agent never opens it in the host firewall.
   For example, on each peer:

   ```
   # firewalld
   firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=10.0.0.0/24 port port=27946 protocol=tcp accept' && firewall-cmd --reload
   # ufw
   ufw allow from 10.0.0.0/24 to any port 27946 proto tcp
   # iptables
   iptables -I INPUT -p tcp -s 10.0.0.0/24 --dport 27946 -j ACCEPT
   ```

   Do not expose it to the internet: the agent refuses connections from other
   addresses anyway, but there is no reason to offer them a port.

4. **Configure** each agent in `/etc/infrafence/config.json` (keep the other
   keys as they are) and restart it (`systemctl restart infrafence-agent`):

   ```json
   {
     "mesh": {
       "enabled": true,
       "listen": "10.0.0.1:27946",
       "peers": ["10.0.0.2:27946", "10.0.0.3:27946"],
       "key_file": "/etc/infrafence/mesh.key"
     }
   }
   ```

5. **Check** on each server:

   ```
   $ sudo infrafence-agent mesh status
   Mesh: node agent-41 on 10.0.0.1:27946, key id 1c8aeea0eeaa2001; 3 ban(s) from peers in force
     10.0.0.2:27946 (node agent-42, 10.0.0.2): connected; last seen 12s ago, last ack 12s ago
       sent 18 (0 queued, 0 dropped, 0 refused by it); received 9: 3 applied, 6 rejected, 0 duplicates
       last rejected: allowlisted 203.0.113.5
   ```

   Every server must show the **same key id**. `--json` prints the same as
   JSON, and `infrafence-agent status --json` includes it as `mesh`.

### Settings

| Key | Default | Meaning |
|---|---|---|
| `mesh.enabled` | `false` | Turns the mesh on. |
| `mesh.listen` | `:27946` (every address) | TCP address peers connect to. Prefer the private address. |
| `mesh.peers` | (required) | The other agents, `host:port` each (IPv6 as `[addr]:port`), at most 64. No discovery: only these are sent bans and only their addresses may connect. |
| `mesh.key_file` | (required) | The shared key file, root-owned, mode 0600. |
| `mesh.accept` | all | Ban reasons taken from peers, as shell patterns, e.g. `["ssh_*", "wp_bruteforce", "mail_*"]`. `geoblock_*` is never taken. |
| `mesh.max_bans_per_minute` | `60` | Bans taken from each peer per minute (1–6000); more are refused. |
| `mesh.max_bans` | `2000` | Bans from peers in force at once (1–50000); more are refused until some expire. |
| `mesh.max_ttl_minutes` | `1440` | Longest a peer's ban lasts here (1–1440). A ban lasts what the sender has left, never more than this. |

The node id peers see is `agent-<agent id>` (or `host-<hostname>` for an
agent without one). Two servers must not share an agent id.

## Safety

A ban from a peer is **never** applied to:

- private, loopback, link-local, multicast, unspecified and shared
  (100.64.0.0/10) addresses;
- this server's own addresses, the dashboard's, and the peers' (the peers are
  also protected from this server's own detections while the mesh is on);
- the allow list (the dashboard's and the hosting panel's);
- an address with an SSH login in the last 30 days, or any customer login in
  the last 7 days (cPanel, WHM, webmail, DirectAdmin, mail, FTP) that has
  not lost its protection here, whatever the peer's reason (asking never
  counts a strike or ends that protection);
- the servers this host depends on: its DNS resolvers (`resolv.conf`), its
  NTP servers (chrony, ntpd, systemd-timesyncd; host names resolved every 5
  minutes), its default gateways, and the remote ends of the TCP connections
  it opened itself (databases, APIs, mirrors);
- CDN edge addresses (Cloudflare and the others the agent knows), shared VPN
  exits (Cloudflare WARP);
- verified crawlers: the networks crawler companies publish (Meta,
  DuckDuckGo) and addresses this server already verified by forward-confirmed
  reverse DNS (Googlebot, Bingbot...). A Googlebot or Bingbot address this
  server has not seen and verified yet is **not** recognised: it relies on
  the peer that banned it, whose own detection verifies crawlers before it
  bans;
- anything while the server is in **monitor (Learning) mode**, suspended, or
  with protection switched off: the ban is logged, not applied.

Limits: per-peer rate (`max_bans_per_minute`), total bans from peers
(`max_bans`), expiry always bounded (24 hours at most), duplicates dropped by
message id, one hop only. Each message is at most 2 KB; a connection sending
more than 6000 messages a minute or an oversized line is closed.

What the mesh cannot check: an AI tool or crawler recognised only by its
User-Agent (the peer sends an address, not a request). Those are protected on
the server that sees the request, so it never bans them in the first place.

## Troubleshooting

| Symptom (`mesh status`, journal) | Cause and fix |
|---|---|
| `Mesh: NOT running: mesh needs an Enterprise licence with the mesh feature (no licence installed)` | Install the licence (`infrafence-agent license install <file>`) and restart the agent. |
| `Mesh: NOT running: mesh needs an Enterprise licence with the mesh feature: licence L-7 ... does not include it` | The licence has no `mesh` (or `enterprise`) feature: ask InfraFence for one that does. |
| `WARNING: mesh licence L-7: expired on ...: the mesh keeps sharing bans; renew it` | The licence expired; the mesh is still running. Install the renewed licence (no restart needed). |
| `Mesh: NOT running: mesh.key_file: ... has mode 0644` | `chmod 600` the key file, `chown root:root`, restart the agent. |
| `Mesh: NOT running: mesh: listen :27946: address already in use` | Another program uses the port: set `mesh.listen` to another port, and that port in the peers' `peers`. |
| `last error: dial tcp ...: connection refused` / `i/o timeout` | The peer's agent is not running, the mesh is off there, or a firewall in between drops TCP 27946. |
| `refused by the peer: bad_mac` | The two servers have different keys: compare the key ids and copy the same file. |
| `refused by the peer: stale_clock` | The clocks differ by more than 2 minutes: enable NTP (chrony, systemd-timesyncd) on both. |
| `refused by the peer: self` | A server lists its own address in `peers`, or two servers have the same agent id. |
| `N connection(s) refused (not a configured peer)` | Something not in `peers` connects: a peer whose address changed (add it), behind NAT (list the address it connects from), or a scan. |
| `last rejected: allowlisted 203.0.113.5` (or `ssh_login`, `cdn`, `verified_crawler`, `monitor_mode`...) | Working as intended: the peer's ban was refused by a protection on this server. |
| `rate_limited` (sender keeps it and retries), `cap_reached` | A peer sent more than the limits: raise `max_bans_per_minute` / `max_bans` if expected. |
| `answer not authenticated (a different mesh key?)` | The peer's answers do not verify with this key: the keys differ (compare key ids), or something on the network alters the traffic. |
| A ban lifted in the dashboard comes back on a peer | Each server reports its own copy (reason `mesh:<reason>` on the peers), and the dashboard is the authority for each copy it has: lift the copies on the other servers in the dashboard too. They also end on their own at their expiry (24 hours at most). |

`infrafence-agent status` reports a mesh that is configured but not running
(no licence for it included), an expired or no longer valid mesh licence,
and peers neither connected nor heard from for 3 minutes, as problems (exit
status 1). `status --json` / `mesh status --json` carry the licence warning
as `licence_warning` (and `licence_problem: true` when it counts as a
problem).

The mesh keeps no state of its own on disk: after a restart the bans taken
from peers stay in force until they expire (they are part of the saved
protection state), but a peer's later lifting of them is not recognised, and
they no longer count toward `max_bans` (the count starts again from zero,
so for up to 24 hours after a restart the bans from peers in force can reach
twice the limit).

Prefer literal addresses in `mesh.peers`: they are fixed. A host name is
resolved every 5 minutes (at most 16 addresses kept), and the protection of
its addresses follows: an address it no longer resolves to is no longer
protected.
