# DigitalOcean Marketplace listing: InfraFence

Copy for the Vendor Portal form. Field limits are shown only inside the portal: shorten there
if a field is capped. Write "DigitalOcean" exactly so, never "DO" or "Digital Ocean".

## App name

InfraFence

## Summary (one line)

Stop attacks on your Droplet as they happen, then fix what let them in. Managed from one dashboard.

## Categories

Security; Monitoring

## Keywords

server security, firewall, brute force, fail2ban alternative, CSF alternative, WAF, bot blocking,
malware scanner, intrusion detection, hardening, CVE, Ubuntu security

## Description

InfraFence turns a new Droplet into a protected one in a minute: connect it to your dashboard at
the first login and a lightweight agent blocks attacks as they happen, inbound and outbound, then
hardens, patches and checks the result, and undoes any fix that breaks something. Everything is
managed from one web dashboard.

- **Brute force and bots stopped:** SSH and web logins, scanners, fake crawlers and AI scrapers,
  with search engines verified so your sites stay in search results.
- **Web application firewall:** common web attacks blocked before they reach your app (turn it
  on in the dashboard: web server changes are off until you choose them).
- **Malware and file integrity:** scheduled scans of your web roots and alerts on changed files.
- **Outbound threats:** connections to known-bad addresses and suspicious DNS lookups, tied to the
  process that made them.
- **Hardening and vulnerabilities:** about 40 hardening checks with one-click fixes for the safe
  ones, and the known vulnerabilities of your packages ranked by real risk.
- **A shared reputation network:** attackers seen by other InfraFence servers are reported, and
  blocked before they reach yours once you turn on threat-list blocking.
- **AutoMode (optional):** AI that acts only within fixed limits, from a fixed catalogue of
  actions; it never runs commands of its own and never blocks your own addresses or SSH logins.
- **Safe on production:** a read-only preflight check runs before anything changes, defaults are
  conservative, and uninstalling removes everything the agent added.

Start with a free 14-day trial of every feature, no card needed. After the trial, Starter stays
free for one server; paid plans start at $8.90 per server per month.

InfraFence is built and supported by ComCart S.r.l. DigitalOcean does not build or support this
software.

## Getting started (after creating the Droplet)

1. Create a free InfraFence account at https://infrafence.com/auth (14-day trial, no card).
2. In the dashboard open **Servers > Add server** and copy the install token.
3. Log in to your Droplet as root: `ssh root@your_droplet_ip`
4. At the first login the Droplet asks for the token: paste it. InfraFence downloads the current
   release, checks its checksum and signature, runs a read-only preflight check and starts
   protecting the Droplet. You can also run it later with `infrafence-setup`. A token is valid for one hour and
   for one server.
5. Your Droplet appears in the dashboard within a minute.

To connect the Droplet without logging in, put this in the Droplet's **User data** when you
create it:

```
#!/bin/bash
infrafence-setup --token YOUR_INSTALL_TOKEN
```

Create a new token for each Droplet, within the hour before you create it.

The firewall (ufw) allows SSH only. Open what your Droplet serves, for example
`ufw allow 80,443/tcp`. InfraFence works alongside ufw.

## Software included

| Name | Version | Licence | Website |
|---|---|---|---|
| InfraFence Agent | latest release, installed at setup | BSL 1.1 (https://github.com/infrafence/infrafence-agent/blob/main/LICENSE) | https://infrafence.com |
| Ubuntu | 24.04 LTS | Various open source | https://ubuntu.com |
| ufw | Ubuntu 24.04 package | GPL-3.0 | https://launchpad.net/ufw |
| ipset | Ubuntu 24.04 package | GPL-2.0 | https://ipset.netfilter.org |

Release notes: https://github.com/infrafence/infrafence-agent/blob/main/CHANGELOG.md

## Support

- Website: https://infrafence.com
- Documentation: https://infrafence.com/docs
- Email: support@infrafence.com
- Contact: https://infrafence.com/contact
- Issues: https://github.com/infrafence/infrafence-agent/issues

## Media

- Logo: `assets/infrafence-icon-512.png` (512x512, transparent) and `assets/infrafence-logo.png`
- Screenshots (`assets/screenshots/`, 2880x1800, from a demo organization: made-up servers and
  documentation addresses, no customer data), with their captions:
  1. `1-overview-attack-map.png`: Every server, the attacks of the last 24 hours and where they came from.
  2. `2-server-detections.png`: One server's detections by category, hour by hour.
  3. `3-server-security-score.png`: A security score for each server, with the fixes that raise it most.
  4. `4-servers-and-bans.png`: All servers and every banned address in one place.
