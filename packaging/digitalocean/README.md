# InfraFence 1-Click Droplet (DigitalOcean Marketplace)

The image a new Droplet starts from: Ubuntu 24.04 LTS, updated, ufw allowing SSH only, and the
InfraFence setup waiting at root's first login. The agent itself is downloaded at setup by the
official installer (checksum and signature checked), so a Droplet always gets the current release.

## What the image contains

| Path | What it does |
|---|---|
| `/usr/local/bin/infrafence-setup` | Asks for the install token (or takes `--token`) and runs the official installer |
| `/var/lib/cloud/scripts/per-instance/01-infrafence-first-login` | First boot: arranges for the setup to run at root's first login |
| `/opt/infrafence/first-login.sh` | Welcome text and setup, once; then restores root's `.bashrc` |
| `/etc/update-motd.d/99-infrafence` | Login message: connected or not, links to docs and support |

No token, key or password is in the image. User data `infrafence-setup --token <TOKEN>` connects
a Droplet at creation, without logging in. An install token is valid for one hour and for one
server: create a new one for each Droplet. A failed user-data setup is logged in
`/var/log/cloud-init-output.log`, and the first login then asks for a token again.

## Build

Needs Packer 1.8.7 or later and a personal access token of the team used for the Vendor Portal.

```
cd packaging/digitalocean
export DIGITALOCEAN_TOKEN=...   # never commit it
packer init config.pkr.hcl
packer build marketplace-image.pkr.hcl
```

Packer starts a $6 Droplet in fra1, installs the updates and packages, applies the files above,
runs the cleanup (`scripts/90-cleanup.sh`, after DigitalOcean's) and DigitalOcean's own image
check (`scripts/99-img-check.sh`, pinned to a commit and sha256; a FAIL stops the build), then saves the
snapshot `infrafence-24-04-snapshot-<YYYYMMDDhhmm>` and deletes the build Droplet.

## Submit

1. Vendor Portal (https://cloud.digitalocean.com/vendorportal): new Droplet 1-Click App, pick the
   snapshot, fill in the listing from `LISTING.md`, upload the logo from `assets/`.
2. Updates later: build a new snapshot, then in the portal (or with the vendor API) set the new
   image, version and reason for update. An app pending or in review cannot be updated.

## Test before submitting

Create a Droplet from the snapshot, then check:

- `ssh root@<ip>` shows the welcome text and asks for a token; Enter skips, and the next login
  shows the normal prompt with the MOTD saying "not connected yet".
- `infrafence-setup` with a real token installs the agent; the Droplet appears in the dashboard;
  the MOTD then says it is protected.
- A Droplet created with the user data above is connected without logging in.
- `ufw status` shows OpenSSH limited, everything else denied.
