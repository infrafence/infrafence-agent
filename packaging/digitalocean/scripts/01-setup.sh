#!/usr/bin/env bash
# Image setup: OS updates, the few packages InfraFence's installer uses, ufw allowing SSH only,
# and no DigitalOcean droplet agent (the image check refuses /opt/digitalocean).
set -euo pipefail

apt-get -qq update
apt-get -qq -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" full-upgrade
# shellcheck disable=SC2086 # a space-separated package list
apt-get -qq -y install $APT_PACKAGES

ufw default deny incoming
ufw default allow outgoing
ufw limit OpenSSH
ufw --force enable

apt-get -qq -y purge droplet-agent || true
rm -rf /opt/digitalocean

chmod 755 /usr/local/bin/infrafence-setup /opt/infrafence/first-login.sh \
  /var/lib/cloud/scripts/per-instance/01-infrafence-first-login /etc/update-motd.d/99-infrafence
