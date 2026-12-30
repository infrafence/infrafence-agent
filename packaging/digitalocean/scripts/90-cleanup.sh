#!/usr/bin/env bash
# Cleanup before the snapshot, following DigitalOcean's marketplace-partners 90-cleanup.sh:
# updates, temp files, history, logs, cloud-init state, SSH keys, then zero the free space.
set -o errexit

if [[ ! -d /tmp ]]; then
  mkdir /tmp
fi
chmod 1777 /tmp

export DEBIAN_FRONTEND=noninteractive
apt-get -y update
apt-get -o Dpkg::Options::="--force-confold" upgrade -q -y
apt-get -y autoremove
apt-get -y autoclean

rm -rf /tmp/* /var/tmp/*
history -c
cat /dev/null > /root/.bash_history
unset HISTFILE
# Every log, not only the last day's: the image check warns about any log with content.
find /var/log -type f -exec truncate -s 0 {} +
rm -rf /var/log/*.gz /var/log/*.[0-9] /var/log/*-????????
rm -rf /var/lib/cloud/instances/*
# Empty, not missing: systemd gives each Droplet its own at first boot.
truncate -s 0 /etc/machine-id
rm -f /root/.ssh/authorized_keys /etc/ssh/*key*
touch /etc/ssh/revoked_keys
chmod 600 /etc/ssh/revoked_keys

# Zero the free space so the snapshot compresses well (takes a few minutes).
dd if=/dev/zero of=/zerofile bs=4096 || rm /zerofile
rm -f /zerofile
sync
