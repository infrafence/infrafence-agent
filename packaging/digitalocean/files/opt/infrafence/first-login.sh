#!/usr/bin/env bash
# Runs once, at root's first login on a new InfraFence Droplet: offers to connect it to the
# dashboard, then restores root's normal .bashrc so it never runs again.
cp -f /etc/skel/.bashrc /root/.bashrc

# A setup given as user data may still be running: let cloud-init finish first.
cloud-init status --wait >/dev/null 2>&1 || true

cat <<'TEXT'

  ___        __           _____
 |_ _|_ __  / _|_ __ __ _|  ___|__ _ __   ___ ___
  | || '_ \| |_| '__/ _` | |_ / _ \ '_ \ / __/ _ \
  | || | | |  _| | | (_| |  _|  __/ | | | (_|  __/
 |___|_| |_|_| |_|  \__,_|_|  \___|_| |_|\___\___|

 Welcome to your InfraFence Droplet.
 One step left: connect it to your dashboard. You can also do it later with: infrafence-setup

TEXT

/usr/local/bin/infrafence-setup || true
