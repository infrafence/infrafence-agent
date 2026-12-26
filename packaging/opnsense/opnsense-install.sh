#!/bin/sh
# Adds the InfraFence package repository to an OPNsense firewall and
# installs the plugin. After this, os-infrafence also shows (and updates)
# in System › Firmware › Plugins. Run as root on the firewall:
#   fetch -o - https://pkg.infrafence.com/opnsense-install.sh | sh
# (published at the edge launch: see deploy/README.md)
#
# Air-gapped firewall (docs/airgapped.md), no dashboard and no network:
#   sh opnsense-install.sh --standalone --repo /media/usb/infrafence [--policy /media/usb/policy.json]
# --repo is a copy of https://pkg.infrafence.com (keys/infrafence-repo.pub
# and opnsense/<ABI>/latest/...): pkg checks the repository's signature
# against the key pinned below, as for a download. Without --policy the
# agent starts in monitor mode (Learning: detects, blocks nothing).
set -eu
REPO_URL=${INFRAFENCE_PKG_URL:-https://pkg.infrafence.com}
# SHA-256 of infrafence-repo.pub, pinned in this script (deploy/pkg-keygen.sh
# sets it at launch): the key is not trusted just because the server sent it.
KEY_SHA256="d90feb180c938e436d709d6523ffbc85874bd5dfff73118066b5c592881e36b3"
CONFIG=/usr/local/etc/infrafence/config.json
AGENT=/usr/local/sbin/infrafence-agent

die() { echo "$*" >&2; exit 1; }
usage() { die "usage: $0 [--standalone [--repo DIR] [--policy FILE]]"; }

STANDALONE=false LOCAL_REPO='' POLICY=''
while [ $# -gt 0 ]; do
	case $1 in
	--standalone) STANDALONE=true ;;
	--repo) [ $# -ge 2 ] || usage; LOCAL_REPO=$2; shift ;;
	--policy) [ $# -ge 2 ] || usage; POLICY=$2; shift ;;
	*) usage ;;
	esac
	shift
done
if [ "$STANDALONE" != true ] && { [ -n "$LOCAL_REPO" ] || [ -n "$POLICY" ]; }; then
	die "--repo and --policy are for --standalone (a connected firewall takes its settings from the dashboard)."
fi

[ -f /usr/local/opnsense/version/core ] || die "This is not an OPNsense firewall."
case $KEY_SHA256 in *[!0-9a-f]*|"") die "This script has no repository key fingerprint yet." ;; esac
if [ "$STANDALONE" = true ]; then
	if [ -n "$POLICY" ] && [ ! -f "$POLICY" ]; then die "Policy file not found: $POLICY"; fi
	# Never replace a dashboard registration.
	if [ -s "$CONFIG" ] && ! grep -Eq '"standalone"[[:space:]]*:[[:space:]]*true' "$CONFIG"; then
		die "$CONFIG registers this firewall with a dashboard: not switched to standalone. Remove it first to switch."
	fi
fi

install -d -m 0755 /usr/local/etc/pkg/repos /usr/local/etc/pkg/keys
tmp=$(mktemp)
if [ -n "$LOCAL_REPO" ]; then
	LOCAL_REPO=$(realpath "$LOCAL_REPO") || { rm -f "$tmp"; die "Repository directory not found."; }
	if [ ! -f "$LOCAL_REPO/keys/infrafence-repo.pub" ] || [ ! -d "$LOCAL_REPO/opnsense" ]; then
		rm -f "$tmp"
		die "$LOCAL_REPO is not a copy of the InfraFence repository (keys/infrafence-repo.pub, opnsense/)."
	fi
	cp "$LOCAL_REPO/keys/infrafence-repo.pub" "$tmp"
	URL="file://$LOCAL_REPO/opnsense/\${ABI}/latest"
else
	case $REPO_URL in https://*) ;; *) rm -f "$tmp"; die "The repository URL must be https://" ;; esac
	fetch -q -o "$tmp" "$REPO_URL/keys/infrafence-repo.pub"
	URL="$REPO_URL/opnsense/\${ABI}/latest"
fi
if [ "$(sha256 -q "$tmp")" != "$KEY_SHA256" ]; then
	rm -f "$tmp"
	die "The repository key does not match the fingerprint in this script: not installed."
fi
mv "$tmp" /usr/local/etc/pkg/keys/infrafence.pub
chmod 0644 /usr/local/etc/pkg/keys/infrafence.pub
cat > /usr/local/etc/pkg/repos/InfraFence.conf <<CONF
InfraFence: {
  url: "$URL",
  signature_type: "pubkey",
  pubkey: "/usr/local/etc/pkg/keys/infrafence.pub",
  mirror_type: "none",
  enabled: yes
}
CONF
pkg update -r InfraFence
pkg install -y -r InfraFence os-infrafence

if [ "$STANDALONE" != true ]; then
	echo "Done: open Services › InfraFence in the GUI and paste the install token."
	exit 0
fi

# Standalone config: no dashboard, no registration. An existing one is kept.
if [ -s "$CONFIG" ]; then
	[ -z "$POLICY" ] || echo "Existing standalone config kept: --policy not applied (edit the \"policy\" of $CONFIG)." >&2
	echo "Existing standalone config kept at $CONFIG"
else
	if [ -n "$POLICY" ]; then
		"$AGENT" policy check "$POLICY" || die "The policy in $POLICY was refused (above): nothing was configured."
		policy=$(cat "$POLICY")
	else
		policy='{"mode": "monitor"}'
	fi
	install -d -m 0750 /usr/local/etc/infrafence
	tmp=$(mktemp /usr/local/etc/infrafence/.config.XXXXXX)
	chmod 0600 "$tmp"
	printf '{\n  "standalone": true,\n  "policy": %s\n}\n' "$policy" > "$tmp"
	if ! INFRAFENCE_CONFIG="$tmp" "$AGENT" policy check > /dev/null; then
		rm -f "$tmp"
		die "The standalone config could not be written correctly: nothing was configured."
	fi
	mv "$tmp" "$CONFIG"
	echo "Standalone config written to $CONFIG"
fi
echo "Done: open Services › InfraFence in the GUI, tick Enable and Save to start the agent (no token: it runs standalone)."
if [ -z "$POLICY" ]; then
	echo "Monitor mode (Learning): it detects and logs, blocks nothing. Set \"mode\": \"protect\" in the \"policy\" of $CONFIG."
fi
