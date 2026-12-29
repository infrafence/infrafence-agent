#!/usr/bin/env bash
# DigitalOcean's own image validator (marketplace-partners, Apache-2.0, v1.8.1), pinned to a
# commit and checked against its sha256 before it runs as root. A FAIL stops the build.
# To move to a newer version: update COMMIT and SHA256 together after reading the diff.
set -euo pipefail
COMMIT="735b351eb3aa244b610287ef17d9e70b002f83a1"
SHA256="91ff2b1880439c97ccdc49554c5ed8901b89ef250c8ac5fffe52811c68abac49"
curl -fsSL "https://raw.githubusercontent.com/digitalocean/marketplace-partners/${COMMIT}/scripts/99-img-check.sh" \
  -o /tmp/99-img-check.sh
echo "${SHA256}  /tmp/99-img-check.sh" | sha256sum -c --quiet
bash /tmp/99-img-check.sh
rm -f /tmp/99-img-check.sh
