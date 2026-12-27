# Edge package publishing (pkg.infrafence.com)

The router agent (OpenWrt, GL.iNet) and the OPNsense plugin are installed from signed package repositories on `https://pkg.infrafence.com`, our production server: Traefik (the Coolify proxy) terminates TLS with Let's Encrypt and forwards to the container `infrafence-pkg` (`nginx:1.27-alpine`, read-only), which serves `/srv/infrafence-pkg` from a read-only bind mount. The release workflow builds and signs the packages and sends them there over SSH.

**Off until each launch, one switch per product.** The four `edge-*` jobs in `.github/workflows/release.yml` run only on plain `vX.Y.Z` tags and only for the products turned on by two repository variables:

| Variable | Turns on | Needs |
|---|---|---|
| `PUBLISH_OPNSENSE=true` | `edge-opnsense` (the OPNsense pkg repository) | `OPNSENSE_REPO_KEY`, `packaging/opnsense/infrafence-repo.pub`, `KEY_SHA256` pinned in `opnsense-install.sh` |
| `PUBLISH_ROUTERS=true` | `edge-openwrt` (the OpenWrt / GL.iNet feed) | `OPENWRT_USIGN_KEY`, `OPENWRT_APK_KEY`, `packaging/openwrt/keys/`, `USIGN_FP` and `APK_KEY_SHA256` pinned in `router-install.sh` |
| either | `edge-site` after the product jobs succeeded, `edge-assets` after `edge-site` | `PKG_DEPLOY_*`, `COSIGN_*` |

`edge-site` and `edge-assets` carry only the products that are on: with `PUBLISH_OPNSENSE=true` and `PUBLISH_ROUTERS` unset there is no router feed, key, installer or section on `pkg.infrafence.com` and no `router-install.sh` on the release, and no router secret or file is read, so none can make the release fail. `edge-site` waits for `edge-opnsense` / `edge-openwrt` and takes the products from the jobs that succeeded (not from the variables again): if a product job fails, the site is not updated, so the installers never point at a repository that was not published. `edge-assets` waits for `edge-site`, so an installer whose key pin `pkg-site.sh` refused is never signed and attached to the release. With neither variable set, a release is exactly what it was before.

`EDGE_PUBLISH`, the single switch of the first version, is no longer read: it was never set, and keeping it as "both" would have been a way to publish the routers by mistake. Delete it if it ever appears among the variables.

## What is served

```
https://pkg.infrafence.com/
  index.html                          keys, fingerprints, the one-liners (of the products that are on)
  keys/infrafence-repo.pub            OPNsense pkg repository key (RSA 4096)          PUBLISH_OPNSENSE
  opnsense-install.sh                 OPNsense installer                              PUBLISH_OPNSENSE
  opnsense/FreeBSD:{14,15}:{amd64,aarch64}/latest/   pkg repository: meta.conf, packagesite.pkg, data.pkg, All/*.pkg
  keys/usign.pub                      OpenWrt opkg feed key (usign, Ed25519)          PUBLISH_ROUTERS
  keys/apk.pem                        OpenWrt apk feed key (EC P-256)                 PUBLISH_ROUTERS
  router-install.sh                   OpenWrt / GL.iNet installer                     PUBLISH_ROUTERS
  openwrt/keys/{usign.pub,apk.pem}
  openwrt/24.10/<arch>/               opkg feed: Packages, Packages.gz, Packages.sig, *.ipk
  openwrt/25.12/<arch>/               apk v3 feed: packages.adb, *.apk
```

The "channel" of the OpenWrt feed is the package manager generation: `24.10` serves every opkg release (21.02 to 24.10, GL.iNet 4.x), `25.12` the apk releases. pkg(8) names the 64-bit ARM ABI `aarch64` (`FreeBSD:14:aarch64`), not `arm64`.

## The release jobs

| Job | Runs when | Does | Publishes |
|---|---|---|---|
| `edge-opnsense` | `PUBLISH_OPNSENSE` | FreeBSD binaries, `packaging/opnsense/build-pkgs.sh` and `make-repo.sh` in a FreeBSD 14.3 VM | product `opnsense` |
| `edge-openwrt` | `PUBLISH_ROUTERS` | `packaging/openwrt/build-binaries.sh`, `build-packages.sh` with the release keys (checked against the committed public keys first) | product `openwrt` |
| `edge-site` | either, after the product jobs, with the products whose job succeeded | `PKG_PRODUCTS=<products on> deploy/pkg-site.sh`: index page, public keys, installers of those products only; refuses an installer whose key pin is not set or is not the key's | product `site` |
| `edge-assets` | after `edge-site` | `opnsense-install.sh` and/or `router-install.sh` (only the products published) with `.sha256` and cosign `.sig`, attached to the GitHub release | - |

Each product goes up as one tarball: `deploy/pkg-upload.sh` packs `<product>/` and pipes it to `ssh <user>@<host> "infrafence-deploy pkg-publish <product> <version>"`, with the server's host key pinned (`StrictHostKeyChecking=yes`). `edge-opnsense` also checks that `packaging/opnsense/infrafence-repo.pub` is committed (`deploy/pkg-keygen.sh`) and fails with a clear error until then.

## Secrets and variables

Repository **variables** (Settings → Secrets and variables → Actions → Variables):

| Variable | Value |
|---|---|
| `PUBLISH_OPNSENSE` | `true` to publish the OPNsense repository (and the site and release installers for it). A repository variable, not an environment one: the jobs' `if:` is evaluated before the environment applies. |
| `PUBLISH_ROUTERS` | `true` to publish the OpenWrt / GL.iNet feed. Leave it unset until the router launch. |
| `PKG_DEPLOY_HOST` | the server's SSH address (`pkg.infrafence.com` or its IP) |
| `PKG_DEPLOY_USER` | `pkgpub` |
| `PKG_DEPLOY_KNOWN_HOSTS` | the server's host key line, `pkg.infrafence.com ssh-ed25519 AAAA...` (public, checked against the server's own `/etc/ssh/ssh_host_ed25519_key.pub`) |

**Secrets** of the environment `release` (Settings → Environments → release). Add required reviewers and allow only `v*` tags (deployment branches and tags): otherwise anyone who can push a branch could run a modified workflow with these secrets.

| Secret | Needed for | What | Created by |
|---|---|---|---|
| `OPNSENSE_REPO_KEY` | OPNsense | RSA 4096 private key (PEM), signs the pkg repository | `deploy/pkg-keygen.sh` (`opnsense-repo.key`) |
| `PKG_DEPLOY_SSH_KEY` | both | private SSH key of `pkgpub` on the server (ed25519, no passphrase) | `ssh-keygen -t ed25519 -N '' -C github-actions-pkg-publish -f pkg_deploy` |
| `OPENWRT_USIGN_KEY` | routers only | usign secret key, signs the opkg `Packages` | `deploy/pkg-keygen.sh` (`openwrt-usign.sec`) |
| `OPENWRT_APK_KEY` | routers only | EC P-256 private key (PEM), signs the `.apk` and `packages.adb` | `deploy/pkg-keygen.sh` (`openwrt-apk.sec`) |

`edge-assets` uses the existing repository secrets `COSIGN_PRIVATE_KEY` and `COSIGN_PASSWORD`.

## Keys

`deploy/pkg-keygen.sh OUTDIR` (OUTDIR outside the repository, new) creates the key pairs once; `PRODUCTS=opnsense deploy/pkg-keygen.sh OUTDIR` creates only the OPNsense one and leaves `packaging/openwrt/` and `router-install.sh` alone (`PRODUCTS=openwrt` later, at the router launch):
- writes the private keys to OUTDIR only (0600) and prints the `gh secret set ... < file` commands; nothing secret is printed;
- copies the public keys to `packaging/openwrt/keys/usign.pub`, `packaging/openwrt/keys/apk.pem` and `packaging/opnsense/infrafence-repo.pub`;
- pins them in the installers: `USIGN_FP` and `APK_KEY_SHA256` in `router-install.sh`, `KEY_SHA256` in `opnsense-install.sh`.

Commit the public keys and the pins in the launch pull request, store the secrets, copy the public files to the server's `/etc/infrafence/pkg-keys/`, then delete OUTDIR (an offline backup is optional: losing a key means a rotation, not an outage). The installers refuse the default feed until the pins are set; `router-install.sh --feed URL` (tests, mirrors) trusts the key that feed serves.

Rotation: ship the new public key next to the old one first (`infrafence-keyring`, the server's pinned keys, the installers' pins), then switch the secret.

## Server side: `pkg-publish.sh`

`deploy/pkg-publish.sh` is the `pkg-publish` subcommand of the forced command `/usr/local/bin/infrafence-deploy`. On every upload it:
1. reads the upload within 15 minutes before taking the lock, and caps it (300 MiB), its unpacked size (1 GiB, decompressed once) and the entries (20000);
2. checks the tar listing before writing anything: no absolute path, no `..` or `.` component, no backslash or control character, only regular files and directories (no symlink, hard link, device or FIFO), and only the paths and file names the product may contain;
3. extracts into a staging directory and checks it again on disk;
4. checks the content against what is pinned on the server (`/etc/infrafence/pkg-keys/`):
   - OpenWrt: `Packages.sig` verified with OpenSSL (Ed25519) against the pinned usign key, `Packages.gz` equal to `Packages`, every listed `.ipk` present with the size and SHA-256 the signed index gives, the version matching, `packages.adb` and `.apk` present, the shipped public keys equal to the pinned ones;
   - OPNsense: `meta.conf`, `packagesite`, `os-infrafence` and `infrafence-agent-<version>.pkg` in every ABI (the repository signature is checked by pkg(8) on the firewalls, against the key pinned by `opnsense-install.sh`; apk checks `packages.adb` the same way);
   - site: the keys equal to the pinned ones, and `index.html` and the installers equal to the SHA-256 sums in `site.sha256`. The installers run as root on customer devices and carry the key pins, so the CI deploy key alone cannot change them: when an installer changes, the reviewed sums (printed by `deploy/pkg-site.sh`, `build/pkgroot/site.sha256` in the job log) are copied to the server by hand;
5. refuses a release older than the published one (old signed releases are public and could be replayed; `PKG_ALLOW_DOWNGRADE=1` to allow) and one that drops a channel, architecture or ABI the current one has (`PKG_ALLOW_REMOVAL=1`);
6. links the current release's package files into the new one (not into its indexes), so a router or firewall that read the old index a moment ago still finds them;
7. switches `www/<product>` to the new release with an atomic `rename(2)` of a symlink, keeps the last 3 releases and removes older ones.

```
/srv/infrafence-pkg-releases/<product>/<UTC stamp>-<version>/<product>/...   releases (last 3), not served
/srv/infrafence-pkg-releases/{.lock,.work.*,<product>/.staging-*}           publish in progress
/srv/infrafence-pkg/<product> -> /srv/infrafence-pkg-releases/<product>/<id>/<product>
/srv/infrafence-pkg/{index.html,keys,router-install.sh,opnsense-install.sh} -> site/...
```

The web root (`PKG_WWW`, the container's `/usr/share/nginx/html`) only holds symlinks, replaced with `rename(2)`: nginx follows them on every request, so a new release or a rollback is served on the next request without restarting or reloading the container, and a request never sees a half-written release (`deploy/test/pkg-serve-test.sh` checks this against a read-only `nginx:1.27-alpine`).

Because the links point outside the web root, the container must see the releases directory **at the same path**: one more read-only bind mount, `/srv/infrafence-pkg-releases:/srv/infrafence-pkg-releases:ro`. Without it every product URL is a 404 (also checked by the test). If the container cannot get a second mount, set `PKG_RELEASES=/srv/infrafence-pkg/.releases`: the links become relative, the one existing mount is enough, and the dotfile rule keeps `/.releases/` unreachable (also tested).

By hand on the server, as `pkgpub`:

```
/usr/local/lib/infrafence/pkg-publish.sh status
/usr/local/lib/infrafence/pkg-publish.sh rollback openwrt     # back to the previous release
```

Needs bash, GNU tar, gzip, coreutils, `flock` and OpenSSL 3 (Debian/Ubuntu have them). Settings by environment: `PKG_WWW` (`/srv/infrafence-pkg`), `PKG_RELEASES` (`/srv/infrafence-pkg-releases`), `PKG_KEYS_DIR` (`/etc/infrafence/pkg-keys`), `PKG_MAX_BYTES`, `PKG_MAX_UNPACKED`, `PKG_MAX_ENTRIES`, `PKG_KEEP`, `PKG_READ_TIMEOUT`.

The CI key must only reach this command: in `~pkgpub/.ssh/authorized_keys`, `restrict,command="/usr/local/bin/infrafence-deploy" ssh-ed25519 AAAA... github-actions-pkg-publish` (or `command="/usr/local/lib/infrafence/pkg-publish.sh"`, which reads `SSH_ORIGINAL_COMMAND` itself and accepts only `[infrafence-deploy] pkg-publish <product> <version>`). Without `command=` the key is a shell.

`nginx-pkg-additions.conf` holds the rules to add to the container's `/srv/infrafence-pkg-conf/default.conf`, **after** its dotfile rule: GET/HEAD only; `application/octet-stream` for indexes and packages (nginx's `mime.types` would send `.apk` as an Android package); `text/plain` for installers and keys; indexes, signatures, installers and keys `no-cache`; packages cached a day. TLS, certificates and HSTS stay with Traefik.

## OPNsense launch (routers stay off), step by step

What has to exist before the first tag with `PUBLISH_OPNSENSE=true`. Nothing here needs a router key, secret or file.

**Repository (the launch pull request).**
1. `PRODUCTS=opnsense deploy/pkg-keygen.sh ~/infrafence-keys-opnsense` (outside the repository). It writes `packaging/opnsense/infrafence-repo.pub` and sets `KEY_SHA256` in `packaging/opnsense/opnsense-install.sh`; commit both. `edge-opnsense` fails until the public key is committed, `edge-site` until the pin is set and is the key's.
2. The site sums for the server: on the launch commit, `PKG_PRODUCTS=opnsense deploy/pkg-site.sh /tmp/site-opn X.Y.Z` prints `index.html` and `opnsense-install.sh` with their SHA-256 (`/tmp/site-opn/site.sha256`). The page does not depend on the version, so these are the sums the release will send.

**GitHub** (Settings of `infrafence/infrafence-agent`).
3. Create the environment `release` before the tag (a job that names a missing environment creates it without protection): required reviewers, deployment branches and tags limited to `v*` tags.
4. Environment secrets: `OPNSENSE_REPO_KEY` (from step 1, `gh secret set OPNSENSE_REPO_KEY --env release ... < .../opnsense-repo.key`), `PKG_DEPLOY_SSH_KEY` (step 9). Not needed: `OPENWRT_USIGN_KEY`, `OPENWRT_APK_KEY`.
5. Repository variables: `PKG_DEPLOY_HOST` (the server's IP or name, as in the known-hosts line), `PKG_DEPLOY_USER=pkgpub`, `PKG_DEPLOY_KNOWN_HOSTS`, and last, when everything else is done, `PUBLISH_OPNSENSE=true`. Leave `PUBLISH_ROUTERS` unset. `COSIGN_PRIVATE_KEY` and `COSIGN_PASSWORD` already exist.

**Server** (as an administrator with sudo; Traefik and the `infrafence-pkg` container are already live).
6. Packages: bash, GNU tar, gzip, coreutils, util-linux (`flock`), OpenSSL 3.
7. The publisher: `install -o root -g root -m 0755 deploy/pkg-publish.sh /usr/local/lib/infrafence/pkg-publish.sh`, and the forced command `/usr/local/bin/infrafence-deploy` (root, 0755), a wrapper that fixes the settings and passes `SSH_ORIGINAL_COMMAND` on:
   ```sh
   #!/bin/sh
   # only "infrafence-deploy pkg-publish <product> <version>" (checked by pkg-publish.sh)
   export PKG_WWW=/srv/infrafence-pkg PKG_RELEASES=/srv/infrafence-pkg/.releases PKG_KEYS_DIR=/etc/infrafence/pkg-keys
   exec /usr/local/lib/infrafence/pkg-publish.sh
   ```
   `PKG_RELEASES` inside the web root needs no change to the container (the dotfile rule hides `/.releases/`); with the default `/srv/infrafence-pkg-releases`, add that directory as a second read-only bind mount at the same path and recreate the container.
8. The user: `useradd --system --create-home --shell /bin/bash pkgpub` (a shell is needed to run the forced command; the key below can only run that), `/srv/infrafence-pkg` (and `.releases` in it) owned by `pkgpub`, mode 0755. Move away anything already in `/srv/infrafence-pkg` that the site will publish (a placeholder `index.html`): a regular file there is not replaced, it is reported and the published one is not served.
9. The deploy key: `ssh-keygen -t ed25519 -N '' -C github-actions-pkg-publish -f pkg_deploy` (on the operator's machine), the public half in `~pkgpub/.ssh/authorized_keys` as `restrict,command="/usr/local/bin/infrafence-deploy" ssh-ed25519 AAAA... github-actions-pkg-publish` (`.ssh` 0700, the file 0600, owned by `pkgpub`); the private half is the secret `PKG_DEPLOY_SSH_KEY`, then delete it locally. If `sshd_config` has `AllowUsers`/`AllowGroups`, add `pkgpub`. SSH must be reachable from GitHub's runners (their addresses change; an allow list of addresses or countries, or the InfraFence agent on this host banning failed logins, would stop the upload).
10. The known-hosts line: `ssh-keyscan -t ed25519 <PKG_DEPLOY_HOST>`, compared with `/etc/ssh/ssh_host_ed25519_key.pub` on the server, into `PKG_DEPLOY_KNOWN_HOSTS`.
11. Pinned keys and sums, root-owned, 0755 directory and 0644 files: `/etc/infrafence/pkg-keys/infrafence-repo.pub` (step 1) and `/etc/infrafence/pkg-keys/site.sha256` (step 2, both lines). Without `site.sha256` the site upload is refused.
12. nginx: add `nginx-pkg-additions.conf` to `/srv/infrafence-pkg-conf/default.conf` after its dotfile rule (check that one exists: `location ~ /\.` denying), then `docker exec infrafence-pkg nginx -t && docker exec infrafence-pkg nginx -s reload`.
13. Check as `pkgpub`, from the operator's machine with the deploy key: `ssh -i pkg_deploy pkgpub@HOST "infrafence-deploy pkg-publish site 0.0.0" </dev/null` must fail with `empty upload` (the command is reached and nothing else is), and `ssh -i pkg_deploy pkgpub@HOST id` must fail with `only 'pkg-publish <product> <version>' is allowed`.

**Release.** Tag as usual. `edge-opnsense` and `edge-site` wait for the `release` environment's approval; then `https://pkg.infrafence.com/opnsense-install.sh`, `/keys/infrafence-repo.pub` and `/opnsense/FreeBSD:14:amd64/latest/meta.conf` answer 200, `/router-install.sh` and `/openwrt/` 404, and the release carries `opnsense-install.sh{,.sha256,.sig}` and the OPNsense packages `infrafence-agent-X.Y.Z-freebsd-{amd64,arm64}.pkg` and `os-infrafence-<version>.pkg`, each with `.sha256` and `.sig` (for offline bundles). When `opnsense-install.sh` or the page changes, update `site.sha256` on the server before the tag.

## Tests

```
deploy/test/pkg-publish-test.sh   # good and malicious tarballs against pkg-publish.sh (in a Debian container on macOS)
deploy/test/pkg-serve-test.sh     # publish, new release and rollback served by a read-only nginx:1.27-alpine like the live one
deploy/test/edge-dry-run.sh       # the workflow: actionlint, the per-product guards, and the real run: blocks of edge-openwrt
                                  # and edge-site with throwaway keys, published into a temporary server tree; the
                                  # OPNsense-only site (no router key, installer or section; unpinned installer refused)
shellcheck deploy/*.sh deploy/test/*.sh
```
