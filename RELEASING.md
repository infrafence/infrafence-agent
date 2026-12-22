# Releasing the InfraFence Agent

One release a month, plus security fixes as soon as they are ready. Every change reaches `main` through a pull request.

## Monthly release

1. **Dependencies.** At the start of the month Dependabot opens one grouped pull request per ecosystem (Go modules, GitHub Actions, Docker). The distribution matrix runs on the Go and Docker ones; for an Actions update, read the release notes of each new major version (runtime, removed inputs) before merging.
2. **Changes.** Every feature or fix pull request passes the distribution matrix on all 15 distributions (`test/distro/run.sh`) and adds its entry under `## Unreleased` in `CHANGELOG.md`, with the docs (READMEs, site docs) in the same pull request.
3. **Dashboard first.** When the release needs a dashboard change (a new field, endpoint or migration), the dashboard is released before the agent. Old dashboards must keep working with the new agent, and old agents with the new dashboard.
4. **Release pull request.** Rename `## Unreleased` to `## vX.Y.Z` in `CHANGELOG.md`. If `main` changed since the last full matrix run, run the Distro matrix workflow on `main` (Actions → Distro matrix → Run workflow) and link the run.
5. **Tag.** After the merge, tag the merge commit and push the tag:

   ```
   git fetch origin
   git tag vX.Y.Z origin/main
   git push origin vX.Y.Z
   ```

   The Release workflow builds the binaries and the image, signs them with cosign and publishes the GitHub release.
6. **Verify.** Download the assets and check `checksums.txt` and the signatures:

   ```
   sha256sum -c checksums.txt
   cosign verify-blob --key cosign.pub --signature checksums.txt.sig --insecure-ignore-tlog=true checksums.txt
   ```

   (and the same for each binary).
7. **Roll out.** Update the internal servers first, then customers update from the dashboard or by automatic updates.

## Edge packages (pkg.infrafence.com)

The same tag can also publish the edge packages, one repository variable per product (Settings → Secrets and variables → Actions → Variables):

| Variable | Publishes |
|---|---|
| `PUBLISH_OPNSENSE=true` | the OPNsense repository (`infrafence-agent` and `os-infrafence` for FreeBSD 14 and 15), `opnsense-install.sh` and its key on `pkg.infrafence.com`, `opnsense-install.sh` on the GitHub release |
| `PUBLISH_ROUTERS=true` | the OpenWrt / GL.iNet feed, `router-install.sh` and its keys. **Unset**: the routers are not launched |

With neither set the release is exactly as above. The site and the release installers list only the products that are on, and are updated only after those products were published. The `release` environment asks for approval before the jobs that sign and upload. Before tagging a release that changes `opnsense-install.sh` (or `router-install.sh` once routers are on), copy the new sums from `deploy/pkg-site.sh` to the server's `/etc/infrafence/pkg-keys/site.sha256`, or the site upload is refused. After the tag, check `https://pkg.infrafence.com/opnsense/FreeBSD:14:amd64/latest/` lists the new `infrafence-agent-X.Y.Z.pkg`. Setup, keys and server: `deploy/README.md`.

## Security fixes

Dependabot alerts and security updates are on for this repository: a vulnerable dependency gets its own pull request as soon as an advisory is published, outside the monthly schedule. Same steps, without waiting for the end of the month: a pull request with the fix and its test, the matrix on all distributions, a patch release.

## OPNsense launch

Once, for the first release that publishes the OPNsense agent and plugin to `https://pkg.infrafence.com`. The OpenWrt / GL.iNet router packages are not part of it: `PUBLISH_ROUTERS` stays unset, and nothing of theirs is published, listed or needed. Step-by-step server and GitHub setup: `deploy/README.md` (OPNsense launch); the packages: `packaging/opnsense/README.md`.

1. **Dashboard first.** The dashboard handles OPNsense agents (enrolment, sync, events, the appliance checks) with the "Add server → OPNsense" tab still hidden; the site's OPNsense docs page is ready to go public.
2. **Keys.** On a trusted machine, from an up-to-date checkout of `main`: `PRODUCTS=opnsense deploy/pkg-keygen.sh OUTDIR` (OUTDIR new, outside the repository). It writes the private key to OUTDIR only, copies the public key to `packaging/opnsense/infrafence-repo.pub` and sets `KEY_SHA256` in `opnsense-install.sh`. Commit both in the launch pull request, with this `CHANGELOG.md` entry and the READMEs.
3. **GitHub.** The `release` environment (required reviewers, `v*` tags only) with the secrets `OPNSENSE_REPO_KEY` (the `gh secret set` line `pkg-keygen.sh` prints) and `PKG_DEPLOY_SSH_KEY`; repository variables `PKG_DEPLOY_HOST`, `PKG_DEPLOY_USER` (`pkgpub`), `PKG_DEPLOY_KNOWN_HOSTS`. Leave `PUBLISH_OPNSENSE` unset for now.
4. **Server.** User `pkgpub` with the forced command, `pkg-publish.sh`, `/etc/infrafence/pkg-keys/infrafence-repo.pub` and `site.sha256` (from `PKG_PRODUCTS=opnsense deploy/pkg-site.sh OUTDIR X.Y.Z` on the merged launch commit, after reviewing `opnsense-install.sh`), the nginx rules. Then delete the keygen OUTDIR. Check the forced command as `deploy/README.md` says.
5. **Turn it on.** Set the repository variable `PUBLISH_OPNSENSE` to `true`.
6. **First tag.** Release as in the monthly release (steps 4 and 5): the plain `vX.Y.Z` tag runs `edge-opnsense`, then `edge-site` and `edge-assets`, next to the usual jobs (pre-release tags never publish). Approve the `release` environment when asked.
7. **Verify.**
   - The usual checks of the GitHub release, plus `opnsense-install.sh` against its `.sha256` and cosign `.sig`; no `router-install.sh` on the release.
   - `https://pkg.infrafence.com/` shows only the OPNsense section and key, with the same SHA-256 as the committed `infrafence-repo.pub`; `/router-install.sh` and `/openwrt/` answer 404; `pkg-publish.sh status` lists `opnsense` and `site` at the new version.
   - A real install on an OPNsense 26.1 and a 26.7 firewall (the plugin then shows in *System → Firmware → Plugins*): each one enrols, appears in the dashboard within a minute, and reports a test event (the test plan of the launch).
   - Then publish the dashboard tab and the site page.
8. **Rollback.**
   - A bad release: on the server, as `pkgpub`, `/usr/local/lib/infrafence/pkg-publish.sh rollback opnsense` (or `site`) serves the previous release on the next request (the last 3 are kept). The fix is a new, higher version: the server refuses to publish an older one.
   - Stop publishing: unset `PUBLISH_OPNSENSE`; Linux releases go on unchanged. Firewalls already installed keep the packages they have.
   - A leaked signing key: rotate as in `deploy/README.md` (new public key next to the old one first, on the server and in the installer's pin, then switch the secret).
9. **After launch.** Raise the plugin version (`build-pkgs.sh -p`) whenever the plugin changes, or firewalls will not upgrade it. Watch the OPNsense roadmap for FreeBSD 16. Consider submitting `os-infrafence` to the official OPNsense plugins once it has been stable for a while.
