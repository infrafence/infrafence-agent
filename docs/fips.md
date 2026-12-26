# FIPS 140-3

The InfraFence agent uses a FIPS 140-3 validated cryptographic module: release builds are compiled
against the frozen **Go Cryptographic Module v1.26.0** (`GOFIPS140=v1.26.0`), which holds NIST CMVP
certificate [#5581](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581).
The validation covers that module, not the agent or InfraFence as a product.

| Build | Module |
|---|---|
| Linux amd64 / arm64 (`install.sh`) | v1.26.0 |
| Linux amd64 / arm64 with Kubernetes support, container image | v1.26.0 |
| FreeBSD amd64 / arm64 (OPNsense packages) | v1.26.0 |
| Router builds (OpenWrt / GL.iNet) | the Go toolchain's, not the frozen module |

The validated snapshot of v1.26.0 is `v1.26.0-cd900eea`, shipped with Go 1.26.12, Go 1.27.5 and later;
earlier Go 1.26 and 1.27 releases carry an earlier iteration of v1.26.0 that the certificate does not
cover. The release fails if a server, Kubernetes, container or FreeBSD binary was built without the
validated snapshot (`go version -m infrafence-agent` shows `build GOFIPS140=v1.26.0-cd900eea`).

## FIPS mode

FIPS mode is **off by default**: an agent built with the module behaves exactly as before. Turn it on:

| Install | How |
|---|---|
| Linux | `install.sh --fips`. The installer writes `/etc/systemd/system/infrafence-agent.service.d/fips.conf` with `Environment=GODEBUG=fips140=on` (on Upstart and SysV init, the same variable in the service script). The drop-in is not touched by agent updates or by re-running the installer; `install.sh --no-fips` removes it. |
| Docker, Compose, Swarm | `INFRAFENCE_FIPS=true` in the container's environment (`docker-compose.agent.yml` and `docker-compose.swarm.yml` pass it through). |
| Helm | `--set fips.enabled=true` |
| OPNsense | `infrafence_fips="YES"` in `/usr/local/etc/rc.conf.d/infrafence` (not rendered by the plugin), then `service infrafence restart`. |

All of them set `GODEBUG=fips140=on` for the agent process. `fips140=only` (which also makes every
non-approved algorithm fail) works but is not set by any option and is not recommended. The container
image and OPNsense keep a `fips140` setting already in `GODEBUG` (such as `fips140=only`) instead of
appending `fips140=on`, which would weaken it.

## What changes in FIPS mode

- **TLS** to the dashboard, GitHub releases, threat feeds and every other HTTPS endpoint is limited
  to FIPS-approved parameters: TLS 1.2 (with Extended Master Secret) and 1.3, AES-GCM cipher suites,
  NIST P-256/P-384/P-521 and ML-KEM hybrid key exchanges, and approved certificate keys and
  signatures. A server that offers only other parameters (for example ChaCha20 only) cannot be
  reached in FIPS mode.
- The module runs its power-on and conditional self-tests, and random numbers come from its
  approved DRBG.
- The agent's own cryptography is already approved: SHA-256 for hashes and tokens, ECDSA P-256 with
  SHA-256 for release, image and checksum signatures.
- Two non-approved algorithms are kept on purpose, for identification and not security, and run
  outside strict enforcement so they also work with `fips140=only`:
  - MD5: WordPress core files are compared with the MD5 checksums WordPress.org publishes (it
    publishes no other);
  - SHA-1: the WebSocket handshake's `Sec-WebSocket-Accept` value (RFC 6455) on the dashboard's
    real-time connections, which themselves run over FIPS-mode TLS.

## Checking

At start the agent logs:

```
[fips] FIPS 140-3 mode on; Go Cryptographic Module v1.26.0 (v1.26.0-cd900eea)
```

(`FIPS 140-3 mode off; ...` when it is off). OPNsense agents in FIPS mode also report the `fips`
capability to the dashboard.

## Building it yourself

```bash
GOFIPS140=v1.26.0 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" ./cmd/infrafence-agent
```

Use Go 1.27.5 / 1.26.12 or later: older toolchains build the earlier, non-validated iteration of
v1.26.0 (the startup log then shows `v1.26.0` without the `-cd900eea` snapshot). `GOFIPS140` also makes `fips140=on` the
default GODEBUG; the agent's `//go:debug fips140=off` directive (`cmd/infrafence-agent/fips.go`)
keeps FIPS mode opt-in. `make build` uses the module by default (`make build GOFIPS140=off` does not).
