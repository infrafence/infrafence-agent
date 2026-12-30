#!/usr/bin/env bash
# InfraFence Agent Installer
# Usage: curl -fsSL https://github.com/infrafence/infrafence-agent/releases/latest/download/install.sh | sudo bash -s -- --token <INSTALL_TOKEN>
#   (registers against https://infrafence.com by default)
# Custom/self-hosted server: INFRAFENCE_SERVER_URL=https://... INFRAFENCE_AGENT_NAME=web-01 curl -fsSL ... | sudo bash -s -- --token <TOKEN>
# Install only (no registration): curl -fsSL ... | sudo bash -s -- --install-only
# Re-run on an already-registered server: updates the binary and restarts the
#   service, keeps the existing registration. Add --force-register to re-register.
# FIPS 140-3 mode: add --fips (the service runs with GODEBUG=fips140=on; kept on
#   re-runs and agent updates; --no-fips turns it off again).
# Air-gapped server (no dashboard, no token, no network when the binary is
#   copied in): sudo bash install.sh --standalone --binary ./infrafence-agent-linux-amd64
#   [--policy policy.json]; the binary's .sha256 must sit next to it. Without
#   --policy the agent starts in monitor mode (detects, bans nothing). See
#   docs/airgapped.md.
#
# SSL Error fix (old servers — "Peer's Certificate issuer is not recognized"):
#   This happens on CentOS 7 / RHEL 7 and systems with ca-certificates older than 2024.
#   curl on CentOS 7 links against NSS (not OpenSSL), so update-ca-trust has no effect on it.
#   One-time fix — run these commands, then retry the install:
#     curl -sk https://letsencrypt.org/certs/isrgrootx1.pem -o /tmp/isrg.pem
#     openssl x509 -in /tmp/isrg.pem -noout -fingerprint -sha256
#       (must print 96:BC:EC:06:26:49:76:F3:74:60:77:9A:CF:28:C5:A7:CF:E8:A3:C0:AA:E1:1A:8F:FC:EE:05:C0:BD:DF:08:C6;
#        anything else: stop, the download was tampered with)
#     export CURL_CA_BUNDLE=/tmp/isrg.pem
#     curl -fsSL https://github.com/infrafence/infrafence-agent/releases/latest/download/install.sh | sudo bash -s -- --token <TOKEN>

set -euo pipefail

# ─── Colors ────────────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

# ─── Config ────────────────────────────────────────────────────────────────────
BINARY_NAME="infrafence-agent"
INSTALL_DIR="/usr/local/bin"
CONFIG_DIR="/etc/infrafence"
SERVICE_NAME="infrafence-agent"
INIT_SYSTEM=""
GITHUB_REPO="${GITHUB_REPO:-infrafence/infrafence-agent}"
RELEASE_BASE="${RELEASE_BASE:-https://github.com/${GITHUB_REPO}/releases/latest/download}"
# FIPS 140-3 mode lives in a systemd drop-in of its own: install.sh rewrites
# the unit on every run and the agent edits it on updates, the drop-in stays.
FIPS_DROPIN_DIR="/etc/systemd/system/${SERVICE_NAME}.service.d"
FIPS_DROPIN="${FIPS_DROPIN_DIR}/fips.conf"

# ─── Helpers ───────────────────────────────────────────────────────────────────
info()    { echo -e "${CYAN}[infrafence]${NC} $*"; }
success() { echo -e "${GREEN}[infrafence]${NC} ✓ $*"; }
warn()    { echo -e "${YELLOW}[infrafence]${NC} ! $*"; }
error()   { echo -e "${RED}[infrafence]${NC} ✗ $*" >&2; exit 1; }

# json_escape prints $1 (at most 500 characters) as the inside of a JSON
# string: backslashes, quotes and control characters escaped or dropped.
json_escape() {
    local s="${1:0:500}"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\n'/\\n}"
    s="${s//$'\r'/\\r}"
    s="${s//$'\t'/\\t}"
    printf '%s' "$s" | tr -d '\000-\010\013\014\016-\037'
}

# The installer's current phase (start, ssl, deps, download, preflight,
# ipset, install, register, service), sent with every report so a failure
# says where it stopped.
INSTALL_PHASE="start"
FAILURE_REPORTED=false
# Temporary files removed on exit (on_exit), whatever the exit status.
CLEANUP_PATHS=()

# Report install progress to the panel (best-effort, never blocks). Only
# the token's first 16 characters are sent, never the token itself, and
# nothing else from the host but the OS name and the architecture.
report_status() {
    local step="$1"
    local err="${2:-}"
    [[ -z "${INSTALL_TOKEN:-}" ]] && return 0
    command -v curl &>/dev/null || return 0
    case "$step" in *_failed|failed) FAILURE_REPORTED=true ;; esac
    local prefix="${INSTALL_TOKEN:0:16}"
    local os_info
    os_info="$(collect_system_info 2>/dev/null || echo unknown)"
    local arch
    arch="$(uname -m 2>/dev/null || echo unknown)"
    local api_url="${INFRAFENCE_SERVER_URL:-https://infrafence.com}"
    local err_json="null"
    if [[ -n "$err" ]]; then
        err_json="\"$(json_escape "$err")\""
    fi
    curl -fsSL --max-time 5 -X POST "${api_url}/api/v1/install/status" \
        -H 'Content-Type: application/json' \
        -d "{\"token_prefix\":\"$(json_escape "$prefix")\",\"step\":\"${step}\",\"phase\":\"${INSTALL_PHASE}\",\"error\":${err_json},\"os\":\"$(json_escape "$os_info")\",\"arch\":\"$(json_escape "$arch")\"}" \
        >/dev/null 2>&1 || true
}

# on_exit (EXIT trap): removes the temporary files and, when the installer
# stops with an error that was not reported yet (a failed command under
# set -e, an error() call), reports the phase it stopped in. The command
# itself is not sent: it can hold the token.
on_exit() {
    local rc=$?
    if [[ ${#CLEANUP_PATHS[@]} -gt 0 ]]; then
        rm -rf -- "${CLEANUP_PATHS[@]}" 2>/dev/null || true
    fi
    if [[ $rc -ne 0 ]] && [[ "$FAILURE_REPORTED" != true ]]; then
        report_status "failed" "installer stopped with exit status ${rc} during the ${INSTALL_PHASE} step"
    fi
    return $rc
}

# ─── Parse args ───────────────────────────────────────────────────────────────
parse_args() {
    INSTALL_TOKEN=""
    INSTALL_ONLY=false
    FORCE_REGISTER=false
    DRY_RUN=false
    DRY_UNVERIFIED=false
    NO_IPSET=false
    SKIP_CHECKSUM=false
    FIPS_MODE="keep"
    STANDALONE=false
    POLICY_FILE=""
    LOCAL_BINARY=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --token)
                INSTALL_TOKEN="${2:-}"
                [[ -n "$INSTALL_TOKEN" ]] || error "--token requires a value."
                shift 2
                ;;
            --install-only)
                INSTALL_ONLY=true
                shift
                ;;
            --force-register)
                FORCE_REGISTER=true
                shift
                ;;
            --dry-run)
                DRY_RUN=true
                shift
                ;;
            --no-ipset)
                NO_IPSET=true
                shift
                ;;
            --skip-checksum)
                # Unsafe: installs a binary that was not verified.
                SKIP_CHECKSUM=true
                shift
                ;;
            --fips)
                FIPS_MODE="on"
                shift
                ;;
            --no-fips)
                FIPS_MODE="off"
                shift
                ;;
            --standalone)
                STANDALONE=true
                shift
                ;;
            --policy)
                POLICY_FILE="${2:-}"
                [[ -n "$POLICY_FILE" ]] || error "--policy requires a file."
                shift 2
                ;;
            --binary)
                LOCAL_BINARY="${2:-}"
                [[ -n "$LOCAL_BINARY" ]] || error "--binary requires a file."
                shift 2
                ;;
            --uninstall)
                check_root
                uninstall
                exit 0
                ;;
            *)
                error "Unknown option: $1"
                ;;
        esac
    done
    if [[ -n "$POLICY_FILE" ]] && [[ "$STANDALONE" != true ]]; then
        error "--policy is for --standalone (a connected agent takes its settings from the dashboard)."
    fi
    if [[ "$STANDALONE" == true ]] && { [[ -n "$INSTALL_TOKEN" ]] || [[ "$INSTALL_ONLY" == true ]] || [[ "$FORCE_REGISTER" == true ]]; }; then
        error "--standalone has no dashboard: it does not take --token, --install-only or --force-register."
    fi
    if [[ -n "$POLICY_FILE" ]] && [[ ! -f "$POLICY_FILE" ]]; then
        error "Policy file not found: ${POLICY_FILE}"
    fi
    if [[ -n "$LOCAL_BINARY" ]] && [[ ! -f "$LOCAL_BINARY" ]]; then
        error "Binary not found: ${LOCAL_BINARY}"
    fi
}

# ─── Checks ────────────────────────────────────────────────────────────────────
check_root() {
    [[ $EUID -eq 0 ]] || error "This script must be run as root. Try: sudo bash"
}

check_os() {
    [[ "$(uname -s)" == "Linux" ]] || error "InfraFence Agent only supports Linux."
}

detect_init() {
    if command -v systemctl &>/dev/null && systemctl --version &>/dev/null; then
        INIT_SYSTEM="systemd"
    elif command -v initctl &>/dev/null && [[ "$(initctl --version 2>/dev/null)" == *upstart* ]]; then
        INIT_SYSTEM="upstart"
    elif [[ -d /etc/init.d ]]; then
        INIT_SYSTEM="sysvinit"
    else
        error "No supported init system found (systemd, upstart, or sysvinit)."
    fi
    info "Init system: ${INIT_SYSTEM}"
}

# Empty when there is no auth log file (no rsyslog: recent Debian, Fedora,
# Amazon Linux): the agent then reads the systemd journal.
detect_auth_log() {
    if [[ -f /var/log/auth.log ]]; then
        echo "/var/log/auth.log"
    elif [[ -f /var/log/secure ]]; then
        echo "/var/log/secure"
    else
        echo ""
    fi
}

detect_arch() {
    case "$(uname -m)" in
        x86_64)          echo "amd64" ;;
        aarch64|arm64)   echo "arm64" ;;
        *)               error "Unsupported architecture: $(uname -m). Supported: x86_64, aarch64." ;;
    esac
}

collect_system_info() {
    local os_info=""
    if [[ -f /etc/os-release ]]; then
        os_info="$(. /etc/os-release && echo "${PRETTY_NAME:-${ID} ${VERSION_ID}}")"
    elif [[ -f /etc/lsb-release ]]; then
        os_info="$(. /etc/lsb-release && echo "${DISTRIB_DESCRIPTION:-${DISTRIB_ID} ${DISTRIB_RELEASE}}")"
    else
        os_info="$(uname -sr)"
    fi
    echo "$os_info"
}

dep_install_failed() {
    local err_log="$1"
    local os_info
    os_info="$(collect_system_info)"

    echo ""
    echo -e "${RED}${BOLD}  ✗ Dependency installation failed${NC}"
    echo -e "  ─────────────────────────────────"
    echo ""
    echo -e "  This usually happens on servers with outdated or broken"
    echo -e "  package repositories (e.g. EOL distributions)."
    echo ""
    echo -e "  ${BOLD}You can try manually:${NC}"
    echo -e "    apt-get update --fix-missing && apt-get install -y ca-certificates curl iptables openssl"
    echo -e "    ${CYAN}# Then re-run the installer${NC}"
    echo ""
    echo -e "  ${BOLD}If the problem persists, see the troubleshooting guide or write to support@infrafence.com:${NC}"
    echo -e "  ${CYAN}https://infrafence.com/docs/troubleshooting${NC}"
    echo ""
    echo -e "  Please include this info:"
    echo -e "  ┌──────────────────────────────────────"
    echo -e "  │ OS:   ${os_info}"
    echo -e "  │ Arch: $(uname -m)"
    echo -e "  │ Kernel: $(uname -r)"
    echo -e "  │ Init: ${INIT_SYSTEM:-unknown}"
    echo -e "  │ Error: ${err_log}"
    echo -e "  └──────────────────────────────────────"
    echo ""
    exit 1
}

check_deps() {
    # openssl verifies the release signature of the download (verify_release_signature).
    local missing=() need=(curl iptables openssl)
    # A binary copied in (--binary) needs no download: no curl, no CA bundle, no openssl.
    [[ -n "$LOCAL_BINARY" ]] && need=(iptables)
    for cmd in "${need[@]}"; do
        command -v "$cmd" &>/dev/null || missing+=("$cmd")
    done

    # Only add ca-certificates if not already installed
    if [[ -n "$LOCAL_BINARY" ]]; then
        :
    elif command -v dpkg &>/dev/null; then
        dpkg -s ca-certificates &>/dev/null || missing+=("ca-certificates")
    elif command -v rpm &>/dev/null; then
        rpm -q ca-certificates &>/dev/null || missing+=("ca-certificates")
    else
        missing+=("ca-certificates")
    fi

    if [[ ${#missing[@]} -eq 0 ]]; then
        return 0
    fi

    if [[ "$DRY_RUN" == true ]]; then
        DRY_MISSING="${DRY_MISSING:+$DRY_MISSING, }${missing[*]}"
        command -v curl &>/dev/null || error "Dry run needs curl to download the agent. Missing: ${missing[*]}"
        return 0
    fi

    # On Fedora "dnf install iptables" picks iptables-legacy, while the
    # system's own tools (firewalld, nftables) use nf_tables and CSF's
    # installer switches iptables to iptables-nft: the agent's rules would
    # end up in a second backend. Ask for iptables-nft by name first (RHEL
    # 8 and older have no such package: plain iptables there).
    if command -v rpm &>/dev/null && [[ " ${missing[*]} " == *" iptables "* ]]; then
        info "Installing iptables-nft..."
        if install_packages iptables-nft >/dev/null 2>&1 && command -v iptables &>/dev/null; then
            local rest=() m
            for m in "${missing[@]}"; do
                [[ "$m" == iptables ]] || rest+=("$m")
            done
            [[ ${#rest[@]} -eq 0 ]] && return 0
            missing=("${rest[@]}")
        fi
    fi

    warn "Installing/updating dependencies: ${missing[*]}"
    if ! install_packages "${missing[@]}"; then
        report_status "deps_failed" "Could not install ${missing[*]}: ${PKG_ERROR}"
        dep_install_failed "$PKG_ERROR"
    fi
}

# package_operation_running: a package manager process, or a dpkg/apt lock
# that is actually held (read from /proc/locks; no lock is taken). Idle
# daemons such as unattended-upgrade-shutdown (always running on Ubuntu) or
# packagekitd hold no lock and don't count.
package_operation_running() {
    local p f ino
    for p in apt apt-get dpkg yum dnf rpm zypper; do
        pgrep -x "$p" >/dev/null 2>&1 && return 0
    done
    [[ -r /proc/locks ]] || return 1
    for f in /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/lib/apt/lists/lock /var/cache/apt/archives/lock; do
        [[ -e "$f" ]] || continue
        ino="$(stat -c %i "$f" 2>/dev/null)" || continue
        grep -qE ":${ino}( |\$)" /proc/locks && return 0
    done
    return 1
}

# wait_for_package_manager waits (up to 5 minutes) for any running package
# operation (apt, dpkg, unattended-upgrades, yum, dnf) to finish, so the
# installer never competes with it for the lock on a production server.
wait_for_package_manager() {
    local waited=0
    while package_operation_running; do
        if [[ $waited -eq 0 ]]; then
            info "Another package operation is running — waiting for it to finish..."
        fi
        if [[ $waited -ge 300 ]]; then
            return 1
        fi
        sleep 5
        waited=$((waited + 5))
    done
    return 0
}

# install_packages installs packages without touching anything else: no
# "dpkg --configure -a", no "--fix-broken" (on a production server those can
# finish other packages' half-done configurations and restart services).
install_packages() {
    PKG_ERROR=""
    if ! wait_for_package_manager; then
        PKG_ERROR="another package operation has been running for 5+ minutes"
        return 1
    fi
    local err_output=""
    if command -v apt-get &>/dev/null; then
        # apt-get update may fail on servers with broken/EOL repos — try anyway
        err_output="$(apt-get update -qq 2>&1)" || true
        if ! DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-upgrade "$@" 2>&1; then
            PKG_ERROR="apt-get install failed — $(echo "$err_output" | awk '/^(E:|W:)/ && n < 3 { print; n++ }' | tr '\n' ' ') (if dpkg was interrupted, run 'dpkg --configure -a' yourself first)"
            return 1
        fi
    elif command -v dnf &>/dev/null; then
        if ! dnf install -y -q "$@" 2>/dev/null; then
            PKG_ERROR="dnf install failed"
            return 1
        fi
    elif command -v yum &>/dev/null; then
        if ! yum install -y -q "$@" 2>/dev/null; then
            PKG_ERROR="yum install failed"
            return 1
        fi
    else
        PKG_ERROR="No package manager found (apt-get, yum, dnf)"
        return 1
    fi
    return 0
}

# ─── SSL Bootstrap ─────────────────────────────────────────────────────────────
# On CentOS 7 / RHEL 7, curl is linked against NSS (which already has ISRG Root X1),
# so curl works fine — but the Go agent binary uses the OpenSSL system bundle
# (/etc/pki/tls/certs/ca-bundle.crt) which may be missing ISRG Root X1.
# We detect RHEL/CentOS by the presence of update-ca-trust and always bootstrap there.
# On other distros we only bootstrap when curl itself fails (exit 60).
bootstrap_ssl() {
    # Respect an already-set CA bundle (e.g. user set CURL_CA_BUNDLE manually)
    [[ -n "${CURL_CA_BUNDLE:-}" ]] && return 0

    # Quick SSL test — exit code 60 = CURLE_SSL_CACERT (cert not recognized by curl)
    local curl_exit=0
    curl -fsSL --max-time 10 -o /dev/null "https://infrafence.com/" 2>/dev/null \
        || curl_exit=$?

    # On non-RHEL systems: only bootstrap if curl itself can't verify the cert
    local is_rhel=false
    command -v update-ca-trust &>/dev/null && is_rhel=true

    if [[ "$is_rhel" == false ]]; then
        [[ $curl_exit -eq 0 ]] && return 0   # curl happy, not RHEL — nothing to do
        [[ $curl_exit -ne 60 ]] && return 0  # different curl error (network, etc.)
    fi
    # On RHEL/CentOS: always inject — curl may use NSS (works) but Go uses OpenSSL bundle (may fail)
    # Skip only if curl returned a non-SSL error (network unreachable, etc.)
    if [[ "$is_rhel" == true ]] && [[ $curl_exit -ne 0 ]] && [[ $curl_exit -ne 60 ]]; then
        return 0
    fi

    warn "Bootstrapping Let's Encrypt root CA (Go agent needs ISRG Root X1 in OpenSSL bundle)..."

    # The root comes from this script (write_isrg_root), never from the
    # network: a download would have to skip certificate checks, since
    # the root is what is missing to verify it.
    if [[ "$DRY_RUN" == true ]]; then
        # Session only: trust the root for this run's downloads, change
        # nothing. curl gets the system CAs plus ISRG Root X1 in one temp
        # bundle: a bundle with the root alone would make it refuse every
        # other site (github.com and its release downloads). Without a
        # system bundle to merge, RHEL's curl keeps its own CAs (as in a real
        # run) and elsewhere the root alone is still better than nothing.
        local dry_dir dry_sys=""
        dry_dir="$(mktemp -d /tmp/infrafence-ca-XXXXXX 2>/dev/null)" || return 0
        CLEANUP_PATHS+=("$dry_dir")
        write_isrg_root "${dry_dir}/isrg.pem" || return 0
        for f in /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/certs/ca-certificates.crt /etc/ssl/ca-bundle.pem; do
            [[ -f "$f" ]] && dry_sys="$f" && break
        done
        if [[ -n "$dry_sys" ]] && cat "$dry_sys" "${dry_dir}/isrg.pem" > "${dry_dir}/bundle.pem" 2>/dev/null; then
            export CURL_CA_BUNDLE="${dry_dir}/bundle.pem"
        elif [[ "$is_rhel" == false ]]; then
            export CURL_CA_BUNDLE="${dry_dir}/isrg.pem"
        fi
        DRY_MISSING="${DRY_MISSING:+$DRY_MISSING, }Let's Encrypt root CA bundle for the agent"
        return 0
    fi

    local ca_tmp
    ca_tmp="$(mktemp /tmp/infrafence-isrg-XXXXXX.pem 2>/dev/null)" || {
        warn "Could not create temp file — install may fail if SSL issues persist."
        return 0
    }
    CLEANUP_PATHS+=("$ca_tmp")
    write_isrg_root "$ca_tmp" || { rm -f "$ca_tmp"; return 0; }

    # Build a permanent merged bundle (system CAs + ISRG Root X1).
    # We save it to CONFIG_DIR so the systemd service can reference it via Environment=SSL_CERT_FILE.
    # Create CONFIG_DIR early — registration will also create it, but we need it now.
    mkdir -p "$CONFIG_DIR" 2>/dev/null || true

    local sys_bundle="" permanent_bundle="${CONFIG_DIR}/ca-bundle.pem"
    for f in /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/certs/ca-certificates.crt /etc/ssl/ca-bundle.pem; do
        [[ -f "$f" ]] && sys_bundle="$f" && break
    done
    if [[ -n "$sys_bundle" ]] && cat "$sys_bundle" "$ca_tmp" > "$permanent_bundle" 2>/dev/null; then
        export SSL_CERT_FILE="$permanent_bundle"
        # Signal to install_service_systemd() to add SSL_CERT_FILE to the service environment.
        # systemd services do not inherit shell exports — we must bake it into the unit file.
        _SSL_CA_ENV="Environment=SSL_CERT_FILE=${permanent_bundle}"
    fi

    # Inject into the system bundle so Go binaries trust it too (permanent fix).
    if command -v update-ca-trust &>/dev/null; then
        # RHEL/CentOS: inject via update-ca-trust (also updates NSS for future curl calls)
        cp "$ca_tmp" /etc/pki/ca-trust/source/anchors/isrg-root-x1.crt 2>/dev/null && \
            update-ca-trust extract 2>/dev/null || true
        # DO NOT set CURL_CA_BUNDLE on RHEL/CentOS: curl uses NSS which already has all CAs.
        # Setting CURL_CA_BUNDLE would replace NSS with only ISRG Root X1, breaking github.com etc.
    else
        # Other distros: don't modify the system bundle (update-ca-certificates
        # would overwrite it anyway). The agent uses its own merged bundle via
        # SSL_CERT_FILE in its service definition; curl uses it for this run.
        [[ -n "${SSL_CERT_FILE:-}" ]] && export CURL_CA_BUNDLE="$SSL_CERT_FILE" \
            || export CURL_CA_BUNDLE="$ca_tmp"
    fi

    success "Let's Encrypt root CA bootstrapped — HTTPS verification active for this session."
}

# ISRG Root X1 (Let's Encrypt), valid until 2035-06-04. SHA-256 fingerprint
# 96:BC:EC:06:26:49:76:F3:74:60:77:9A:CF:28:C5:A7:CF:E8:A3:C0:AA:E1:1A:8F:FC:EE:05:C0:BD:DF:08:C6
ISRG_ROOT_X1_SHA256="96:BC:EC:06:26:49:76:F3:74:60:77:9A:CF:28:C5:A7:CF:E8:A3:C0:AA:E1:1A:8F:FC:EE:05:C0:BD:DF:08:C6"

# write_isrg_root writes the root above to $1. Where openssl is present
# its fingerprint is checked once more (a damaged copy of this script).
write_isrg_root() {
    cat > "$1" <<'ISRGEOF' || return 1
-----BEGIN CERTIFICATE-----
MIIFazCCA1OgAwIBAgIRAIIQz7DSQONZRGPgu2OCiwAwDQYJKoZIhvcNAQELBQAw
TzELMAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2Vh
cmNoIEdyb3VwMRUwEwYDVQQDEwxJU1JHIFJvb3QgWDEwHhcNMTUwNjA0MTEwNDM4
WhcNMzUwNjA0MTEwNDM4WjBPMQswCQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJu
ZXQgU2VjdXJpdHkgUmVzZWFyY2ggR3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBY
MTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAK3oJHP0FDfzm54rVygc
h77ct984kIxuPOZXoHj3dcKi/vVqbvYATyjb3miGbESTtrFj/RQSa78f0uoxmyF+
0TM8ukj13Xnfs7j/EvEhmkvBioZxaUpmZmyPfjxwv60pIgbz5MDmgK7iS4+3mX6U
A5/TR5d8mUgjU+g4rk8Kb4Mu0UlXjIB0ttov0DiNewNwIRt18jA8+o+u3dpjq+sW
T8KOEUt+zwvo/7V3LvSye0rgTBIlDHCNAymg4VMk7BPZ7hm/ELNKjD+Jo2FR3qyH
B5T0Y3HsLuJvW5iB4YlcNHlsdu87kGJ55tukmi8mxdAQ4Q7e2RCOFvu396j3x+UC
B5iPNgiV5+I3lg02dZ77DnKxHZu8A/lJBdiB3QW0KtZB6awBdpUKD9jf1b0SHzUv
KBds0pjBqAlkd25HN7rOrFleaJ1/ctaJxQZBKT5ZPt0m9STJEadao0xAH0ahmbWn
OlFuhjuefXKnEgV4We0+UXgVCwOPjdAvBbI+e0ocS3MFEvzG6uBQE3xDk3SzynTn
jh8BCNAw1FtxNrQHusEwMFxIt4I7mKZ9YIqioymCzLq9gwQbooMDQaHWBfEbwrbw
qHyGO0aoSCqI3Haadr8faqU9GY/rOPNk3sgrDQoo//fb4hVC1CLQJ13hef4Y53CI
rU7m2Ys6xt0nUW7/vGT1M0NPAgMBAAGjQjBAMA4GA1UdDwEB/wQEAwIBBjAPBgNV
HRMBAf8EBTADAQH/MB0GA1UdDgQWBBR5tFnme7bl5AFzgAiIyBpY9umbbjANBgkq
hkiG9w0BAQsFAAOCAgEAVR9YqbyyqFDQDLHYGmkgJykIrGF1XIpu+ILlaS/V9lZL
ubhzEFnTIZd+50xx+7LSYK05qAvqFyFWhfFQDlnrzuBZ6brJFe+GnY+EgPbk6ZGQ
3BebYhtF8GaV0nxvwuo77x/Py9auJ/GpsMiu/X1+mvoiBOv/2X/qkSsisRcOj/KK
NFtY2PwByVS5uCbMiogziUwthDyC3+6WVwW6LLv3xLfHTjuCvjHIInNzktHCgKQ5
ORAzI4JMPJ+GslWYHb4phowim57iaztXOoJwTdwJx4nLCgdNbOhdjsnvzqvHu7Ur
TkXWStAmzOVyyghqpZXjFaH3pO3JLF+l+/+sKAIuvtd7u+Nxe5AW0wdeRlN8NwdC
jNPElpzVmbUq4JUagEiuTDkHzsxHpFKVK7q4+63SM1N95R1NbdWhscdCb+ZAJzVc
oyi3B43njTOQ5yOf+1CceWxG1bQVs5ZufpsMljq4Ui0/1lvh+wjChP4kqKOJ2qxq
4RgqsahDYVvTH9w7jXbyLeiNdd8XM2w9U/t7y0Ff/9yi0GE44Za4rF2LN9d11TPA
mRGunUHBcnWEvgJBQl9nJEiU0Zsnvgc/ubhPgXRR4Xq37Z0j4r7g1SgEEzwxA57d
emyPxgcYxn/eR44/KJ4EBs+lVDR3veyJm+kXQ99b21/+jh5Xos1AnX5iItreGCc=
-----END CERTIFICATE-----
ISRGEOF
    if command -v openssl &>/dev/null; then
        local fp
        fp="$(openssl x509 -in "$1" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2)"
        if [[ "$fp" != "$ISRG_ROOT_X1_SHA256" ]]; then
            warn "The Let's Encrypt root CA in this script does not match its fingerprint; not using it."
            rm -f "$1"
            return 1
        fi
    fi
    return 0
}

# ─── Download ──────────────────────────────────────────────────────────────────
download_binary() {
    local arch="$1"
    local url="${RELEASE_BASE}/${BINARY_NAME}-linux-${arch}"
    local tmp
    tmp="$(mktemp)"

    info "Downloading ${BINARY_NAME} (${arch}) from ${url}..."

    if ! curl -fsSL --progress-bar -o "$tmp" "$url"; then
        rm -f "$tmp"
        local os_info
        os_info="$(collect_system_info)"
        echo ""
        echo -e "${RED}${BOLD}  ✗ Download failed${NC}"
        echo -e "  ──────────────────"
        echo ""
        echo -e "  Could not download the agent binary from:"
        echo -e "  ${url}"
        echo ""
        echo -e "  This may be caused by:"
        echo -e "  • No internet connectivity"
        echo -e "  • Outdated CA certificates (try: apt-get install -y ca-certificates)"
        echo -e "  • Firewall blocking github.com (the release download is served from"
        echo -e "    github.com and release-assets.githubusercontent.com)"
        echo ""
        echo -e "  ${BOLD}If the problem persists, see the troubleshooting guide or write to support@infrafence.com:${NC}"
        echo -e "  ${CYAN}https://infrafence.com/docs/troubleshooting${NC}"
        echo ""
        echo -e "  Please include this info:"
        echo -e "  ┌──────────────────────────────────────"
        echo -e "  │ OS:   ${os_info}"
        echo -e "  │ Arch: $(uname -m)"
        echo -e "  │ Kernel: $(uname -r)"
        echo -e "  │ Error: Download failed from ${url}"
        echo -e "  └──────────────────────────────────────"
        echo ""
        report_status "download_failed" "Download failed from ${url}"
        exit 1
    fi

    # The checksum and the release signature are required: without them nothing
    # is installed (unless --skip-checksum, which is unsafe and skips both). On
    # any failure the files go.
    local checksum_url="${RELEASE_BASE}/${BINARY_NAME}-linux-${arch}.sha256"
    if [[ "$SKIP_CHECKSUM" == true ]]; then
        warn "--skip-checksum: the downloaded binary is NOT verified (neither checksum nor signature). Use this only if you know why they can't be fetched."
    else
        local expected="" actual=""
        if ! curl -fsSL --max-time 30 -o "${tmp}.sha256" "$checksum_url" 2>/dev/null; then
            rm -f "$tmp" "${tmp}.sha256"
            report_status "download_failed" "Checksum not available from ${checksum_url}"
            error "Could not download the checksum from ${checksum_url}, so the agent can't be verified and was not installed.
  See https://infrafence.com/docs/troubleshooting or write to support@infrafence.com."
        fi
        expected="$(awk '{print $1}' "${tmp}.sha256" 2>/dev/null)"
        actual="$(sha256sum "$tmp" 2>/dev/null | awk '{print $1}')"
        rm -f "${tmp}.sha256"
        if [[ ! "$expected" =~ ^[0-9a-f]{64}$ ]] || [[ "$expected" != "$actual" ]]; then
            rm -f "$tmp"
            report_status "download_failed" "Checksum mismatch"
            error "Checksum mismatch: the downloaded agent is not the published release and was not installed.
  See https://infrafence.com/docs/troubleshooting or write to support@infrafence.com."
        fi
        success "Checksum verified."
        verify_release_signature "$tmp" "$url"
    fi

    # Not verified in a dry run without openssl: already deleted.
    [[ "$DRY_UNVERIFIED" == true ]] && return 0
    chmod +x "$tmp"
    DOWNLOADED_BINARY="$tmp"
    report_status "download_ok"
}

# InfraFence's release key: the same key as cosign.pub and the recovery script below. (The
# distro tests swap this first key for a throwaway one: test/distro/inside.sh.)
RELEASE_PUBKEY="$(cat <<'KEYEOF'
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAERVH98zew+vZQGObB+mbYnSxnyX0u
4nMAv78ZY/KNi7ko3VA7rigdf7lVoW9ndgov5Xt/fl2xQDzBhB5ZGIsDBQ==
-----END PUBLIC KEY-----
KEYEOF
)"

# signature_matches: is $2 (a release's .sig file: base64) InfraFence's signature of the file $1?
signature_matches() {
    local dir ok=1
    dir="$(mktemp -d)" || return 1
    printf '%s\n' "$RELEASE_PUBKEY" > "${dir}/key.pub"
    if base64 -d < "$2" > "${dir}/sig.der" 2>/dev/null \
       && openssl dgst -sha256 -verify "${dir}/key.pub" -signature "${dir}/sig.der" "$1" >/dev/null 2>&1; then
        ok=0
    fi
    rm -rf "$dir"
    return "$ok"
}

# verify_release_signature checks the downloaded binary ($1, from $2) against the release
# signature (${2}.sig), so only a binary signed by InfraFence is installed: the checksum alone
# comes from the same place as the binary. openssl is installed first when it is missing. On
# any failure the binary is deleted and nothing is installed.
verify_release_signature() {
    local bin="$1" url="$2" dir
    # A dry run installs nothing, openssl included (check_deps lists it). The binary is then not
    # verified, so it is deleted and never run: the host scan is left out.
    if [[ "$DRY_RUN" == true ]] && ! command -v openssl &>/dev/null; then
        warn "Dry run: openssl is missing, so the release signature can't be checked and the agent's host scan is skipped. A real run installs openssl first; install it to see the scan in a dry run."
        rm -f "$bin"
        DRY_UNVERIFIED=true
        return 0
    fi
    if ! command -v openssl &>/dev/null; then
        info "Installing openssl to verify the release signature..."
        if ! install_packages openssl || ! command -v openssl &>/dev/null; then
            rm -f "$bin"
            report_status "download_failed" "openssl not available for the signature check"
            error "openssl is needed to verify the agent's release signature and could not be installed${PKG_ERROR:+ (${PKG_ERROR})}.
  Install openssl, then run the installer again."
        fi
    fi
    if ! command -v base64 &>/dev/null; then
        rm -f "$bin"
        report_status "download_failed" "base64 not available for the signature check"
        error "base64 (coreutils) is needed to verify the agent's release signature. Install it, then run the installer again."
    fi
    dir="$(mktemp -d)"
    if ! curl -fsSL --max-time 30 -o "${dir}/sig" "${url}.sig" 2>/dev/null; then
        rm -rf "$dir"
        rm -f "$bin"
        report_status "download_failed" "Signature not available from ${url}.sig"
        error "Could not download the release signature from ${url}.sig, so the agent can't be verified and was not installed.
  See https://infrafence.com/docs/troubleshooting or write to support@infrafence.com."
    fi
    if ! signature_matches "$bin" "${dir}/sig"; then
        rm -rf "$dir"
        rm -f "$bin"
        report_status "download_failed" "Release signature invalid"
        error "The release signature does not match: the downloaded agent was not signed by InfraFence and was not installed.
  See https://infrafence.com/docs/troubleshooting or write to support@infrafence.com."
    fi
    rm -rf "$dir"
    success "Release signature verified."
}

# use_local_binary takes the binary given with --binary instead of a
# download: copied to a temp file, then the copy is checked against the
# .sha256 next to the binary and, when the release's .sig is there too,
# against InfraFence's release signature (unless --skip-checksum).
use_local_binary() {
    local src="$LOCAL_BINARY" tmp
    tmp="$(mktemp)"
    cp -- "$src" "$tmp" || { rm -f "$tmp"; error "Could not read ${src}."; }
    if [[ "$SKIP_CHECKSUM" == true ]]; then
        warn "--skip-checksum: ${src} is NOT verified."
    else
        local expected="" actual=""
        if [[ ! -f "${src}.sha256" ]]; then
            rm -f "$tmp"
            error "No ${src}.sha256 next to the binary: copy the release's .sha256 file too (or pass --skip-checksum, unsafe)."
        fi
        expected="$(awk '{print $1}' "${src}.sha256" 2>/dev/null)"
        actual="$(sha256sum "$tmp" 2>/dev/null | awk '{print $1}')"
        if [[ ! "$expected" =~ ^[0-9a-f]{64}$ ]] || [[ "$expected" != "$actual" ]]; then
            rm -f "$tmp"
            error "Checksum mismatch: ${src} is not the published release and was not installed."
        fi
        success "Checksum verified."
        if [[ ! -f "${src}.sig" ]]; then
            warn "No ${src}.sig next to the binary: only its checksum was checked. Copy the release's .sig file too to check InfraFence's signature."
        elif ! command -v openssl &>/dev/null || ! command -v base64 &>/dev/null; then
            rm -f "$tmp"
            error "openssl and base64 are needed to check ${src}.sig. Install them, then run the installer again."
        elif ! signature_matches "$tmp" "${src}.sig"; then
            rm -f "$tmp"
            error "The release signature does not match: ${src} was not signed by InfraFence and was not installed."
        else
            success "Release signature verified."
        fi
    fi
    chmod +x "$tmp"
    DOWNLOADED_BINARY="$tmp"
}

# write_standalone_config writes config.json for an agent with no dashboard:
# the policy given with --policy (checked by the new binary first), else
# monitor mode (detection only, no bans) until the administrator edits it.
# An existing standalone config is kept; a dashboard registration is never
# overwritten.
write_standalone_config() {
    local cfg="${CONFIG_DIR}/config.json" bin="${1:-${INSTALL_DIR}/${BINARY_NAME}}" policy tmp
    if [[ -f "$cfg" ]]; then
        if [[ "$(cat "$cfg")" =~ \"standalone\"[[:space:]]*:[[:space:]]*true ]]; then
            [[ -n "$POLICY_FILE" ]] && warn "Existing standalone config kept: --policy not applied (edit the \"policy\" key of ${cfg})."
            info "Existing standalone config kept at ${cfg}"
            return 0
        fi
        error "${cfg} registers this server with a dashboard: not replaced by a standalone config. Uninstall first (--uninstall) to switch."
    fi
    if [[ -n "$POLICY_FILE" ]]; then
        "$bin" policy check "$POLICY_FILE" || error "The policy in ${POLICY_FILE} was refused (above): nothing was configured."
        policy="$(cat "$POLICY_FILE")"
    else
        policy='{"mode": "monitor"}'
    fi
    mkdir -p "$CONFIG_DIR"
    chmod 750 "$CONFIG_DIR"
    tmp="$(mktemp "${CONFIG_DIR}/.config.json.XXXXXX")"
    printf '{\n  "standalone": true,\n  "policy": %s\n}\n' "$policy" > "$tmp"
    chmod 600 "$tmp"
    if ! INFRAFENCE_CONFIG="$tmp" "$bin" policy check >/dev/null; then
        rm -f -- "$tmp"
        error "The standalone config could not be written correctly: nothing was configured."
    fi
    mv -f -- "$tmp" "$cfg"
    success "Standalone config written to ${cfg}"
}

install_binary() {
    mv "$DOWNLOADED_BINARY" "${INSTALL_DIR}/${BINARY_NAME}"
    success "Binary installed at ${INSTALL_DIR}/${BINARY_NAME}"
}

# run_preflight runs the new binary's read-only host scan and shows it.
# Nothing is changed on the host by this step.
run_preflight() {
    info "Checking this server before changing anything (read-only)..."
    "$DOWNLOADED_BINARY" preflight 2>/dev/null | sed 's/^/    /' || true
    PREFLIGHT_JSON="$("$DOWNLOADED_BINARY" preflight --json 2>/dev/null || true)"
}

# maybe_install_ipset installs ipset (a small userspace tool, no daemon, no
# configuration) when preflight says it's safe; InfraFence needs it for large
# ban lists, threat-feed and country blocking. --no-ipset skips it.
maybe_install_ipset() {
    command -v ipset &>/dev/null && return 0
    if [[ "$NO_IPSET" == true ]]; then
        warn "Skipping ipset (--no-ipset): bans use individual iptables rules, feed/country blocking is detection-only."
        return 0
    fi
    # A string match, not "echo | grep -q": under pipefail grep -q quits at
    # the first match and echo can then die of SIGPIPE, failing the test.
    if [[ "$PREFLIGHT_JSON" != *'"ipset_install_safe": true'* ]]; then
        warn "Not installing ipset now (no package manager, or a package operation is running). Install it later for full blocking."
        return 0
    fi
    info "Installing ipset (needed for large ban lists and feed/country blocking)..."
    if install_packages ipset; then
        success "ipset installed."
    else
        warn "Could not install ipset (${PKG_ERROR}) — continuing without it."
    fi
}

# ─── Registration ──────────────────────────────────────────────────────────────
prompt_config() {
    # Always non-interactive — this install is documented and marketed as
    # "one command, zero configuration", so it must never pause waiting for
    # input, even when a real terminal is attached (an operator pasting the
    # one-liner over SSH has a real tty, and would hit an unexpected pause
    # here otherwise — confirmed on a real install). Override via
    # INFRAFENCE_SERVER_URL / INFRAFENCE_AGENT_NAME if you need something
    # other than the defaults; there is no interactive fallback.
    local server_url="${INFRAFENCE_SERVER_URL:-https://infrafence.com}"
    server_url="${server_url%/}" # strip trailing slash

    local agent_name="${INFRAFENCE_AGENT_NAME:-$(hostname -s)}"

    echo "$server_url"$'\n'"$agent_name"
}

register_agent() {
    local server_url="$1"
    local agent_name="$2"
    local install_token="$3"

    info "Registering agent '${agent_name}' with ${server_url}..."

    # The token goes on stdin, never on the command line (any local user
    # can read the process list).
    if ! printf '%s\n' "$install_token" | INFRAFENCE_CONFIG="${CONFIG_DIR}/config.json" \
        "${INSTALL_DIR}/${BINARY_NAME}" register --token-stdin "$server_url" "$agent_name"; then
        local os_info
        os_info="$(collect_system_info)"
        echo ""
        echo -e "${RED}${BOLD}  ✗ Registration failed${NC}"
        echo -e "  ──────────────────────"
        echo ""
        echo -e "  Could not register agent '${agent_name}' with ${server_url}"
        echo ""
        echo -e "  Common causes:"
        echo -e "  • Invalid or expired install token"
        echo -e "  • Server URL is unreachable"
        echo -e "  • Server limit reached for your plan"
        echo ""
        echo -e "  ${BOLD}If the problem persists, see the troubleshooting guide or write to support@infrafence.com:${NC}"
        echo -e "  ${CYAN}https://infrafence.com/docs/troubleshooting${NC}"
        echo ""
        echo -e "  Please include this info:"
        echo -e "  ┌──────────────────────────────────────"
        echo -e "  │ OS:   ${os_info}"
        echo -e "  │ Arch: $(uname -m)"
        echo -e "  │ Kernel: $(uname -r)"
        echo -e "  │ Server: ${server_url}"
        echo -e "  │ Error: Registration failed"
        echo -e "  └──────────────────────────────────────"
        echo ""
        report_status "register_failed" "Registration failed with ${server_url}"
        exit 1
    fi

    success "Agent registered. Token saved to ${CONFIG_DIR}/config.json"
    report_status "register_ok"
}

# ─── Service install ──────────────────────────────────────────────────────────
# resolve_fips_mode turns FIPS_MODE "keep" (neither --fips nor --no-fips)
# into the current state: on when an earlier --fips set it up.
resolve_fips_mode() {
    if [[ "$FIPS_MODE" == keep ]]; then
        if grep -qs 'fips140=on' "$FIPS_DROPIN" "/etc/init/${SERVICE_NAME}.conf" "/etc/init.d/${SERVICE_NAME}"; then
            FIPS_MODE="on"
        else
            FIPS_MODE="off"
        fi
    fi
    if [[ "$FIPS_MODE" == on ]]; then
        info "FIPS 140-3 mode: on (the service runs with GODEBUG=fips140=on)"
    fi
}

install_service() {
    local auth_log
    auth_log="$(detect_auth_log)"
    resolve_fips_mode

    # Install recovery script for systemd (auto-heals corrupted binaries)
    if [[ "$INIT_SYSTEM" == "systemd" ]]; then
        install_recovery_script
    fi

    # A ruleset saved while the agent runs (netfilter-persistent save,
    # service iptables save, HestiaCP) references the agent's ipsets, and
    # its restore at boot fails as a whole until they exist: a small unit
    # (or if-pre-up.d hook without systemd) creates them, empty, first.
    "${INSTALL_DIR}/${BINARY_NAME}" boot-sets --install \
        || warn "Could not install infrafence-ipsets.service: a saved iptables ruleset may not restore at boot."

    case "$INIT_SYSTEM" in
        systemd)
            install_service_systemd "$auth_log"
            ;;
        upstart)
            install_service_upstart "$auth_log"
            ;;
        sysvinit)
            install_service_sysvinit "$auth_log"
            ;;
    esac
}

install_recovery_script() {
    info "Installing recovery script..."
    cat > "${INSTALL_DIR}/infrafence-agent-recover.sh" <<'RECOVEREOF'
#!/usr/bin/env bash
# InfraFence Agent Recovery Script
# Called by systemd ExecStartPre to verify the binary before starting.
# If the binary is corrupted or missing, attempts recovery:
#   1. Restore from backup (.bak)
#   2. Download fresh binary from GitHub releases

BINARY="/usr/local/bin/infrafence-agent"
BACKUP="/usr/local/bin/infrafence-agent.bak"
GITHUB_REPO="infrafence/infrafence-agent"
RELEASE_URL="https://github.com/${GITHUB_REPO}/releases/latest/download"
STATE_DIR="/var/lib/infrafence"
MARKER="${STATE_DIR}/agent-recovered"
CRASH_COUNT="${STATE_DIR}/agent-crash-count"

log_msg() {
    if command -v systemd-cat >/dev/null 2>&1; then
        echo "[infrafence-recover] $*" | systemd-cat -t infrafence-agent -p info
    fi
    echo "[infrafence-recover] $*"
}

detect_arch() {
    case "$(uname -m)" in
        x86_64)        echo "amd64" ;;
        aarch64|arm64) echo "arm64" ;;
        *)             echo "amd64" ;;
    esac
}

verify_binary() {
    local bin="$1"
    [[ -f "$bin" ]] || return 1
    [[ -x "$bin" ]] || return 1
    timeout 10 "$bin" check >/dev/null 2>&1
}

restore_from_backup() {
    [[ -f "$BACKUP" ]] || return 1
    if verify_binary "$BACKUP"; then
        log_msg "restoring from backup $BACKUP"
        cp "$BACKUP" "${BINARY}.recover"
        chmod 755 "${BINARY}.recover"
        mv "${BINARY}.recover" "$BINARY"
        if verify_binary "$BINARY"; then
            log_msg "backup restore successful"
            mkdir -p -m 700 "$STATE_DIR" && echo "backup" > "$MARKER"
            rm -f "$CRASH_COUNT"
            return 0
        fi
    fi
    return 1
}

download_fresh() {
    # Only a binary signed by InfraFence is installed: checksum and signature
    # are both required, and without openssl nothing is downloaded.
    command -v curl >/dev/null 2>&1 || return 1
    if ! command -v openssl >/dev/null 2>&1 || ! command -v base64 >/dev/null 2>&1; then
        log_msg "openssl/base64 not available: can't verify a downloaded binary, not downloading"
        return 1
    fi
    local arch
    arch="$(detect_arch)"
    local url="${RELEASE_URL}/infrafence-agent-linux-${arch}"
    local dir
    dir="$(mktemp -d)" || return 1
    local tmp="${dir}/infrafence-agent"

    log_msg "downloading fresh binary from ${url}"

    if ! curl -fsSL --connect-timeout 15 --max-time 120 -o "$tmp" "$url" 2>/dev/null \
       || ! curl -fsSL --connect-timeout 10 --max-time 30 -o "${dir}/sha256" "${url}.sha256" 2>/dev/null \
       || ! curl -fsSL --connect-timeout 10 --max-time 30 -o "${dir}/sig" "${url}.sig" 2>/dev/null; then
        rm -rf "$dir"
        log_msg "download failed"
        return 1
    fi

    local expected actual
    expected="$(awk '{print $1}' "${dir}/sha256")"
    actual="$(sha256sum "$tmp" | awk '{print $1}')"
    if [[ -z "$expected" || "$expected" != "$actual" ]]; then
        log_msg "checksum mismatch — aborting download recovery"
        rm -rf "$dir"
        return 1
    fi

    cat > "${dir}/key.pub" <<'KEYEOF'
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAERVH98zew+vZQGObB+mbYnSxnyX0u
4nMAv78ZY/KNi7ko3VA7rigdf7lVoW9ndgov5Xt/fl2xQDzBhB5ZGIsDBQ==
-----END PUBLIC KEY-----
KEYEOF
    if ! base64 -d < "${dir}/sig" > "${dir}/sig.der" 2>/dev/null \
       || ! openssl dgst -sha256 -verify "${dir}/key.pub" -signature "${dir}/sig.der" "$tmp" >/dev/null 2>&1; then
        log_msg "release signature invalid — aborting download recovery"
        rm -rf "$dir"
        return 1
    fi
    log_msg "checksum and release signature verified"

    chmod 755 "$tmp"

    if ! verify_binary "$tmp"; then
        rm -rf "$dir"
        log_msg "downloaded binary failed verification"
        return 1
    fi

    cp "$tmp" "${BINARY}.recover" && chmod 755 "${BINARY}.recover" && mv "${BINARY}.recover" "$BINARY"
    rm -rf "$dir"
    log_msg "fresh binary installed successfully"
    mkdir -p -m 700 "$STATE_DIR" && echo "download" > "$MARKER"
    rm -f "$CRASH_COUNT"
    return 0
}

# --- Main ---
if verify_binary "$BINARY"; then
    exit 0
fi

log_msg "binary verification failed — attempting recovery"

if restore_from_backup; then
    exit 0
fi

if download_fresh; then
    exit 0
fi

log_msg "all recovery methods failed — manual intervention needed"
# Exit 0 anyway — if we exit 1, systemd won't attempt to start at all.
exit 0
RECOVEREOF

    chmod +x "${INSTALL_DIR}/infrafence-agent-recover.sh"
    success "Recovery script installed at ${INSTALL_DIR}/infrafence-agent-recover.sh"
}

install_service_systemd() {
    local auth_log="$1"
    local service_file="/etc/systemd/system/${SERVICE_NAME}.service"
    info "Installing systemd service..."

    # If bootstrap_ssl injected a CA bundle (e.g. CentOS 7), bake SSL_CERT_FILE into the unit.
    # systemd services do not inherit shell exports, so we must declare it explicitly.
    local ssl_ca_env="${_SSL_CA_ENV:-}"

    # Memory ceiling: a runaway agent (or a YARA scan it runs) is restarted
    # by systemd instead of pressing on the host's memory. A busy server runs
    # the agent in 100-310 MB. systemd before 231 (CentOS 7) knows only
    # MemoryLimit=. The agent adds the same lines to units installed before.
    local mem_limits=$'MemoryHigh=1G\nMemoryMax=2G'
    local sd_version
    sd_version=$(systemctl --version 2>/dev/null | awk 'NR==1 && $1=="systemd" {print $2+0}')
    if [[ -n "$sd_version" && "$sd_version" -gt 0 && "$sd_version" -lt 231 ]]; then
        mem_limits="MemoryLimit=2G"
    fi

    cat > "$service_file" <<EOF
[Unit]
Description=InfraFence Security Agent
Documentation=https://infrafence.com/docs
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStartPre=${INSTALL_DIR}/infrafence-agent-recover.sh
ExecStart=${INSTALL_DIR}/${BINARY_NAME} start
${mem_limits}
Restart=always
RestartSec=10
StandardOutput=journal
StandardError=journal
SyslogIdentifier=${SERVICE_NAME}
Environment=INFRAFENCE_CONFIG=${CONFIG_DIR}/config.json
Environment=AUTH_LOG_PATH=${auth_log}
${ssl_ca_env}

# Security hardening
NoNewPrivileges=no
PrivateTmp=yes
ProtectSystem=false
ProtectHome=no

[Install]
WantedBy=multi-user.target
EOF

    if [[ "$FIPS_MODE" == on ]]; then
        mkdir -p "$FIPS_DROPIN_DIR"
        cat > "$FIPS_DROPIN" <<EOF
# Written by install.sh --fips: FIPS 140-3 mode (install.sh --no-fips removes it).
[Service]
Environment=GODEBUG=fips140=on
EOF
    else
        rm -f "$FIPS_DROPIN"
        rmdir "$FIPS_DROPIN_DIR" 2>/dev/null || true
    fi

    systemctl daemon-reload
    systemctl enable "${SERVICE_NAME}"

    if [[ "$INSTALL_ONLY" == true ]]; then
        success "Service installed and enabled (not started — no token configured)."
    else
        # restart, not start: on a server that's already running this service
        # (the update path), `start` on an already-active unit is a no-op —
        # the binary on disk gets replaced but the running process, still the
        # old one in memory, never picks it up. restart is safe either way.
        systemctl restart "${SERVICE_NAME}"
        success "Service enabled and started."
    fi
}

install_service_upstart() {
    local auth_log="$1"
    local conf_file="/etc/init/${SERVICE_NAME}.conf"
    local UPSTART_FIPS_ENV=""
    [[ "$FIPS_MODE" == on ]] && UPSTART_FIPS_ENV="env GODEBUG=fips140=on"
    info "Installing Upstart service..."

    cat > "$conf_file" <<EOF
description "InfraFence Security Agent"

start on runlevel [2345]
stop on runlevel [!2345]

respawn
respawn limit 10 30

env INFRAFENCE_CONFIG=${CONFIG_DIR}/config.json
env AUTH_LOG_PATH=${auth_log}
${_SSL_CA_ENV:+env SSL_CERT_FILE=${CONFIG_DIR}/ca-bundle.pem}
${UPSTART_FIPS_ENV}

exec ${INSTALL_DIR}/${BINARY_NAME} start
EOF

    if [[ "$INSTALL_ONLY" == true ]]; then
        success "Service installed (not started — no token configured)."
    else
        # stop-then-start, not a bare start: on the update path the job is
        # already running, and `initctl start` on an already-running job
        # fails outright (which the old `|| true` just silently swallowed,
        # leaving the old binary running in memory indefinitely).
        initctl stop "${SERVICE_NAME}" >/dev/null 2>&1 || true
        initctl start "${SERVICE_NAME}"
        success "Service started."
    fi
}

install_service_sysvinit() {
    local auth_log="$1"
    local init_script="/etc/init.d/${SERVICE_NAME}"
    info "Installing SysVinit service..."

    cat > "$init_script" <<'INITEOF'
#!/bin/sh
### BEGIN INIT INFO
# Provides:          infrafence-agent
# Required-Start:    $network $remote_fs
# Required-Stop:     $network $remote_fs
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Description:       InfraFence Security Agent
### END INIT INFO

DAEMON=INSTALL_DIR_PLACEHOLDER/infrafence-agent
PIDFILE=/var/run/infrafence-agent.pid
export INFRAFENCE_CONFIG=CONFIG_DIR_PLACEHOLDER/config.json
export AUTH_LOG_PATH=AUTH_LOG_PLACEHOLDER
[ -f CONFIG_DIR_PLACEHOLDER/ca-bundle.pem ] && export SSL_CERT_FILE=CONFIG_DIR_PLACEHOLDER/ca-bundle.pem
#FIPS_ENV

case "$1" in
    start)
        echo "Starting infrafence-agent..."
        start-stop-daemon --start --background --make-pidfile --pidfile "$PIDFILE" --exec "$DAEMON" -- start
        ;;
    stop)
        echo "Stopping infrafence-agent..."
        start-stop-daemon --stop --pidfile "$PIDFILE" --retry 10
        rm -f "$PIDFILE"
        ;;
    restart)
        $0 stop
        $0 start
        ;;
    status)
        if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
            echo "infrafence-agent is running (PID $(cat "$PIDFILE"))"
        else
            echo "infrafence-agent is not running"
            exit 1
        fi
        ;;
    *)
        echo "Usage: $0 {start|stop|restart|status}"
        exit 1
        ;;
esac
INITEOF

    # Replace placeholders
    sed -i "s|INSTALL_DIR_PLACEHOLDER|${INSTALL_DIR}|g" "$init_script"
    sed -i "s|CONFIG_DIR_PLACEHOLDER|${CONFIG_DIR}|g" "$init_script"
    sed -i "s|AUTH_LOG_PLACEHOLDER|${auth_log}|g" "$init_script"
    if [[ "$FIPS_MODE" == on ]]; then
        sed -i 's|^#FIPS_ENV$|export GODEBUG=fips140=on|' "$init_script"
    else
        sed -i '/^#FIPS_ENV$/d' "$init_script"
    fi

    chmod +x "$init_script"
    update-rc.d "${SERVICE_NAME}" defaults 2>/dev/null || true

    if [[ "$INSTALL_ONLY" == true ]]; then
        success "Service installed (not started — no token configured)."
    else
        # restart, not start: on the update path the daemon is already
        # running, and the init script's own `start` case doesn't check for
        # that — it would leave the old binary running in memory untouched.
        "$init_script" restart
        success "Service started."
    fi
}

check_service() {
    sleep 2
    case "$INIT_SYSTEM" in
        systemd)
            if systemctl is-active --quiet "${SERVICE_NAME}"; then
                success "Agent is running!"
                report_status "service_started"
                echo ""
                # head may stop reading early (SIGPIPE under pipefail): only a display.
                systemctl status "${SERVICE_NAME}" --no-pager -l | head -15 || true
            else
                warn "Service may not have started correctly. Check logs:"
                echo "  journalctl -u ${SERVICE_NAME} -n 50 --no-pager"
                report_status "service_failed" "systemd service not active"
            fi
            ;;
        upstart)
            if [[ "$(initctl status "${SERVICE_NAME}" 2>/dev/null)" == *running* ]]; then
                success "Agent is running!"
                report_status "service_started"
                initctl status "${SERVICE_NAME}"
            else
                warn "Service may not have started correctly. Check logs:"
                echo "  cat /var/log/syslog | grep ${SERVICE_NAME}"
                report_status "service_failed" "upstart service not running"
            fi
            ;;
        sysvinit)
            if "/etc/init.d/${SERVICE_NAME}" status 2>/dev/null; then
                success "Agent is running!"
                report_status "service_started"
            else
                warn "Service may not have started correctly. Check logs:"
                echo "  cat /var/log/syslog | grep ${SERVICE_NAME}"
                report_status "service_failed" "sysvinit service not running"
            fi
            ;;
    esac
}

# ─── Uninstall ─────────────────────────────────────────────────────────────────
uninstall() {
    info "Uninstalling InfraFence Agent..."

    # Stop the agent first: while it runs, its firewall guard would put the
    # chains back right after the cleanup below removes them.
    if command -v systemctl &>/dev/null; then
        systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
    fi
    if command -v initctl &>/dev/null; then
        initctl stop "${SERVICE_NAME}" 2>/dev/null || true
    fi
    if [[ -f "/etc/init.d/${SERVICE_NAME}" ]]; then
        "/etc/init.d/${SERVICE_NAME}" stop 2>/dev/null || true
    fi

    # Remove every change the agent made to the host (firewall chains and
    # sets, closed ports, egress blocks, web-server UA blocking, ModSecurity
    # includes) while the binary that knows how is still here.
    if [[ -x "${INSTALL_DIR}/${BINARY_NAME}" ]]; then
        "${INSTALL_DIR}/${BINARY_NAME}" uninstall --clean \
            || warn "Some InfraFence changes could not be removed — see the messages above."
    fi

    # Try all init systems — safe even if only one is present
    if command -v systemctl &>/dev/null; then
        systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
        systemctl disable "${SERVICE_NAME}" 2>/dev/null || true
        rm -f "/etc/systemd/system/${SERVICE_NAME}.service"
        rm -f "$FIPS_DROPIN"
        rmdir "$FIPS_DROPIN_DIR" 2>/dev/null || true
        systemctl disable infrafence-ipsets.service 2>/dev/null || true
        rm -f /etc/systemd/system/infrafence-ipsets.service
        systemctl daemon-reload 2>/dev/null || true
    fi
    if command -v initctl &>/dev/null; then
        initctl stop "${SERVICE_NAME}" 2>/dev/null || true
        rm -f "/etc/init/${SERVICE_NAME}.conf"
    fi
    if [[ -f "/etc/init.d/${SERVICE_NAME}" ]]; then
        "/etc/init.d/${SERVICE_NAME}" stop 2>/dev/null || true
        update-rc.d -f "${SERVICE_NAME}" remove 2>/dev/null || true
        rm -f "/etc/init.d/${SERVICE_NAME}"
    fi

    rm -f "${INSTALL_DIR}/${BINARY_NAME}"
    rm -f "${INSTALL_DIR}/${BINARY_NAME}.bak"
    rm -f "${INSTALL_DIR}/infrafence-agent-recover.sh"
    rm -f /etc/network/if-pre-up.d/infrafence-ipsets  # creates the agent's ipsets at boot without systemd
    rm -f /var/lib/infrafence/boot-sets-installed /var/lib/infrafence/boot-sets-notice  # the boot unit was installed once; its last notice
    rm -f /var/lib/infrafence/agent-crash-count /var/lib/infrafence/agent-recovered
    rm -f /var/lib/infrafence/firewall-state.json  # saved closed ports / egress blocks
    rm -f /var/lib/infrafence/egress-destinations.json  # destinations this server connects to (approval before blocking them)
    rm -f /var/lib/infrafence/db-clients.json  # regular clients of the database/admin ports (never cut off)
    rm -f /var/lib/infrafence/ssh-automation.json  # recurring SSH automation logins (key, address, times)
    rm -f /var/lib/infrafence/ssh-logins.json  # SSH logins of the last 30 days (never banned)
    rm -f /var/lib/infrafence/panel-state.json     # bans lifted / addresses allowed from WHM or Plesk
    rm -f /var/lib/infrafence/protection-state.json /var/lib/infrafence/protection-state.json.corrupt  # last known bans, allow list, country blocks
    rm -f /var/lib/infrafence/trust-state.json     # trust badge verification files written (removed by "uninstall --clean")
    rm -f /var/lib/infrafence/sync-cache.json /var/lib/infrafence/sync-cache.json.corrupt  # last sync of this agent (rules, settings)
    rm -f /var/lib/infrafence/unsent-events.json /var/lib/infrafence/status.json  # events not delivered at shutdown; local status
    if [ -d /var/lib/infrafence/event-journal ] && [ ! -L /var/lib/infrafence/event-journal ]; then
        rm -rf /var/lib/infrafence/event-journal  # events not delivered yet (journal)
    fi
    rm -f /etc/motd.d/infrafence  # login notice while protection is switched off
    rm -f /run/infrafence/panel.sock && rmdir /run/infrafence 2>/dev/null || true
    rm -f /tmp/infrafence-agent-crash-count /tmp/infrafence-agent-recovered  # before v1.0.29
    rm -rf "$CONFIG_DIR"

    success "InfraFence Agent uninstalled."
}

# ─── Main ──────────────────────────────────────────────────────────────────────
main() {
    parse_args "$@"

    # Require install token unless --install-only, --dry-run (it registers
    # nothing), or this server is already registered and --force-register
    # wasn't passed (re-running the same one-liner to update just reinstalls
    # the binary/service and keeps the existing registration — no token
    # needed for that path).
    local already_registered=false
    [[ -f "${CONFIG_DIR}/config.json" ]] && already_registered=true
    if [[ "$STANDALONE" != true ]] && [[ "$INSTALL_ONLY" != true ]] && [[ "$DRY_RUN" != true ]] && [[ -z "$INSTALL_TOKEN" ]]; then
        if [[ "$already_registered" != true ]] || [[ "$FORCE_REGISTER" == true ]]; then
            error "Install token is required. Usage: curl -fsSL .../install.sh | sudo bash -s -- --token <TOKEN>"
        fi
    fi

    if [[ "$STANDALONE" == true ]] && [[ -f "${CONFIG_DIR}/config.json" ]] \
        && [[ ! "$(cat "${CONFIG_DIR}/config.json")" =~ \"standalone\"[[:space:]]*:[[:space:]]*true ]]; then
        error "This server is registered with a dashboard (${CONFIG_DIR}/config.json): not switched to standalone. Uninstall first (--uninstall) to switch."
    fi

    echo ""
    echo -e "${BOLD}  InfraFence Agent Installer${NC}"
    echo    "  ─────────────────────────"
    echo ""

    trap on_exit EXIT
    check_root
    check_os
    detect_init
    report_status "started"
    INSTALL_PHASE="ssl"
    [[ -n "$LOCAL_BINARY" ]] || bootstrap_ssl

    local arch
    arch="$(detect_arch)"
    info "Detected: Linux ${arch}"

    INSTALL_PHASE="deps"
    check_deps

    # Create config directory
    if [[ "$DRY_RUN" != true ]]; then
        mkdir -p "$CONFIG_DIR"
        chmod 750 "$CONFIG_DIR"
    fi

    # Download binary (to a temp file) and scan the host before changing it
    INSTALL_PHASE="download"
    if [[ -n "$LOCAL_BINARY" ]]; then
        use_local_binary
    else
        download_binary "$arch"
    fi
    INSTALL_PHASE="preflight"
    [[ "$DRY_UNVERIFIED" == true ]] || run_preflight
    if [[ -n "$POLICY_FILE" ]] && [[ "$DRY_UNVERIFIED" != true ]] && ! "$DOWNLOADED_BINARY" policy check "$POLICY_FILE"; then
        rm -f "$DOWNLOADED_BINARY"
        error "The policy in ${POLICY_FILE} was refused (above): nothing was installed."
    fi

    if [[ "$DRY_RUN" == true ]]; then
        # Not verified (no openssl): already deleted.
        [[ "$DRY_UNVERIFIED" == true ]] || rm -f "$DOWNLOADED_BINARY"
        echo ""
        echo -e "${BOLD}  Dry run — nothing was installed or changed.${NC}"
        echo "  A real run would:"
        [[ -n "${DRY_MISSING:-}" ]] && echo "    • install/set up: ${DRY_MISSING}"
        echo "    • install ${INSTALL_DIR}/${BINARY_NAME} and the ${SERVICE_NAME} service"
        [[ "$INIT_SYSTEM" == systemd ]] \
            && echo "    • install infrafence-ipsets.service (creates the agent's ipsets at boot, so a saved iptables ruleset restores)"
        command -v ipset &>/dev/null || [[ "$NO_IPSET" == true ]] \
            || echo "    • install the ipset package (skip with --no-ipset)"
        echo "    • create the INFRAFENCE firewall chains (jumped to from INPUT, and DOCKER-USER if present)"
        [[ "$FIPS_MODE" == on ]] \
            && echo "    • run the agent in FIPS 140-3 mode (GODEBUG=fips140=on)"
        if [[ "$STANDALONE" == true ]]; then
            echo "    • write a standalone config (no dashboard): ${POLICY_FILE:-monitor mode, detection only}"
        elif [[ "$INSTALL_ONLY" == true ]]; then
            :
        elif [[ -z "$INSTALL_TOKEN" ]] && { [[ "$already_registered" != true ]] || [[ "$FORCE_REGISTER" == true ]]; }; then
            echo "    • register this server with your InfraFence dashboard (a real run needs --token <TOKEN>)"
        elif [[ "$already_registered" != true ]] || [[ "$FORCE_REGISTER" == true ]]; then
            echo "    • register this server with your InfraFence dashboard"
        else
            echo "    • keep this server's existing registration"
        fi
        echo "  Web server config changes and inbound threat-feed blocking stay off until enabled in the dashboard."
        echo ""
        exit 0
    fi

    INSTALL_PHASE="ipset"
    maybe_install_ipset
    INSTALL_PHASE="install"
    install_binary

    # --standalone: no dashboard, no registration (docs/airgapped.md)
    if [[ "$STANDALONE" == true ]]; then
        INSTALL_PHASE="config"
        write_standalone_config
        INSTALL_PHASE="service"
        install_service
        check_service
        echo ""
        echo -e "${GREEN}${BOLD}  InfraFence Agent installed in standalone mode (no dashboard).${NC}"
        echo ""
        [[ -z "$POLICY_FILE" ]] \
            && echo "  Monitor mode: it detects and logs, bans nothing. Set \"mode\": \"protect\" in the \"policy\" of ${CONFIG_DIR}/config.json."
        echo "  Check a policy:  ${BINARY_NAME} policy check"
        echo "  Status:          ${BINARY_NAME} status"
        echo "  Updates:         ${BINARY_NAME} bundle import <file>.ifbundle"
        echo ""
        exit 0
    fi

    # --install-only: install binary + systemd service, skip registration
    if [[ "$INSTALL_ONLY" == true ]]; then
        install_service
        echo ""
        echo -e "${GREEN}${BOLD}  InfraFence Agent installed (binary only).${NC}"
        echo ""
        echo "  To activate, register with your InfraFence token:"
        echo "    ${BINARY_NAME} register https://infrafence.com <AGENT_NAME> <TOKEN>"
        case "$INIT_SYSTEM" in
            systemd)  echo "    systemctl start ${SERVICE_NAME}" ;;
            upstart)  echo "    initctl start ${SERVICE_NAME}" ;;
            sysvinit) echo "    /etc/init.d/${SERVICE_NAME} start" ;;
        esac
        echo ""
        echo "  Get your token at: https://infrafence.com/add-server"
        echo ""
        exit 0
    fi

    # Already installed? Keep the existing registration by default — this
    # script is documented and marketed as "one command, zero configuration"
    # and must never pause waiting for input, even with a real terminal
    # attached (see the non-interactive prompt_config fix above for the same
    # reasoning). Re-registering requires an explicit --force-register flag.
    if [[ -f "${CONFIG_DIR}/config.json" ]] && [[ "$FORCE_REGISTER" != true ]]; then
        warn "Existing config found at ${CONFIG_DIR}/config.json — keeping current registration (pass --force-register to re-register)."
        INSTALL_PHASE="service"
        install_service
        check_service
        exit 0
    fi

    # Get server URL and agent name
    local config
    config="$(prompt_config)"
    local server_url agent_name
    # First and last line, without a pipe (pipefail and SIGPIPE).
    server_url="${config%%$'\n'*}"
    agent_name="${config##*$'\n'}"

    # Register with install token
    INSTALL_PHASE="register"
    register_agent "$server_url" "$agent_name" "$INSTALL_TOKEN"

    # Install systemd service
    INSTALL_PHASE="service"
    install_service

    # Verify
    check_service

    echo ""
    echo -e "${GREEN}${BOLD}  InfraFence Agent installed successfully!${NC}"
    echo ""
    echo "  Useful commands:"
    case "$INIT_SYSTEM" in
        systemd)
            echo "    systemctl status ${SERVICE_NAME}"
            echo "    journalctl -u ${SERVICE_NAME} -f"
            ;;
        upstart)
            echo "    initctl status ${SERVICE_NAME}"
            echo "    tail -f /var/log/syslog | grep ${SERVICE_NAME}"
            ;;
        sysvinit)
            echo "    /etc/init.d/${SERVICE_NAME} status"
            echo "    tail -f /var/log/syslog | grep ${SERVICE_NAME}"
            ;;
    esac
    echo "    ${BINARY_NAME} --help"
    echo ""
}

# INFRAFENCE_INSTALL_SOURCE_ONLY: the tests load the functions only.
[[ -n "${INFRAFENCE_INSTALL_SOURCE_ONLY:-}" ]] || main "$@"
