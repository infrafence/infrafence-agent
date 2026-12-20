#!/usr/bin/env bash
# Test of the OPNsense product on ONE real (not emulated) OPNsense 26.x VM,
# Suricata/IDS on, driven over SSH from the operator's machine. Each step
# is a subcommand, so a person decides when to go on; every step prints
# PASS/FAIL lines and keeps its output in ARTIFACTS (default
# ./opnsense-real-vm-<host>/).
#
#   test/opnsense/real-vm.sh root@VM_IP baseline         read only: versions, pf, Suricata, config fingerprint
#   test/opnsense/real-vm.sh root@VM_IP stage [V1 V2]    build V1 and V2 (+ plugin 0.1 / 0.2) into two signed
#                                                        staging repositories IN the VM, served over HTTPS on
#                                                        127.0.0.1:8443 with a throwaway CA (nothing on the Internet)
#   test/opnsense/real-vm.sh root@VM_IP install          the real opnsense-install.sh, with only its key pin set
#                                                        to the staging key and INFRAFENCE_PKG_URL to the staging repo
#   INFRAFENCE_TOKEN=... test/opnsense/real-vm.sh root@VM_IP enrol [DASHBOARD_URL]
#                                                        GUI path (token spool + configd), Learning, WAN only
#   test/opnsense/real-vm.sh root@VM_IP guard            the admin's address and networks are never blocked
#   test/opnsense/real-vm.sh root@VM_IP deadman arm [MIN] | disarm
#                                                        on the VM: empty the InfraFence tables and stop the agent
#                                                        after MIN minutes (default 15) unless disarmed
#   test/opnsense/real-vm.sh root@VM_IP events           sshd and GUI failures, filterlog, a real Suricata alert
#   test/opnsense/real-vm.sh root@VM_IP bans IP...       the addresses banned in the dashboard are in infrafence_bans
#   test/opnsense/real-vm.sh root@VM_IP country CC       infrafence_geo filled for CC, the admin not in it
#   test/opnsense/real-vm.sh root@VM_IP reload           filter reload keeps the tables
#   test/opnsense/real-vm.sh root@VM_IP reboot           tables, rules and agent back after a reboot
#   test/opnsense/real-vm.sh root@VM_IP upgrade          V1 -> V2 from the staging repository
#   test/opnsense/real-vm.sh root@VM_IP uninstall        everything removed, firewall config back to baseline
#   test/opnsense/real-vm.sh root@VM_IP unstage          after uninstall: stop the staging HTTPS server, remove the
#                                                        staging repository config, its key and /root/if-staging
#   test/opnsense/real-vm.sh root@VM_IP rescue           empty the tables, stop and disable the agent (lockout help)
#   test/opnsense/real-vm.sh root@VM_IP drift            compare the firewall config with the baseline
#
# What it may change on the VM: the staging files under /root/if-staging,
# a throwaway CA and an HTTPS server on 127.0.0.1:8443 (staging only), the
# packages os-infrafence and infrafence-agent, the plugin's own settings
# and three aliases (through the plugin), the agent state. It never edits
# rules, other aliases, interfaces or system settings: "drift" checks that
# the config, minus the plugin's own nodes, is byte for byte the baseline.
#
# Needs locally: bash, ssh, scp, Go (stage), python3. On the VM: root SSH
# with a key (System > Settings > Administration), done BEFORE "baseline".
# shellcheck disable=SC2016 # single-quoted commands are expanded on the VM, on purpose
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
T=${1:?usage: $0 root@VM_IP <step> [args]}
step=${2:?step}
shift 2
host=${T#*@}
ART=${ARTIFACTS:-$PWD/opnsense-real-vm-$host}
mkdir -p "$ART"
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*" | tee -a "$ART/results.log"; }
ko() { fail=$((fail + 1)); echo "FAIL: $*" | tee -a "$ART/results.log"; }
info() { printf '\n=== %s\n' "$*" | tee -a "$ART/results.log"; }
SSHOPT=(-o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=15 -o StrictHostKeyChecking=accept-new
  -o ControlMaster=auto -o ControlPath="${TMPDIR:-/tmp}/ifvm-%C" -o ControlPersist=120)
# root's login shell on OPNsense is not sh (the console menu, csh): every
# command goes to /bin/sh on stdin, never through the login shell's parser.
vm() { printf '%s\n' "$*" | ssh "${SSHOPT[@]}" "$T" /bin/sh -s; }
vmsh() { ssh "${SSHOPT[@]}" "$T" /bin/sh -s; } # script on stdin
check() { # check "description" remote-command
  local d=$1
  if vm "$2" >>"$ART/check.log" 2>&1; then ok "$d"; else ko "$d"; fi
}
until_vm() { # until_vm "description" SECONDS remote-command
  local d=$1 end=$((SECONDS + $2))
  while [ $SECONDS -lt $end ]; do
    if vm "$3" >/dev/null 2>&1; then ok "$d"; return 0; fi
    sleep 5
  done
  ko "$d (not within $2 s)"
  return 1
}
finish() {
  echo
  echo "$step: $pass passed, $fail failed (artifacts: $ART)"
  [ "$fail" -eq 0 ]
}
STAGE=/root/if-staging
# The staging CA, for fetch(1) (libfetch) and pkg(8) (libcurl/OpenSSL),
# only in the environment of the staging commands: the system trust store
# is not touched.
CURL_CA="SSL_CA_CERT_FILE=$STAGE/ca.pem CURL_CA_BUNDLE=$STAGE/ca.pem SSL_CERT_FILE=$STAGE/ca.pem"

# The firewall configuration without what the plugin may own: the
# revision stamp, the plugin's settings and its three aliases. Equal
# fingerprints mean nothing else in config.xml changed.
fingerprint() {
  vmsh <<'EOF'
php <<'PHP'
<?php
$d = new DOMDocument(); $d->preserveWhiteSpace = false; $d->load("/conf/config.xml");
$x = new DOMXPath($d);
foreach (["/opnsense/revision", "/opnsense/OPNsense/infrafence",
          "/opnsense/OPNsense/Firewall/Alias/aliases/alias[starts-with(name, 'infrafence_')]"] as $q) {
  foreach (iterator_to_array($x->query($q)) as $n) { $n->parentNode->removeChild($n); }
}
// Every model save stamps its container (e.g. Firewall/Alias) with the save time.
foreach (iterator_to_array($x->query("//@persisted_at")) as $a) { $a->ownerElement->removeAttribute("persisted_at"); }
// The firmware's own list of installed plugins (reinstalled after a config restore).
foreach (iterator_to_array($x->query("/opnsense/system/firmware/plugins")) as $n) {
  $n->textContent = implode(",", array_diff(array_filter(explode(",", $n->textContent)), ["os-infrafence"]));
}
echo hash("sha256", $d->C14N()), "\n";
PHP
EOF
}
# pf rules and tables without the plugin's own.
pf_snapshot() { vm "pfctl -sr 2>/dev/null | grep -v -e infrafence -e 'InfraFence' ; echo ---; pfctl -sn 2>/dev/null; echo ---; pfctl -sT 2>/dev/null | grep -v '^infrafence_'"; }
admin_ip() { vm 'echo ${SSH_CLIENT%% *}'; }

case $step in
baseline)
  info "baseline (read only)"
  vm 'opnsense-version; freebsd-version -k; uname -m; opnsense-version -n' | tee "$ART/version.txt"
  check "this is OPNsense 26.x" "opnsense-version -v | grep -q '^26\\.'"
  check "pf enabled" "pfctl -si | grep -q 'Status: Enabled'"
  check "Suricata running" "pgrep -q suricata"
  vm 'configctl ids status 2>/dev/null; grep -o "<mode>[a-z]*</mode>\|<ips>[01]</ips>" /conf/config.xml | head -3; ls -l /var/log/suricata/eve.json' >"$ART/ids.txt" 2>&1 || true
  check "Suricata writes eve.json" "test -s /var/log/suricata/eve.json"
  check "no InfraFence installed yet" "! pkg info -e os-infrafence && ! pkg info -e infrafence-agent"
  check "anti-lockout rule present (or disabled on purpose: see pf-rules)" "grep -qi 'anti-lockout' /tmp/rules.debug"
  ip=$(admin_ip); echo "admin address seen by the VM: $ip" | tee "$ART/admin-ip.txt"
  fingerprint >"$ART/config.fingerprint"
  pf_snapshot >"$ART/pf-baseline.txt"
  vm 'pfctl -sr' >"$ART/pf-rules-baseline.txt" 2>&1 || true
  vm 'cp -p /conf/config.xml /root/config.xml.before-infrafence && echo saved /root/config.xml.before-infrafence'
  echo "config fingerprint $(cat "$ART/config.fingerprint")"
  ;;

stage)
  v1=${1:-1.0.51} v2=${2:-1.0.52}
  info "staging repositories $v1 (plugin 0.1) and $v2 (plugin 0.2), in the VM"
  w=$(mktemp -d)
  trap 'rm -rf -- "$w"' EXIT
  arch=$(vm 'uname -m')
  case $arch in amd64) goarch=amd64 pkgarch=amd64 ;; arm64) goarch=arm64 pkgarch=aarch64 ;; *) echo "arch $arch?" >&2; exit 1 ;; esac
  for v in "$v1" "$v2"; do
    (cd "$repo" && CGO_ENABLED=0 GOOS=freebsd GOARCH=$goarch go build -trimpath -ldflags "-s -w -X main.version=$v" \
      -o "$w/infrafence-agent-$v" ./cmd/infrafence-agent)
  done
  COPYFILE_DISABLE=1 tar --no-xattrs -C "$repo/packaging" -cf "$w/packaging.tar" opnsense
  cp "$repo/packaging/opnsense/opnsense-install.sh" "$w/"
  cp "$here/real-vm-https.py" "$w/https.py"
  vm "[ -f $STAGE/https.pid ] && pkill -F $STAGE/https.pid; rm -rf $STAGE && mkdir -p $STAGE"
  scp -q "${SSHOPT[@]}" "$w"/* "$T:$STAGE/"
  vmsh <<EOF | tee "$ART/stage.log"
set -e
cd $STAGE
tar -xf packaging.tar && chmod 755 infrafence-agent-*
# A throwaway repository key and CA, only for this test.
openssl genrsa -out repo.key 2048 2>/dev/null && openssl rsa -in repo.key -pubout -out repo.pub 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -keyout tls.key -out ca.pem -days 7 -subj /CN=127.0.0.1 \
  -addext subjectAltName=IP:127.0.0.1 2>/dev/null
for pair in "$v1 0.1 v1" "$v2 0.2 v2"; do
  set -- \$pair
  sh opnsense/build-pkgs.sh -b ./infrafence-agent-\$1 -v \$1 -p \$2 -a $pkgarch -o pkgs-\$3
  mkdir -p www-\$3/keys && cp repo.pub www-\$3/keys/infrafence-repo.pub
  sh opnsense/make-repo.sh -k repo.key -r www-\$3/opnsense -a $pkgarch pkgs-\$3/*.pkg
done
ln -sfn www-v1 www
sha256 -q repo.pub > repo.pub.sha256
# The HTTPS server of the staging repository (127.0.0.1 only).
daemon -p $STAGE/https.pid -o $STAGE/https.log /usr/local/bin/python3 $STAGE/https.py $STAGE/www $STAGE/tls.key $STAGE/ca.pem </dev/null >/dev/null 2>&1
sleep 2
EOF
  check "staging repository served over HTTPS" "$CURL_CA fetch -q -o /dev/null https://127.0.0.1:8443/keys/infrafence-repo.pub"
  check "repository key and two versions built" "ls $STAGE/www-v1/opnsense/*/latest/All/infrafence-agent-$v1.pkg $STAGE/www-v2/opnsense/*/latest/All/infrafence-agent-$v2.pkg"
  echo "$v1 $v2" >"$ART/versions"
  ;;

install)
  info "install with the real opnsense-install.sh (staging key pin, staging URL)"
  vmsh <<EOF | tee "$ART/install.log"
set -e
cd $STAGE
sed "s/^KEY_SHA256=.*/KEY_SHA256=\"\$(cat repo.pub.sha256)\"/" opnsense-install.sh > opnsense-install.staging.sh
diff opnsense-install.sh opnsense-install.staging.sh || true
env INFRAFENCE_PKG_URL=https://127.0.0.1:8443 $CURL_CA sh opnsense-install.staging.sh
EOF
  check "packages installed" "pkg info -e os-infrafence && pkg info -e infrafence-agent"
  check "repository config written" "grep -q 'https://127.0.0.1:8443/opnsense/' /usr/local/etc/pkg/repos/InfraFence.conf"
  check "pinned key installed" "test -s /usr/local/etc/pkg/keys/infrafence.pub"
  check "three aliases in config.xml" "test \$(grep -c '<name>infrafence_' /conf/config.xml) -eq 3"
  check "pf tables declared" "for t in infrafence_bans infrafence_threat infrafence_geo; do pfctl -sT | grep -qx \$t || exit 1; done"
  check "plugin listed by System > Firmware" "test -f /usr/local/opnsense/version/infrafence"
  check "configd knows the actions" "configctl infrafence status >/dev/null"
  check "agent not running before enrolment" "! pgrep -qf 'sbin/infrafence-agent start'"
  "$0" "$T" drift || ko "firewall config changed beyond the plugin's own nodes"
  ;;

enrol)
  url=${1:-}
  : "${INFRAFENCE_TOKEN:?set INFRAFENCE_TOKEN (an install token of a test organization); it is not printed}"
  info "enrol (Learning, WAN only)"
  # The GUI controller's path: settings through the model, the token in a
  # root-only spool file, configd register. The token goes over stdin.
  vm "cd /usr/local/opnsense/mvc && php -r 'require_once \"script/load_phalcon.php\"; \$m = new \\OPNsense\\InfraFence\\General(); \$m->enabled = \"1\"; ${url:+\$m->server_url = \"$url\"; }\$m->mode = \"monitor\"; \$m->interfaces = \"wan\"; \$m->serializeToConfig(); \\OPNsense\\Core\\Config::getInstance()->save();'"
  # The token travels inside the script on stdin (a here-document), never
  # on a command line the VM could log or show in ps.
  { echo 'install -d -m 0750 /var/db/infrafence && umask 077 && cat > /var/db/infrafence/register.token <<"__IFTOKEN__"'
    printf '%s\n' "$INFRAFENCE_TOKEN"; echo __IFTOKEN__; } | vmsh
  check "register via configd" "configctl infrafence register | grep -q '\"status\":\"ok\"'"
  check "token spool removed" "test ! -e /var/db/infrafence/register.token"
  if { echo 'umask 077; cat > /tmp/.if-tok <<"__IFTOKEN__"'; printf '%s\n' "$INFRAFENCE_TOKEN"; echo __IFTOKEN__
    # grep: 0 found (fail), 1 not found (pass), 2 error (fail: nothing was checked)
    echo 'grep -rqsF -f /tmp/.if-tok /conf/config.xml /conf/backup/; r=$?; rm -f /tmp/.if-tok; [ $r -eq 1 ]'; } | vmsh; then
    ok "token not in config.xml or its backups"
  else ko "token found in config.xml or its backups"; fi
  check "agent config is 0600" "stat -f %Lp /usr/local/etc/infrafence/config.json | grep -qx 600"
  vm 'configctl template reload OPNsense/InfraFence; configctl filter reload; configctl infrafence start' >/dev/null 2>&1 || true
  until_vm "agent running" 90 'kill -0 $(cat /var/run/infrafence/agent.pid)'
  check "block-only rules loaded on WAN" "grep -q 'InfraFence: block' /tmp/rules.debug && ! grep 'infrafence' /tmp/rules.debug | grep -q '^pass'"
  vm "grep -n -i infrafence /tmp/rules.debug" >"$ART/rules-infrafence.txt" 2>&1 || true
  until_vm "status reports Learning" 120 "configctl infrafence status | grep -q learning"
  "$0" "$T" guard || true
  "$0" "$T" drift || ko "firewall config changed beyond the plugin's own nodes"
  ;;

guard)
  info "the admin is never blocked"
  ip=$(admin_ip)
  echo "admin address: $ip"
  for t in infrafence_bans infrafence_threat infrafence_geo; do
    check "$ip not blocked by $t" "! pfctl -t $t -T show 2>/dev/null | grep -qx '   $ip'"
  done
  vm "configctl infrafence status" >"$ART/status.json" 2>&1 || true
  check "GUI still answers on the admin side" "fetch -q -o /dev/null --no-verify-peer https://127.0.0.1/ || curl -skf -o /dev/null https://127.0.0.1/"
  ;;

deadman)
  case ${1:-} in
  arm)
    m=${2:-15}
    info "dead man's switch: rescue in $m minutes unless disarmed"
    vm "rm -f /tmp/if-deadman-disarm; daemon -p /tmp/if-deadman.pid sh -c 'sleep $((m * 60)); [ -e /tmp/if-deadman-disarm ] && exit 0; for t in infrafence_bans infrafence_threat infrafence_geo; do pfctl -t \$t -T flush; done; configctl infrafence stop; logger -t infrafence-test \"dead man switch fired\"' </dev/null >/dev/null 2>&1"
    ok "armed ($m min)"
    ;;
  disarm) vm 'touch /tmp/if-deadman-disarm; pkill -F /tmp/if-deadman.pid 2>/dev/null; true'; ok "disarmed" ;;
  *) echo "deadman arm [MIN] | disarm" >&2; exit 2 ;;
  esac
  ;;

events)
  info "events: sshd, GUI, filterlog, Suricata (switch to Full protection in the dashboard first to see bans)"
  # A public address seen in real SSH scans; in Full protection it is banned
  # in the test organization (SSH_TEST_SRC to use another).
  ssh_src=${SSH_TEST_SRC:-45.155.205.233}
  # Real sshd lines through syslog-ng (the log the agent tails).
  vm "for i in 1 2 3 4 5 6; do logger -p auth.info -t sshd \"Failed password for root from $ssh_src port 4242\$i ssh2\"; done"
  # Real GUI failures (from the VM itself: loopback is reported, never banned).
  vm 'c=/tmp/ifcj; for i in 1 2 3 4 5 6; do rm -f $c; p=$(curl -sk -c $c https://127.0.0.1/); n=$(echo "$p" | sed -n "s/.*<input type=\"hidden\" name=\"\([^\"]*\)\" value=\"\([^\"]*\)\".*/\1/p" | head -1); v=$(echo "$p" | sed -n "s/.*<input type=\"hidden\" name=\"[^\"]*\" value=\"\([^\"]*\)\".*/\1/p" | head -1); curl -sk -b $c -c $c --data-urlencode "$n=$v" --data-urlencode usernamefld=root --data-urlencode passwordfld=wrong-$i --data-urlencode login=1 https://127.0.0.1/ >/dev/null; done; true'
  # A real Suricata alert: fetch a page ET Open/GPL rules flag (sid 2100498), from the firewall itself.
  vm 'fetch -q -o /dev/null http://testmynids.org/uid/index.html || true'
  until_vm "Suricata alert in eve.json" 120 "tail -200 /var/log/suricata/eve.json | grep -q '\"event_type\":\"alert\"'"
  echo "filterlog: run from a separate attacker host (never the admin's address), e.g."
  echo "  nmap -Pn -sS -p 20000-20050 $host      # blocked by the default WAN deny, logged by filterlog"
  until_vm "agent saw the sshd failures" 120 "/usr/local/opnsense/scripts/OPNsense/InfraFence/log.sh | grep -q '$ssh_src'"
  vm '/usr/local/opnsense/scripts/OPNsense/InfraFence/log.sh | tail -200' >"$ART/agent-log-events.txt" 2>&1 || true
  echo "In Full protection: $ssh_src must be in infrafence_bans ($0 $T bans $ssh_src); in the dashboard: brute_force, GUI login failures, port_scan (after nmap), ids_alert."
  "$0" "$T" guard || true
  ;;

bans)
  [ $# -gt 0 ] || { echo "bans IP..." >&2; exit 2; }
  info "dashboard bans in infrafence_bans"
  for ip in "$@"; do until_vm "$ip in infrafence_bans" 120 "pfctl -t infrafence_bans -T show | grep -qx '   $ip'"; done
  check "the bans table is referenced by the rules" "pfctl -sr | grep -q '<infrafence_bans>'"
  "$0" "$T" guard || true
  ;;

country)
  cc=${1:?country code blocked in the dashboard (never the admin own country)}
  info "country blocking: $cc"
  until_vm "infrafence_geo filled" 300 "test \$(pfctl -t infrafence_geo -T show | grep -vc '!') -gt 0"
  vm "configctl infrafence status; ls -l /usr/local/share/GeoIP/alias/$cc-IPv4 /usr/local/share/GeoIP/alias/$cc-IPv6 2>&1; pfctl -t infrafence_geo -T show | grep -vc '!'" >"$ART/country-$cc.txt" 2>&1 || true
  ip=$(admin_ip)
  check "admin address $ip not matched by infrafence_geo" "pfctl -t infrafence_geo -T test $ip 2>&1 | grep -q '0/1'"
  "$0" "$T" guard || true
  ;;

reload)
  info "filter reload"
  vm 'for t in infrafence_bans infrafence_threat infrafence_geo; do pfctl -t $t -T show | wc -l; done' >"$ART/tables-before-reload.txt"
  vm 'configctl filter reload; sleep 5'
  vm 'for t in infrafence_bans infrafence_threat infrafence_geo; do pfctl -t $t -T show | wc -l; done' >"$ART/tables-after-reload.txt"
  if cmp -s "$ART/tables-before-reload.txt" "$ART/tables-after-reload.txt"; then ok "tables kept"; else ko "tables changed on reload"; fi
  check "rules still loaded" "grep -q 'InfraFence: block' /tmp/rules.debug"
  ;;

reboot)
  info "reboot"
  vm 'for t in infrafence_bans infrafence_threat infrafence_geo; do pfctl -t $t -T show | wc -l; done' >"$ART/tables-before-reboot.txt"
  vm 'shutdown -r now' || true
  sleep 30
  end=$((SECONDS + 600))
  until vm true 2>/dev/null; do [ $SECONDS -lt $end ] || { ko "VM back within 10 min"; finish; }; sleep 10; done
  ok "VM back"
  until_vm "agent running after reboot" 300 'kill -0 $(cat /var/run/infrafence/agent.pid)'
  until_vm "bans restored" 300 "test \$(pfctl -t infrafence_bans -T show | wc -l) -ge $(head -1 "$ART/tables-before-reboot.txt")"
  check "rules loaded after reboot" "grep -q 'InfraFence: block' /tmp/rules.debug"
  check "Suricata running after reboot" "pgrep -q suricata"
  # The staging HTTPS server (for upgrade) does not survive a reboot.
  vm "[ -d $STAGE/www ] && daemon -p $STAGE/https.pid -o $STAGE/https.log /usr/local/bin/python3 $STAGE/https.py $STAGE/www $STAGE/tls.key $STAGE/ca.pem </dev/null >/dev/null 2>&1; true"
  "$0" "$T" guard || true
  ;;

upgrade)
  read -r v1 v2 <"$ART/versions"
  info "upgrade $v1 -> $v2 from the staging repository"
  id_before=$(vm 'sed -n "s/.*\"agent_id\": *\([0-9]*\).*/\1/p" /usr/local/etc/infrafence/config.json')
  vm "ln -sfn www-v2 $STAGE/www && $CURL_CA pkg update -f -r InfraFence && $CURL_CA pkg upgrade -y -r InfraFence" | tee "$ART/upgrade.log"
  check "agent $v2 installed" "pkg info infrafence-agent | grep -q '$v2'"
  check "plugin 0.2 installed" "pkg info os-infrafence | grep -q '0\\.2'"
  until_vm "agent running $v2" 120 "kill -0 \$(cat /var/run/infrafence/agent.pid) && /usr/local/sbin/infrafence-agent version | grep -q '$v2'"
  check "same agent identity ($id_before)" "grep -q '\"agent_id\": *$id_before' /usr/local/etc/infrafence/config.json"
  check "rules still loaded" "grep -q 'InfraFence: block' /tmp/rules.debug"
  check "three aliases, no duplicate" "test \$(grep -c '<name>infrafence_' /conf/config.xml) -eq 3"
  echo "By hand: System > Firmware > Plugins lists os-infrafence 0.2 (the GUI does not use the staging CA: an update check there fails on TLS, expected)."
  "$0" "$T" drift || ko "firewall config changed beyond the plugin's own nodes"
  ;;

uninstall)
  info "uninstall"
  check "pkg delete" "pkg delete -y os-infrafence infrafence-agent"
  check "agent stopped" "! pgrep -qf 'sbin/infrafence-agent start'"
  check "aliases removed" "! grep -q '<name>infrafence_' /conf/config.xml"
  check "rules removed" "configctl filter reload >/dev/null; sleep 3; ! grep -q InfraFence /tmp/rules.debug"
  check "tables removed" "! pfctl -sT | grep -q '^infrafence_'"
  check "rc.conf.d entry removed" "test ! -e /etc/rc.conf.d/infrafence"
  vm 'ls -la /usr/local/etc/infrafence /var/db/infrafence 2>&1; cat /usr/local/etc/pkg/repos/InfraFence.conf 2>&1' >"$ART/leftovers.txt" || true
  echo "Kept by design: /usr/local/etc/infrafence, /var/db/infrafence (identity), the repository config and key (see leftovers.txt). Then: $0 $T unstage"
  "$0" "$T" drift || ko "firewall config changed beyond the plugin's own nodes"
  pf_snapshot >"$ART/pf-after-uninstall.txt"
  if diff "$ART/pf-baseline.txt" "$ART/pf-after-uninstall.txt" >"$ART/pf-diff.txt"; then ok "pf rules, NAT and tables back to baseline"; else ko "pf differs from baseline (pf-diff.txt)"; fi
  ;;

unstage)
  info "remove the staging repository (after uninstall)"
  vm "pkill -F $STAGE/https.pid 2>/dev/null; rm -f /usr/local/etc/pkg/repos/InfraFence.conf /usr/local/etc/pkg/keys/infrafence.pub; rm -rf $STAGE"
  check "staging HTTPS server stopped" "! sockstat -4l | grep -q '127.0.0.1:8443'"
  check "no InfraFence repository or key left" "test ! -e /usr/local/etc/pkg/repos/InfraFence.conf && test ! -e /usr/local/etc/pkg/keys/infrafence.pub"
  ;;

rescue)
  info "rescue: empty the InfraFence tables, stop and disable the agent"
  vm 'for t in infrafence_bans infrafence_threat infrafence_geo; do pfctl -t $t -T flush; done; configctl infrafence stop; cd /usr/local/opnsense/mvc && php -r '"'"'require_once "script/load_phalcon.php"; $m = new \OPNsense\InfraFence\General(); $m->enabled = "0"; $m->serializeToConfig(); \OPNsense\Core\Config::getInstance()->save();'"'"'; configctl filter reload'
  ok "rescued (on the console, without SSH: pfctl -t infrafence_bans -T flush; configctl infrafence stop)"
  ;;

drift)
  [ -s "$ART/config.fingerprint" ] || { echo "no baseline fingerprint: run baseline first" >&2; exit 2; }
  now=$(fingerprint)
  if [ "$now" = "$(cat "$ART/config.fingerprint")" ]; then ok "config.xml unchanged outside the plugin's settings and aliases"
  else
    ko "config.xml changed outside the plugin's own nodes"
    echo "  compare on the VM: diff /root/config.xml.before-infrafence /conf/config.xml" | tee -a "$ART/results.log"
  fi
  ;;

*) sed -n '2,/^# shellcheck/p' "$0" | sed '$d'; exit 2 ;;
esac
finish
