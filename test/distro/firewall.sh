# Sourced by inside.sh: ports closed and egress blocked from the dashboard
# (firewall_actions / firewall_state). A second client namespace "c2"
# (192.0.2.2; the first one is banned by now) checks the effect from
# outside; the egress cases block its second address, 192.0.2.3, so the
# host's answers to 192.0.2.2 are not affected. Egress is only blocked to an
# address the agent flagged itself: 192.0.2.3 goes into the dashboard threat
# feed (detection only) and the host holds a connection to it until the
# egress monitor reports it. Sets R_PORTS, R_EGRESS, R_PERSIST, R_IPV6,
# R_SSHSOCK, R_HB, R_SSHGUARD, R_REGULAR; appends to EXTRA_RESULT and sets EXTRA_FAIL=1 on
# a failure.
R_PORTS=fail R_EGRESS=fail R_PERSIST=fail R_IPV6=fail R_SSHSOCK=skip R_HB=fail R_SSHGUARD=fail R_REGULAR=fail
API=http://127.0.0.1:8080
CONFIG='"config":{"bf_threshold":5,"bf_window":60,"monitor_mode":false}'

ip netns add c2
ip link add veth2 type veth peer name veth3
ip link set veth3 netns c2
ip addr add 192.0.2.1/24 dev veth2 && ip link set veth2 up
ip netns exec c2 ip addr add 192.0.2.2/24 dev veth3
ip netns exec c2 ip addr add 192.0.2.3/24 dev veth3
ip netns exec c2 ip link set veth3 up
ip netns exec c2 ip link set lo up

# A service on 6379 on the host, and one in c2 for the egress cases.
curl -s "$API/listen?addr=0.0.0.0:6379" >/dev/null
ip netns exec c2 /distro/mockapi -addr 192.0.2.3:9000 -binary /distro/agent >/tmp/c2.log 2>&1 &
sleep 1
c2_reaches_6379() { ip netns exec c2 timeout 3 bash -c '</dev/tcp/192.0.2.1/6379' 2>/dev/null; }
host_reaches_c2() { timeout 3 bash -c '</dev/tcp/192.0.2.3/9000' 2>/dev/null; }

# fw_event ID prints the result event of request ID (up to its verify
# detail, whose JSON string is not needed here), empty until it arrives.
fw_event() {
  curl -s "$API/state" | grep -o "\"type\":\"firewall_action_[a-z_]*\",\"severity\":\"[a-z]*\",\"details\":{\"action_id\":\"$1\"[^}]*" | head -1
}
wait_events() {
  for _ in $(seq 1 180); do
    local missing=0
    for id in "$@"; do [ -n "$(fw_event "$id")" ] || missing=1; done
    [ $missing = 0 ] && return 0
    sleep 1
  done
  return 1
}
expect() { # ID TYPE [REASON]
  local e; e=$(fw_event "$1")
  if ! grep -q "\"type\":\"$2\"" <<<"$e" || { [ -n "${3:-}" ] && ! grep -q "\"reason\":\"$3\"" <<<"$e"; }; then
    log "action $1: want $2 ${3:-}, got: ${e:-nothing}"; return 1
  fi
}
egress_has() {
  if ipset list -n 2>/dev/null | grep -q infrafence-egress; then
    ipset list infrafence-egress | grep -q "^$1"
  else
    iptables -S INFRAFENCE-EGRESS | grep -q "$1/32"
  fi
}
# sshguard_evidence WHY prints what the SSH guard looks at, for the CI log,
# and records WHY in the RESULT line.
SSHGUARD_WHY=""
sshguard_evidence() {
  SSHGUARD_WHY="${SSHGUARD_WHY:+$SSHGUARD_WHY,}$1"
  log "sshguard: $1"
  ss -tn state established 2>/dev/null | grep -F 192.0.2.3 | sed 's/^/[sshguard] ss: /'
  for p in $(pgrep -x sshd; pgrep -x sshd-session; pgrep -x sshd-auth); do
    printf '[sshguard] pid %s user %s comm %s exe %s title %s sockets %s ssh_connection %s\n' "$p" \
      "$(stat -c %U /proc/$p 2>/dev/null)" "$(cat /proc/$p/comm 2>/dev/null)" "$(readlink /proc/$p/exe 2>/dev/null)" \
      "$(tr '\0' ' ' </proc/$p/cmdline 2>/dev/null | cut -c1-80)" \
      "$(ls -l /proc/$p/fd 2>/dev/null | grep -o 'socket:\[[0-9]*\]' | tr '\n' ' ')" \
      "$(tr '\0' '\n' </proc/$p/environ 2>/dev/null | grep -c '^SSH_CONNECTION=' || echo unreadable)"
  done
  ss -tnpe state established 2>/dev/null | grep -F 192.0.2.3 | sed 's/^/[sshguard] owners: /'
  journalctl --no-pager -n 400 2>/dev/null | grep -F 192.0.2.3 | grep -iE 'sshd|penalt' | tail -8 | sed 's/^/[sshguard] journal: /'
  ipset list infrafence-bans 2>/dev/null | grep '^192.0.2.3' | sed 's/^/[sshguard] banned: /'
  [ -s /tmp/c2ssh.log ] && grep -vE '^debug1: (Reading|Connecting to|kex|SSH2_MSG|expecting|rekey|Remote protocol|Local version|compat|Server host key|Will attempt|Authentications that|Next authentication|Offering|Trying private|Authenticated|channel|Requesting|Entering|Sending|pledge|client_input|Exit status)' /tmp/c2ssh.log | tail -12 | sed 's/^/[sshguard] client: /'
  ip netns exec c2 timeout 3 bash -c '</dev/tcp/192.0.2.1/22' 2>/dev/null && echo "[sshguard] tcp 22 from c2: open" || echo "[sshguard] tcp 22 from c2: no answer"
  iptables-save 2>/dev/null | grep -E '192\.0\.2|INFRAFENCE-EGRESS|match-set' | head -12 | sed 's/^/[sshguard] iptables: /'
  /usr/sbin/sshd -T 2>&1 | grep -iE '^(logingracetime|maxstartups|persourcepenalt|permitrootlogin|pubkeyauthentication|authorizedkeysfile|maxsessions)' | sed 's/^/[sshguard] sshd -T: /'
  ls -lZ /root/.ssh/authorized_keys 2>/dev/null | sed 's/^/[sshguard] keys: /'
  journalctl --no-pager -n 30 -u sshd -u ssh 2>/dev/null | tail -8 | sed 's/^/[sshguard] sshd unit: /'
  for id in 109 110 111; do e=$(fw_event $id); [ -n "$e" ] && echo "[sshguard] result $id: ${e:0:400}"; done
  journalctl -u infrafence-agent --no-pager -n 2000 2>/dev/null | grep -F 192.0.2.3 | tail -5 | sed 's/^/[sshguard] agent: /'
  ls -l /run/nologin /etc/nologin 2>/dev/null | sed 's/^/[sshguard] nologin: /'
  echo "[sshguard] user-sessions: $(systemctl is-active systemd-user-sessions 2>&1)"
  echo "[sshguard] shadow: $(ls -l /etc/shadow 2>&1) root entry $(getent shadow root >/dev/null && echo present || echo missing) unix_chkpwd $(ls -l "$(command -v unix_chkpwd || echo /usr/sbin/unix_chkpwd)" 2>&1 | cut -d' ' -f1) selinuxfs $(grep -c selinuxfs /proc/filesystems) usepam $(/usr/sbin/sshd -T 2>/dev/null | grep '^usepam')"
  echo "[sshguard] root account: $(grep '^root:' /etc/shadow 2>/dev/null | cut -d: -f3-) $(chage -l root 2>/dev/null | grep -iE 'must|expire' | tr '\n' ';')"
  grep -hE '^\s*account' /etc/pam.d/sshd /etc/pam.d/password-auth /etc/pam.d/system-auth 2>/dev/null | sed 's/^/[sshguard] pam: /'
  journalctl --no-pager -n 300 2>/dev/null | grep -iE 'pam_|account|nologin|sepermit' | tail -8 | sed 's/^/[sshguard] pam log: /'
}
v4_closed() { iptables -S INFRAFENCE-PORTS 2>/dev/null | grep -q -- "--ctorigdstport $1 -j DROP"; }
v6_closed() { ip6tables -S INFRAFENCE-PORTS 2>/dev/null | grep -q -- "--ctorigdstport $1 -j DROP"; }

base=ok
c2_reaches_6379 || { log "baseline: c2 cannot reach 6379"; base=fail; }
host_reaches_c2 || { log "baseline: host cannot reach c2"; base=fail; }

# ── an SSH port only systemd knows about: ssh.socket / sshd.socket listening
# on 2222 (left inactive, so the running sshd is not touched) ──
sock=""
for u in ssh.socket sshd.socket; do
  if systemctl cat "$u" >/dev/null 2>&1 && ! systemctl is-active --quiet "$u"; then sock=$u; break; fi
done
if [ -n "$sock" ]; then
  mkdir -p "/etc/systemd/system/$sock.d"
  printf '[Socket]\nListenStream=\nListenStream=2222\n' >"/etc/systemd/system/$sock.d/infrafence-test.conf"
  systemctl daemon-reload
  systemctl show "$sock" -p Listen | sed 's/^/[firewall] /'
  # The agent reads the SSH ports once a minute: start it afresh.
  systemctl restart infrafence-agent
  sleep 12
fi

# ── close 6379; 22, 8000 and (socket) 2222 refused; egress to an address
# the agent never flagged, and to a private one, refused ──
actions='{"id": 101, "kind": "close_port", "port": 6379, "proto": "tcp"},
    {"id": 102, "kind": "close_port", "port": 22, "proto": "tcp"},
    {"id": 103, "kind": "block_egress", "ip": "192.0.2.3"},
    {"id": 104, "kind": "block_egress", "ip": "10.9.9.9"},
    {"id": 107, "kind": "close_port", "port": 8000, "proto": "tcp"}'
ids="101 102 103 104 107"
if [ -n "$sock" ]; then
  actions="$actions, {\"id\": 108, \"kind\": \"close_port\", \"port\": 2222, \"proto\": \"tcp\"}"
  ids="$ids 108"
fi
curl -s -X POST "$API/set-sync" -d "{\"firewall_state\": {\"closed_ports\": [], \"egress_blocked\": []}, \"firewall_actions\": [$actions]}" >/dev/null
p=$base e=$base
# shellcheck disable=SC2086
if wait_events $ids; then
  expect 101 firewall_action_done || p=fail
  fw_event 101 | grep -q 'ssh_ok\\":true' || { log "101: no verify detail with ssh_ok"; p=fail; }
  expect 102 firewall_action_failed ssh_port || p=fail
  expect 107 firewall_action_failed not_closable || p=fail
  v4_closed 6379 || { log "no 6379 rule"; iptables -S INFRAFENCE-PORTS; p=fail; }
  c2_reaches_6379 && { log "c2 still reaches 6379"; p=fail; }
  timeout 3 bash -c '</dev/tcp/127.0.0.1/6379' 2>/dev/null || { log "localhost lost 6379"; p=fail; }
  ip netns exec c2 timeout 3 bash -c '</dev/tcp/192.0.2.1/22' 2>/dev/null || { log "ssh closed"; p=fail; }
  expect 103 firewall_action_failed not_flagged || e=fail
  expect 104 firewall_action_failed private_target || e=fail
  egress_has 192.0.2.3 && { log "unflagged 192.0.2.3 blocked"; e=fail; }
  if [ -n "$sock" ]; then
    expect 108 firewall_action_failed ssh_port && R_SSHSOCK=ok || R_SSHSOCK=fail
  fi
  # IPv6: the same chain in ip6tables, or the result says IPv4 only.
  if command -v ip6tables >/dev/null && ip6tables -S INPUT >/dev/null 2>&1; then
    if v6_closed 6379 && ip6tables -S INPUT | grep -q -- '-j INFRAFENCE-PORTS'; then
      fw_event 101 | grep -q 'IPv4 only' && log "101 claims IPv4 only although ip6tables has the rule" || R_IPV6=ok
    else
      log "no IPv6 mirror"; ip6tables -S INFRAFENCE-PORTS 2>&1 | head -5
    fi
  else
    R_IPV6=skip
  fi
else
  log "no result events for $ids"; p=fail; e=fail; journalctl -u infrafence-agent --no-pager | grep -i firewall | tail -10
fi

# ── the agent flags 192.0.2.3 (threat feed + a connection to it), then
# blocking egress to it is allowed, but only with approval: the host has
# connected to it on 3 of the 7 days before it was listed (seeded log), so
# it is a destination the server depends on ──
today=$(( $(date -u +%s) / 86400 ))
systemctl stop infrafence-agent
printf '{"days":{"192.0.2.3":{"%s":3,"%s":2,"%s":2}}}' $((today - 1)) $((today - 2)) $((today - 3)) >/var/lib/infrafence/egress-destinations.json
chmod 600 /var/lib/infrafence/egress-destinations.json
systemctl start infrafence-agent
sleep 12
# The state now has what the agent reported done (6379 closed).
curl -s -X POST "$API/set-sync" -d "{$CONFIG, \"threat_feed\": [{\"ip\": \"192.0.2.3\", \"cidr\": null, \"source\": \"distro-test\"}],
  \"firewall_state\": {\"closed_ports\": [{\"port\": 6379, \"proto\": \"tcp\"}], \"egress_blocked\": []}, \"firewall_actions\": null}" >/dev/null
(exec 3<>/dev/tcp/192.0.2.3/9000; sleep 150) 2>/dev/null &
holder=$!
flagged=no
for _ in $(seq 1 150); do
  grep -q '192.0.2.3' <<<"$(curl -s "$API/state" | grep -o '{"type":"egress_threat_match"[^}]*')" && { flagged=yes; break; }
  sleep 1
done
kill $holder 2>/dev/null; wait $holder 2>/dev/null
log "egress_threat_match for 192.0.2.3: $flagged"
# 192.0.2.3 also holds an SSH connection that never logs in (the password
# prompt hangs, as during a brute force): it must not shield the address.
# The connection must stay in authentication for the whole case, without
# a failed attempt (5 would get 192.0.2.3 banned, and the logged-in case
# below could not connect) and without the client giving up (a real ssh
# client quits when the server offers no method it may use: password
# logins off, as on Amazon Linux). So the "client" sends its banner and
# stops, as a scanner does; sshd waits for it in authentication. sshd's
# LoginGraceTime (120 s) is raised for the test and its per-source
# penalties (OpenSSH 9.8+) are off for 192.0.2.3; both removed below.
# PAM is off for the test's sshd too: in the RPM images on CI runners PAM's
# account check of root fails ("unix_chkpwd: could not obtain user info"),
# so the logged-in case could never log in; the guard looks at sshd's
# processes and sockets, which PAM does not change.
reload_sshd() { systemctl reload sshd >/dev/null 2>&1 || systemctl reload ssh >/dev/null 2>&1 || true; sleep 1; }
SSHD_EXEMPT=/etc/ssh/sshd_config.d/00-infrafence-fw-test.conf
SSHD_MAIN_SAVED=""
if [ -d /etc/ssh/sshd_config.d ]; then
  printf 'LoginGraceTime 900\nUsePAM no\n' >"$SSHD_EXEMPT"
  /usr/sbin/sshd -T -o "PerSourcePenaltyExemptList=192.0.2.3" >/dev/null 2>&1 && echo "PerSourcePenaltyExemptList 192.0.2.3" >>"$SSHD_EXEMPT"
fi
if ! grep -qx 'logingracetime 900' <<<"$(/usr/sbin/sshd -T 2>/dev/null)" || ! grep -qx 'usepam no' <<<"$(/usr/sbin/sshd -T 2>/dev/null)"; then
  # No drop-in directory read (OpenSSH 8.0 on EL 8): first line of sshd_config.
  SSHD_MAIN_SAVED=/tmp/sshd_config.fw-test
  cp -p /etc/ssh/sshd_config "$SSHD_MAIN_SAVED"
  { echo "LoginGraceTime 900"; echo "UsePAM no"; cat "$SSHD_MAIN_SAVED"; } >/etc/ssh/sshd_config
fi
reload_sshd
# The source must be 192.0.2.3 (the c2 namespace's first address is .2):
# a host route for the connect only.
ip netns exec c2 ip route replace 192.0.2.1/32 dev veth3 src 192.0.2.3
ip netns exec c2 bash -c 'exec 3<>/dev/tcp/192.0.2.1/22 && printf "SSH-2.0-OpenSSH_9.6 test\r\n" >&3 && exec sleep 900' </dev/null >/dev/null 2>&1 &
preauth=$!
sshguard=ok
for _ in $(seq 1 10); do ss -tn state established 2>/dev/null | grep -q '192.0.2.1:22 *192.0.2.3:' && break; sleep 1; done
ss -tn state established 2>/dev/null | grep -q '192.0.2.1:22 *192.0.2.3:' || { sshguard_evidence preauth_not_held; sshguard=fail; }
ip netns exec c2 ip route del 192.0.2.1/32 dev veth3 src 192.0.2.3 2>/dev/null
if [ $flagged = yes ]; then
  regev=ok
  grep -q '"regular_destination":"true"' <<<"$(curl -s "$API/state" | grep -o '{"type":"egress_threat_match"[^}]*}' | grep '192.0.2.3')" \
    || { log "egress_threat_match for 192.0.2.3 without regular_destination"; regev=fail; }
  curl -s -X POST "$API/set-sync" -d '{"firewall_actions": [{"id": 109, "kind": "block_egress", "ip": "192.0.2.3"}]}' >/dev/null
  if wait_events 109 && expect 109 firewall_action_failed regular_destination && ! egress_has 192.0.2.3; then
    R_REGULAR=$regev
  fi
  # Still authenticating when the approved block is asked for.
  ss -tn state established 2>/dev/null | grep -q '192.0.2.1:22 *192.0.2.3:' || { sshguard_evidence preauth_dropped_before_111; sshguard=fail; }
  curl -s -X POST "$API/set-sync" -d '{"firewall_actions": [{"id": 111, "kind": "block_egress", "ip": "192.0.2.3", "approved": true}]}' >/dev/null
  if wait_events 111; then
    expect 111 firewall_action_done || { e=fail; sshguard=fail; sshguard_evidence preauth_shielded; }
    egress_has 192.0.2.3 || { log "192.0.2.3 not in the egress set"; e=fail; }
    host_reaches_c2 && { log "host still reaches c2"; e=fail; }
  else
    log "no result event for 111"; e=fail
  fi
else
  e=fail
fi
kill $preauth 2>/dev/null; wait $preauth 2>/dev/null
[ $p = ok ] && R_PORTS=half; [ $e = ok ] && R_EGRESS=half
curl -s -X POST "$API/set-sync" -d '{"firewall_state": {"closed_ports": [{"port": 6379, "proto": "tcp"}], "egress_blocked": ["192.0.2.3"]}, "firewall_actions": null}' >/dev/null

# ── persistence: the dashboard goes down, the chains are flushed, the agent
# restarts: the saved state closes 6379 and blocks 192.0.2.3 again ──
if [ $R_PORTS = half ] && [ $R_EGRESS = half ]; then
  ls -l /var/lib/infrafence/firewall-state.json | sed 's/^/[firewall] /'
  curl -s "$API/offline?on=1" >/dev/null
  systemctl stop infrafence-agent
  iptables -F INFRAFENCE-PORTS; ip6tables -F INFRAFENCE-PORTS 2>/dev/null
  ipset flush infrafence-egress 2>/dev/null || iptables -F INFRAFENCE-EGRESS
  systemctl start infrafence-agent
  ok=no
  for _ in $(seq 1 60); do
    if v4_closed 6379 && egress_has 192.0.2.3; then ok=yes; break; fi
    sleep 1
  done
  if [ $ok = yes ] && ! c2_reaches_6379 && ! host_reaches_c2 && { [ $R_IPV6 != ok ] || v6_closed 6379; }; then
    R_PERSIST=ok
  else
    log "after restart without the dashboard: v4=$(v4_closed 6379 && echo closed) v6=$(v6_closed 6379 && echo closed) egress=$(egress_has 192.0.2.3 && echo blocked)"
    journalctl -u infrafence-agent --no-pager | grep -iE 'firewall|restored' | tail -8
  fi
  stat -c '%a' /var/lib/infrafence/firewall-state.json | grep -qx 600 || { log "state file mode $(stat -c '%a' /var/lib/infrafence/firewall-state.json)"; R_PERSIST=fail; }
  curl -s "$API/offline?on=0" >/dev/null
fi

# ── undo both; the state now has what the agent reported done ──
curl -s -X POST "$API/set-sync" -d '{
  "threat_feed": null,
  "firewall_state": {"closed_ports": [{"port": 6379, "proto": "tcp"}], "egress_blocked": ["192.0.2.3"]},
  "firewall_actions": [
    {"id": 105, "kind": "open_port", "port": 6379, "proto": "tcp"},
    {"id": 106, "kind": "unblock_egress", "ip": "192.0.2.3"}
  ]}' >/dev/null
if wait_events 105 106; then
  expect 105 firewall_action_done && c2_reaches_6379 && ! v6_closed 6379 && [ $R_PORTS = half ] && R_PORTS=ok
  expect 106 firewall_action_done && host_reaches_c2 && [ $R_EGRESS = half ] && R_EGRESS=ok
else
  log "no result events for 105-106"
fi
curl -s -X POST "$API/set-sync" -d '{"firewall_state": {"closed_ports": [], "egress_blocked": []}, "firewall_actions": null}' >/dev/null

# ── a logged-in SSH session from 192.0.2.3 (still flagged): blocking egress
# to it is refused while it is open ──
if [ $R_EGRESS = ok ]; then
  rm -f /tmp/c2key /tmp/c2key.pub
  ssh-keygen -q -t ed25519 -N '' -f /tmp/c2key
  # Logins are refused (pam_nologin) until systemd-user-sessions has run,
  # which a container's boot may not have reached yet.
  systemctl start systemd-user-sessions >/dev/null 2>&1 || true
  [ -e /run/nologin ] && { sshguard_evidence nologin_present; rm -f /run/nologin; }
  # Without PAM sshd refuses an account whose password field is locked
  # ("!", as root's in the Rocky 8 image) even for a key: unusable but not
  # locked for the case, /etc/shadow restored afterwards.
  SHADOW_SAVED=""
  if getent shadow root | cut -d: -f2 | grep -q '^!'; then
    SHADOW_SAVED=/tmp/shadow.fw-test
    cp -p /etc/shadow "$SHADOW_SAVED" && usermod -p '*' root
  fi
  # Nothing may stand between 192.0.2.3 and sshd now: no ban of it.
  if ipset list infrafence-bans 2>/dev/null | grep -q '^192.0.2.3' || iptables -S INFRAFENCE 2>/dev/null | grep -q '192.0.2.3'; then
    sshguard_evidence banned_before_login; sshguard=fail
  fi
  mkdir -p /root/.ssh && chmod 700 /root/.ssh
  cat /tmp/c2key.pub >>/root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys
  # GSSAPI off: the RPM family's client config turns it on, and its
  # Kerberos lookups time out slowly in a namespace without DNS.
  ip netns exec c2 ssh -v -b 192.0.2.3 -i /tmp/c2key -o BatchMode=yes -o StrictHostKeyChecking=no \
    -o GSSAPIAuthentication=no -o PreferredAuthentications=publickey -o ConnectTimeout=10 \
    -o UserKnownHostsFile=/dev/null root@192.0.2.1 sleep 120 </dev/null >/dev/null 2>/tmp/c2ssh.log &
  session=$!
  in=no
  # The login can take a while: pam_systemd waits for logind, masked in
  # the test image, until its D-Bus call times out (25 s).
  for _ in $(seq 1 60); do
    grep -qE '^sshd(-session)?: root@' <<<"$(ps -eo args)" && { in=yes; break; }
    sleep 1
  done
  if [ $in = yes ]; then
    curl -s -X POST "$API/set-sync" -d '{"firewall_actions": [{"id": 110, "kind": "block_egress", "ip": "192.0.2.3"}]}' >/dev/null
    if wait_events 110; then
      expect 110 firewall_action_failed ssh_client || { sshguard=fail; sshguard_evidence session_not_recognised; }
      egress_has 192.0.2.3 && { sshguard=fail; sshguard_evidence session_blocked; }
    else
      sshguard=fail; sshguard_evidence no_result_110
    fi
  else
    sshguard=fail; sshguard_evidence login_did_not_happen
  fi
  kill $session 2>/dev/null; wait $session 2>/dev/null
  curl -s -X POST "$API/set-sync" -d '{"firewall_state": {"closed_ports": [], "egress_blocked": []}, "firewall_actions": null}' >/dev/null
  R_SSHGUARD=$sshguard
  [ -n "$SHADOW_SAVED" ] && cp -p "$SHADOW_SAVED" /etc/shadow && rm -f "$SHADOW_SAVED"
fi
rm -f "${SSHD_EXEMPT:-/nonexistent}"
[ -n "$SSHD_MAIN_SAVED" ] && cp -p "$SSHD_MAIN_SAVED" /etc/ssh/sshd_config && rm -f "$SSHD_MAIN_SAVED"
reload_sshd
[ $R_PORTS = ok ] || log "ports: $R_PORTS"
[ $R_EGRESS = ok ] || log "egress: $R_EGRESS"
if [ -n "$sock" ]; then
  rm -rf "/etc/systemd/system/$sock.d/infrafence-test.conf"
  systemctl daemon-reload
fi

# ── heartbeat reports the SSH and web ports ──
grep -q '"ssh_ports":\[22' <<<"$(curl -s "$API/state")" && R_HB=ok || { log "heartbeat without ssh_ports"; curl -s "$API/state" | grep -o '"last_heartbeat":.\{0,200\}'; }

EXTRA_RESULT="${EXTRA_RESULT:-} ports=${R_PORTS} egress=${R_EGRESS} persist=${R_PERSIST} ipv6=${R_IPV6} sshsocket=${R_SSHSOCK} heartbeat_ports=${R_HB} sshguard=${R_SSHGUARD}${SSHGUARD_WHY:+ sshguard_why=$SSHGUARD_WHY} regular=${R_REGULAR}"
[ "$R_PORTS$R_EGRESS$R_PERSIST$R_HB$R_SSHGUARD$R_REGULAR" = okokokokokok ] && [ "$R_IPV6" != fail ] && [ "$R_SSHSOCK" != fail ] || EXTRA_FAIL=1
ip netns pids c2 2>/dev/null | xargs -r kill 2>/dev/null
