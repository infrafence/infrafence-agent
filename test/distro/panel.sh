# Sourced by inside.sh: the commands the WHM and Plesk plugins run
# ("infrafence-agent panel <command> --json", internal/panel). Checks that
# nothing of it runs on a host without cPanel/WHM or Plesk, then turns it on
# with "panel": true in the config and checks the
# socket (root only, 0600 in a 0700 directory), every read command, that an
# unban from the panel is reported with the panel user and is not reapplied
# by the next sync or after a restart, allow/disallow, input validation,
# the map and the score (one request per interval), the paid-plan gate
# (Starter and an unknown plan get no data and change nothing, Basic does,
# the plan is kept across a restart with the dashboard down), the answers
# without a running agent, a db_exposed event resolved by a port closed
# from the dashboard, and the WHM plugin's version (installed, in the
# heartbeat; latest, from the sync) on a host made to look like cPanel for
# the last checks. Sets R_PANEL; appends to EXTRA_RESULT
# and sets EXTRA_FAIL=1 on a failure.
R_PANEL=fail
API=http://127.0.0.1:8080
AGENT=/usr/local/bin/infrafence-agent
CONFIG='"config":{"bf_threshold":5,"bf_window":60,"monitor_mode":false}'
pfail=""
pf() { pfail="$pfail $1"; log "panel: $1${2:+: $2}"; }
pcmd() { "$AGENT" panel "$@" --json 2>/dev/null; }
banned() { ipset list infrafence-bans 2>/dev/null | grep -q "^$1" || iptables -S INFRAFENCE 2>/dev/null | grep -q "$1/32"; }
syncs() { curl -s "$API/state" | grep -o '"syncs":[0-9]*' | cut -d: -f2; }
# wait_sync: bump the mock's config version and wait for the agent's sync.
wait_sync() {
  local before; before=$(syncs)
  curl -s -X POST "$API/set-sync" -d "$1" >/dev/null
  for _ in $(seq 1 120); do [ "$(syncs)" -gt "$before" ] && { sleep 2; return 0; }; sleep 1; done
  return 1
}

# ── off by default: no cPanel/WHM or Plesk in these containers ──
sock=/run/infrafence/panel.sock
[ -e "$sock" ] && pf default_off "socket present without a hosting panel"
out=$(pcmd bans); grep -q '"error":"agent_not_running"' <<<"$out" || pf default_off_reply "$out"
# "panel": true in the config turns it on.
sed -i '$ s/^}$/  ,"panel": true\n}/' /etc/infrafence/config.json
systemctl restart infrafence-agent
for _ in $(seq 1 30); do [ -S "$sock" ] && break; sleep 1; done
sleep 3

# ── socket ──
[ -S "$sock" ] || pf socket "missing"
[ "$(stat -c '%a %U' "$sock" 2>/dev/null)" = "600 root" ] || pf socket_mode "$(stat -c '%a %U' "$sock" 2>&1)"
[ "$(stat -c '%a' /run/infrafence 2>/dev/null)" = 700 ] || pf socket_dir "$(stat -c '%a' /run/infrafence 2>&1)"
if command -v su >/dev/null; then
  out=$(su nobody -s /bin/sh -c "$AGENT panel status --json" 2>/dev/null); rc=$?
  { [ $rc -ne 0 ] && grep -q '"error":"not_root"' <<<"$out"; } || pf non_root "rc=$rc $out"
fi

# ── read commands ──
out=$(pcmd status); rc=$?
{ [ $rc = 0 ] && grep -q '"ok":true' <<<"$out" && grep -q '"agent_running":true' <<<"$out" &&
  grep -q '"dashboard_url":"http://127.0.0.1:8080/servers/1"' <<<"$out"; } || pf status "rc=$rc $out"
for c in allowlist findings events coexistence sites; do
  out=$(pcmd "$c"); rc=$?
  { [ $rc = 0 ] && grep -q '"ok":true' <<<"$out"; } || pf "$c" "rc=$rc $(head -c 300 <<<"$out")"
done
grep -q '"mode":"' <<<"$(pcmd coexistence)" || pf coexistence_mode

# ── map and score: from the dashboard, at most one request per 5 (map) or
# 15 (score) minutes, answered or not ──
calls() { curl -s "$API/state" | grep -o "\"$1\":[0-9]*" | sed "s/.*://"; }
curl -s "$API/info-down?on=1" >/dev/null
out=$(pcmd map --hours 168); rc=$?
{ [ $rc = 1 ] && grep -q '"error":"not_connected"' <<<"$out" && grep -q '"agent_running":true' <<<"$out"; } || pf map_not_connected "rc=$rc $out"
curl -s "$API/info-down?on=0" >/dev/null
grep -q '"error":"not_connected"' <<<"$(pcmd map --hours 168)" || pf map_retry "asked again within 5 minutes"
[ "$(calls 'map:168')" = 1 ] || pf map_calls_168 "$(calls 'map:168')"
for _ in 1 2 3; do out=$(pcmd map); done
{ grep -q '"ok":true' <<<"$out" && grep -q '"stale":false' <<<"$out" && grep -q '"hours":24' <<<"$out" &&
  grep -q '"code":"CN"' <<<"$out" && grep -q '"attacks":123' <<<"$out"; } || pf map "$out"
[ "$(calls 'map:24')" = 1 ] || pf map_calls_24 "$(calls 'map:24')"
grep -q '"error":"bad_request"' <<<"$(pcmd map --hours 48)" || pf map_hours
for _ in 1 2; do out=$(pcmd score); done
{ grep -q '"ok":true' <<<"$out" && grep -q '"score":72' <<<"$out" && grep -q '"grade":"C"' <<<"$out" &&
  grep -q '"key":"hardening"' <<<"$out"; } || pf score "$out"
[ "$(calls score)" = 1 ] || pf score_calls "$(calls score)"

# ── paid plans only: Starter and an unknown plan get no data ──
# set_plan NAME: the plan the mock's syncs send (empty: none); waits for the sync.
set_plan() {
  local before; before=$(syncs)
  curl -s "$API/plan?name=$1" >/dev/null
  for _ in $(seq 1 120); do [ "$(syncs)" -gt "$before" ] && { sleep 2; return 0; }; sleep 1; done
  return 1
}
grep -q '"entitlement":"ok"' <<<"$(pcmd status)" || pf pro_status "$(pcmd status)"
set_plan starter || pf plan_sync "no sync"
out=$(pcmd status); rc=$?
{ [ $rc = 0 ] && grep -q '"plan":"starter"' <<<"$out" && grep -q '"entitled":false' <<<"$out" &&
  grep -q '"entitlement":"plan_required"' <<<"$out"; } || pf starter_status "rc=$rc $out"
for c in bans allowlist findings events coexistence sites map score; do
  out=$(pcmd "$c"); rc=$?
  { [ $rc = 1 ] && grep -q '"error":"plan_required"' <<<"$out" &&
    ! grep -qE '"(bans|allowlist|findings|events|tools|sites|countries|score|total)":' <<<"$out"; } || pf "starter_$c" "rc=$rc $out"
done
out=$(pcmd allow 192.0.2.78 --actor root); rc=$?
{ [ $rc = 1 ] && grep -q '"error":"plan_required"' <<<"$out"; } || pf starter_allow "rc=$rc $out"
grep -q '"ip":"192.0.2.78"' <<<"$(curl -s "$API/state")" && pf starter_allow_event "reported"
set_plan "" || pf plan_sync "no sync"
grep -q '"entitlement":"unknown"' <<<"$(pcmd status)" || pf unknown_status "$(pcmd status)"
grep -q '"error":"unknown"' <<<"$(pcmd bans)" || pf unknown_bans "$(pcmd bans)"
set_plan basic || pf plan_sync "no sync"
out=$(pcmd status)
{ grep -q '"plan":"basic"' <<<"$out" && grep -q '"entitled":true' <<<"$out"; } || pf basic_status "$out"
grep -q '"ok":true' <<<"$(pcmd bans)" || pf basic_bans "$(pcmd bans)"
grep -q '192.0.2.78' <<<"$(pcmd allowlist)" && pf starter_allow_kept "allowed while not entitled"
# The plan is kept across a restart while the dashboard is down.
curl -s "$API/offline?on=1" >/dev/null
systemctl restart infrafence-agent
for _ in $(seq 1 90); do [ -S "$sock" ] && break; sleep 1; done
out=$(pcmd status)
{ grep -q '"plan":"basic"' <<<"$out" && grep -q '"entitled":true' <<<"$out"; } || pf plan_kept "$out"
grep -q '"ok":true' <<<"$(pcmd allowlist)" || pf plan_kept_allowlist "$(pcmd allowlist)"
# The dashboard back (a restart skips the agent's backoff), on Pro again.
curl -s "$API/offline?on=0" >/dev/null
systemctl restart infrafence-agent
for _ in $(seq 1 60); do [ -S "$sock" ] && break; sleep 1; done
set_plan pro || pf plan_sync "no sync"

# ── validation: never reaches the agent ──
out=$(pcmd unban '203.0.113.0/24' --actor root); rc=$?
{ [ $rc = 1 ] && grep -q '"error":"invalid_ip"' <<<"$out"; } || pf invalid_ip "rc=$rc $out"
grep -q '"error":"invalid_actor"' <<<"$(pcmd unban 203.0.113.2)" || pf no_actor
grep -q '"error":"invalid_actor"' <<<"$(pcmd unban 203.0.113.2 --actor 'x;id')" || pf bad_actor
grep -q '"error":"invalid_path"' <<<"$(pcmd scan ../etc --actor root)" || pf invalid_path

# ── unban: the dashboard keeps sending the ban, it stays lifted ──
BANS='"bans":[{"id":11,"ip_address":"203.0.113.2","expires_at":null}]'
wait_sync "{$CONFIG, $BANS}" || pf sync "no sync"
banned 203.0.113.2 || pf ban_setup "203.0.113.2 not banned before the unban"
grep -q '"ip":"203.0.113.2"' <<<"$(pcmd bans --limit 10)" || pf bans "203.0.113.2 not listed"
out=$(pcmd unban 203.0.113.2 --actor root); rc=$?
{ [ $rc = 0 ] && grep -q '"reported":true' <<<"$out"; } || pf unban "rc=$rc $out"
sleep 2
banned 203.0.113.2 && pf unban_fw "still in the firewall"
grep -q '"actor":"root"' <<<"$(curl -s "$API/state" | grep -o '"type":"panel_unban"[^}]*}')" || pf unban_event "no panel_unban event with the actor"
wait_sync "{$CONFIG, $BANS, \"whitelists\": []}" || pf sync "no sync after unban"
banned 203.0.113.2 && pf reapplied "lifted ban reapplied by the sync"
grep -q '"ip":"203.0.113.2"' <<<"$(pcmd bans)" && pf bans_lifted "lifted ban still listed"
grep -q '"error":"not_banned"' <<<"$(pcmd unban 203.0.113.2 --actor root)" || pf unban_twice
[ "$(stat -c '%a' /var/lib/infrafence/panel-state.json 2>/dev/null)" = 600 ] || pf state_file "$(ls -l /var/lib/infrafence/ 2>&1)"

# ── allow / disallow ──
out=$(pcmd allow 192.0.2.77 --note 'office VPN' --actor root)
grep -q '"ok":true' <<<"$out" || pf allow "$out"
# One entry, whatever the key order.
entry=$(pcmd allowlist | grep -o '{[^{}]*"address":"192.0.2.77"[^{}]*}')
{ grep -q '"source":"panel"' <<<"$entry" && grep -q '"note":"office VPN"' <<<"$entry" && grep -q '"actor":"root"' <<<"$entry"; } || pf allowlist "$(pcmd allowlist)"
grep -q '"ip":"192.0.2.77"' <<<"$(curl -s "$API/state" | grep -o '"type":"panel_allow"[^}]*}')" || pf allow_event
grep -q '"ok":true' <<<"$(pcmd disallow 192.0.2.77 --actor root)" || pf disallow
grep -q '"error":"not_in_allowlist"' <<<"$(pcmd disallow 192.0.2.77 --actor root)" || pf disallow_twice

# ── without the agent; then a restart keeps the lift ──
systemctl stop infrafence-agent
[ -e "$sock" ] && pf socket_left "socket not removed on stop"
out=$(pcmd status); rc=$?
{ [ $rc = 0 ] && grep -q '"agent_running":false' <<<"$out" && grep -q '"agent_id":1' <<<"$out"; } || pf offline_status "rc=$rc $out"
out=$(pcmd bans); rc=$?
{ [ $rc = 1 ] && grep -q '"error":"agent_not_running"' <<<"$out" && grep -q '"agent_running":false' <<<"$out"; } || pf offline_bans "rc=$rc $out"
grep -q '"ok":true' <<<"$(pcmd coexistence)" || pf offline_coexistence
grep -q '"error":"agent_not_running"' <<<"$(pcmd map)" || pf offline_map
systemctl start infrafence-agent
for _ in $(seq 1 30); do [ -S "$sock" ] && break; sleep 1; done
[ -S "$sock" ] || pf restart "no socket after restart"
sleep 5
banned 203.0.113.2 && pf restart_reapplied "lifted ban reapplied after restart"

# ── problem events resolved: a database port open to all over IPv4 only
# (6379), closed from the dashboard; the db_exposed event shows resolved
# (also where ip6tables is missing: nothing listens over IPv6), and is not
# reported again after a restart. Where ip6tables is missing, a dual-stack
# listener (27017) on a host with a public IPv6 address stays open after the
# close: it is still reachable over IPv6. ──
curl -s -X POST "$API/set-sync" -d '{"bans": null, "whitelists": null}' >/dev/null
curl -s "$API/listen?addr=0.0.0.0:6379&net=tcp4" >/dev/null
systemctl restart infrafence-agent
for _ in $(seq 1 30); do [ -S "$sock" ] && break; sleep 1; done
# dbx [PORT]: the newest db_exposed event of PORT (6379).
# Keys are sorted: "details" (an object, agent 1.0.41) comes first.
dbx() { pcmd events --limit 500 | grep -o '{"details":{[^{}]*}[^{}]*"type":"db_exposed"[^{}]*}' | grep -F "\"subject\":\"port:tcp/${1:-6379}\"" | head -1; }
for _ in $(seq 1 30); do [ -n "$(dbx)" ] && break; sleep 1; done
e=$(dbx)
{ grep -q '"subject":"port:tcp/6379"' <<<"$e" && grep -q '"state":"open"' <<<"$e" &&
  grep -q '"resolved_how":null' <<<"$e"; } || pf db_exposed_open "${e:-no db_exposed event}"
grep -q '"subject":"port:tcp/6379"' <<<"$(curl -s "$API/state" | grep -o '"type":"db_exposed"[^}]*}')" || pf db_exposed_subject "not sent to the dashboard"
# Marked as resolved in the dashboard (top-level "resolutions" of the sync), then reopened.
now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
wait_sync "{\"resolutions\": [{\"subject\": \"port:tcp/6379\", \"resolved_at\": \"$now\", \"how\": \"marked_resolved\", \"by\": \"user\"}]}" || pf sync "no sync with resolutions"
e=$(dbx)
{ grep -q '"state":"resolved"' <<<"$e" && grep -q '"resolved_how":"marked_resolved"' <<<"$e"; } || pf synced_resolution "$e"
wait_sync '{"resolutions": []}' || pf sync "no sync to reopen"
grep -q '"state":"open"' <<<"$(dbx)" || pf synced_reopen "$(dbx)"
wait_sync '{"firewall_actions": [{"id": 151, "kind": "close_port", "port": 6379, "proto": "tcp"}]}' || pf sync "no sync for close_port"
for _ in $(seq 1 60); do grep -q '"state":"resolved"' <<<"$(dbx)" && break; sleep 1; done
e=$(dbx)
{ grep -q '"state":"resolved"' <<<"$e" && grep -q '"resolved_how":"port_closed"' <<<"$e" &&
  grep -q '"resolved_at":"20' <<<"$e"; } || pf db_exposed_resolved "$e $(curl -s "$API/state" | grep -o '"type":"firewall_action_[a-z_]*"[^}]*"action_id":"151"[^}]*')"
grep -q '"subject":"port:tcp/6379"' /var/lib/infrafence/panel-state.json 2>/dev/null || pf resolution_saved "$(cat /var/lib/infrafence/panel-state.json 2>&1)"
# As the dashboard does once it has the result: the port in the state, the request settled.
wait_sync '{"firewall_state": {"closed_ports": [{"port": 6379, "proto": "tcp"}], "egress_blocked": []}, "firewall_actions": null}' || pf sync "no sync after close_port"
systemctl restart infrafence-agent
for _ in $(seq 1 30); do [ -S "$sock" ] && break; sleep 1; done
sleep 10
[ -z "$(dbx)" ] || pf db_exposed_again "reported again after a restart with the port closed: $(dbx) $(journalctl -u infrafence-agent --since -2min --no-pager 2>/dev/null | grep -E "dbwatcher|firewall\]" | tail -8)"
# Open again for the following checks (firewall.sh).
wait_sync '{"firewall_state": {"closed_ports": [], "egress_blocked": []}, "firewall_actions": null}' || pf sync "no sync to reopen 6379"
for _ in $(seq 1 30); do iptables -S INFRAFENCE-PORTS 2>/dev/null | grep -q -- "--ctorigdstport 6379 " || break; sleep 1; done
iptables -S INFRAFENCE-PORTS 2>/dev/null | grep -q -- "--ctorigdstport 6379 " && pf reopen_6379 "still closed"

if ! { command -v ip6tables >/dev/null && ip6tables -S INPUT >/dev/null 2>&1; }; then
  sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 2>/dev/null
  ip link add ifv6test type dummy && ip link set ifv6test up &&
    ip -6 addr add 2a01:4f8:ffff::10/64 dev ifv6test nodad || pf v6_setup "no public IPv6 address"
  curl -s "$API/listen?addr=%5B::%5D:27017" >/dev/null
  systemctl restart infrafence-agent
  for _ in $(seq 1 30); do [ -S "$sock" ] && break; sleep 1; done
  for _ in $(seq 1 30); do [ -n "$(dbx 27017)" ] && break; sleep 1; done
  grep -q '"state":"open"' <<<"$(dbx 27017)" || pf v6_db_exposed "$(dbx 27017) (no open db_exposed for 27017)"
  wait_sync '{"firewall_actions": [{"id": 152, "kind": "close_port", "port": 27017, "proto": "tcp"}]}' || pf sync "no sync for close_port 27017"
  for _ in $(seq 1 60); do grep -q '"action_id":"152"' <<<"$(curl -s "$API/state")" && break; sleep 1; done
  ev=$(curl -s "$API/state" | grep -o '"type":"firewall_action_[a-z_]*"[^}]*"action_id":"152"[^}]*')
  grep -q 'IPv4 only: still reachable over IPv6' <<<"$ev" || pf v6_close_message "$ev"
  e=$(dbx 27017)
  grep -q '"state":"open"' <<<"$e" || pf v6_stays_open "resolved although reachable over IPv6: $e"
  ip link del ifv6test 2>/dev/null
  wait_sync '{"firewall_state": {"closed_ports": [], "egress_blocked": []}, "firewall_actions": null}' || pf sync "no sync to reopen 27017"
fi

# ── the WHM plugin's version: none here, then a host that looks like cPanel
# with the plugin's VERSION file. The heartbeat carries it; the latest
# version comes from the sync; both show in panel status. ──
# last_hb_after N: the body of a heartbeat sent after the Nth.
hbs() { curl -s "$API/state" | grep -o '"heartbeats":[0-9]*' | cut -d: -f2; }
last_hb_after() {
  for _ in $(seq 1 90); do [ "$(hbs)" -gt "$1" ] && break; sleep 1; done
  curl -s "$API/state" | grep -o '"last_heartbeat":{.*' | head -c 20000
}
hb=$(last_hb_after "$(hbs)")
grep -q '"panel_plugin":null' <<<"$hb" || pf plugin_none_heartbeat "$(grep -o '"panel_plugin":[^,]*' <<<"$hb")"
out=$(pcmd status)
{ grep -q '"plugin_installed":null' <<<"$out" && grep -q '"plugin_latest":null' <<<"$out"; } || pf plugin_none_status "$out"
mkdir -p /usr/local/cpanel /usr/local/share/infrafence-whm
echo 11.130.0.1 >/usr/local/cpanel/version
echo 1.0.2 >/usr/local/share/infrafence-whm/VERSION
before=$(hbs)
systemctl restart infrafence-agent
for _ in $(seq 1 30); do [ -S "$sock" ] && break; sleep 1; done
grep -q '"plugin_installed":"1.0.2"' <<<"$(pcmd status)" || pf plugin_installed "$(pcmd status)"
hb=$(last_hb_after "$before")
grep -q '"panel_plugin":{"panel":"whm","version":"1.0.2"}' <<<"$hb" || pf plugin_heartbeat "$(grep -o '"panel_plugin":[^}]*}*' <<<"$hb")"
wait_sync '{"panel_plugin_latest": {"whm": "1.0.3"}}' || pf sync "no sync with panel_plugin_latest"
out=$(pcmd status)
{ grep -q '"plugin_installed":"1.0.2"' <<<"$out" && grep -q '"plugin_latest":"1.0.3"' <<<"$out" &&
  grep -q '"control_panel":"cpanel"' <<<"$out"; } || pf plugin_latest "$out"
# A malformed value is ignored, and never fails the sync.
wait_sync '{"panel_plugin_latest": {"whm": "<b>1.0.4</b>"}, "bans": [{"id":12,"ip_address":"203.0.113.12","expires_at":null}]}' || pf sync "no sync with a bad panel_plugin_latest"
grep -q '"plugin_latest":null' <<<"$(pcmd status)" || pf plugin_latest_bad "$(pcmd status)"
banned 203.0.113.12 || pf plugin_latest_bad_sync "the rest of the sync was not applied"
# The detection only reads: nothing of the plugin's was changed.
[ "$(cat /usr/local/share/infrafence-whm/VERSION)" = 1.0.2 ] || pf plugin_file_changed
# Not cPanel any more.
rm -rf /usr/local/cpanel /usr/local/share/infrafence-whm
curl -s -X POST "$API/set-sync" -d '{"panel_plugin_latest": null, "bans": null}' >/dev/null
systemctl restart infrafence-agent
for _ in $(seq 1 30); do [ -S "$sock" ] && break; sleep 1; done

# Who reaches the server (agent 1.0.41): the administrator's SSH login read
# from the logs before the install (test/distro/loginhist.sh) is a known
# login; the database clients answer (filled in test/distro/dbclients.sh).
out=$(pcmd ssh-logins --limit 500)
if grep -q '"ok":true' <<<"$out" && grep -q '"days":30' <<<"$out"; then
  if [ "${R_LOGINHIST:-}" = ok ]; then
    row=$(grep -o "{[^{}]*\"ip\":\"$LH_ADMIN\"[^{}]*}" <<<"$out")
    { grep -q '"imported":true' <<<"$row" && grep -q '"users":\["root"' <<<"$row" && grep -q '"allowed":false' <<<"$row" &&
      grep -q '"protected":true' <<<"$row" && grep -q '"not_protected":null' <<<"$row"; } ||
      pf ssh_logins "$LH_ADMIN: ${row:-missing} in $(head -c 600 <<<"$out")"
  fi
else
  pf ssh_logins "$out"
fi
out=$(pcmd db-clients)
{ grep -q '"ok":true' <<<"$out" && grep -q '"clients":\[' <<<"$out" && grep -q '"min_days":3' <<<"$out"; } || pf db_clients "$out"
# Mail, WAF and database event details are checked in test/distro/mail.sh.

# Back to the default sync for the following checks.
curl -s -X POST "$API/set-sync" -d '{"bans": null, "whitelists": null, "firewall_state": null, "resolutions": null}' >/dev/null

[ -z "$pfail" ] && R_PANEL=ok
EXTRA_RESULT="${EXTRA_RESULT:-} panel=${R_PANEL}"
[ "$R_PANEL" = ok ] || EXTRA_FAIL=1
