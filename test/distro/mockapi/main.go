// Command mockapi is a stand-in for the InfraFence dashboard used by
// test/distro/run.sh: it serves the agent binary to install.sh, answers the
// agent API with a minimal configuration and records the bans and events the
// agent reports, which the test reads back from /state.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"io"
	"log"
	"log/syslog"
	"maps"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type state struct {
	mu         sync.Mutex
	Registered bool `json:"registered"`
	// LastRegister is the body of the latest registration (the install
	// token blanked).
	LastRegister json.RawMessage `json:"last_register,omitempty"`
	// Modes are the bodies of /api/v1/agent/mode (appliance GUI).
	Modes      []json.RawMessage `json:"modes,omitempty"`
	Heartbeats int               `json:"heartbeats"`
	// LastHeartbeat is the body of the latest heartbeat.
	LastHeartbeat json.RawMessage `json:"last_heartbeat,omitempty"`
	Syncs         int             `json:"syncs"`
	// Denied counts the agent API calls refused while /deny is on.
	Denied int `json:"denied"`
	// GeoIPRequests counts the requests for the country database.
	GeoIPRequests int               `json:"geoip_requests"`
	Bans          []json.RawMessage `json:"bans"`
	Events        []json.RawMessage `json:"events"`
	// InstallReports are install.sh's progress reports (valid JSON only);
	// InstallInvalid counts those that were not.
	InstallReports []json.RawMessage `json:"install_reports"`
	InstallInvalid int               `json:"install_invalid"`
	// LastScan is the latest hardening scan result the agent submitted.
	LastScan json.RawMessage `json:"last_scan,omitempty"`
	// MalwareChunks and MalwareCompletes are the malware scan chunks and
	// completions the agent sent (the last 200 of each).
	MalwareChunks    []json.RawMessage `json:"malware_chunks"`
	MalwareCompletes []json.RawMessage `json:"malware_completes"`
	// DBClients are the bodies of /api/v1/agent/db-clients (the last 200).
	DBClients []json.RawMessage `json:"db_clients"`
	// InfoCalls counts the requests for the attack map ("map:24",
	// "map:168") and the security score ("score").
	InfoCalls map[string]int `json:"info_calls"`
	// SSHLogins is the latest login history the agent sent.
	SSHLogins json.RawMessage `json:"ssh_logins,omitempty"`
	// Router agent (test/router): the register body, the latest device
	// inventory, the rule acknowledgements and the domain list requests.
	RegisterBody  json.RawMessage   `json:"register_body,omitempty"`
	RouterDevices json.RawMessage   `json:"router_devices,omitempty"`
	RuleAcks      []json.RawMessage `json:"rule_acks,omitempty"`
	DomainLists   int               `json:"domain_list_requests"`
	SyncQueries   []string          `json:"sync_queries,omitempty"`
	// domains is the router domain list served at
	// /api/v1/agent/router/domains (set through /set-domains).
	domains []byte
	// extra holds fields set through /set-sync, merged into every sync
	// reply; version bumps on each change so the agent syncs again.
	extra   map[string]json.RawMessage
	version int
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "listen address")
	binary := flag.String("binary", "", "agent binary served at /releases/infrafence-agent-linux-<arch>")
	geoip := flag.String("geoip", "/tmp/mockapi-geoip.mmdb", "country database served at /api/v1/agent/geoip (missing: 503)")
	dockerSock := flag.String("docker-sock", "", "serve a Coolify server's Docker API on this Unix socket instead (docker.go)")
	traefikLog := flag.String("traefik-log", "", "with -docker-sock: coolify-proxy's access log, off (\"\"), file or stdout (docker.go)")
	traefikOut := flag.String("traefik-out", "", "with -traefik-log=stdout: the file the real Traefik's output goes to, served as the container's logs")
	shopAddr := flag.String("shop", "", "serve a shop backend (200 to everything) on this address instead")
	sigPub := flag.String("sig-pub", "", "sign the binary with a throwaway key (served at .sig) and write its public key here")
	feedDir := flag.String("feed", "", "serve this directory at /feed/ (the router package feed, test/router)")
	flag.Parse()
	if *shopAddr != "" {
		log.Fatal(http.ListenAndServe(*shopAddr, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("ok"))
		})))
	}
	if *dockerSock != "" {
		serveDocker(*dockerSock, *traefikLog, *traefikOut)
		return
	}

	bin, err := os.ReadFile(*binary)
	if err != nil {
		log.Fatalf("read binary: %v", err)
	}
	sum := sha256.Sum256(bin)
	st := &state{extra: map[string]json.RawMessage{}, InfoCalls: map[string]int{}}
	// offline: the agent API answers 503, as a dashboard that is down.
	var offline atomic.Bool
	// deny: the agent API refuses the agent, "suspended" (403
	// {"error":"suspended"}) or "unauthorized" (401); empty: off.
	var deny atomic.Value
	deny.Store("")
	// plan: the organization's plan in every sync's config (the panel
	// plugins are for paid plans); empty: not sent, as an older dashboard.
	var plan atomic.Value
	plan.Store("pro")

	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}

	// Test control: /checksum?mode=missing (404) or mode=bad (another
	// file's) for the release checksum; mode=nosig: no signature (404);
	// mode=ok: the right ones.
	var checksum atomic.Value
	checksum.Store("ok")
	mux := http.NewServeMux()
	var listenersMu sync.Mutex
	listeners := map[string]net.Listener{}
	mux.HandleFunc("/checksum", func(w http.ResponseWriter, r *http.Request) {
		checksum.Store(r.URL.Query().Get("mode"))
		reply(w, map[string]any{"status": "ok"})
	})
	releaseSig := ""
	if *sigPub != "" {
		releaseSig = releaseSigner(bin, *sigPub)
	}
	audits := &auditStore{}
	mux.HandleFunc("/api/v1/audit/report", audits.handleAuditReport)
	mux.HandleFunc("/audit-state", audits.handleState)
	mux.HandleFunc("/audit-last", audits.handleLast)
	// Every request for a release file, for tests that must download nothing.
	var releaseHits atomic.Int64
	mux.HandleFunc("/release-hits", func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]any{"hits": releaseHits.Load()})
	})
	mux.HandleFunc("/releases/", func(w http.ResponseWriter, r *http.Request) {
		releaseHits.Add(1)
		if strings.HasSuffix(r.URL.Path, ".sig") {
			if releaseSig == "" || checksum.Load() == "nosig" {
				http.NotFound(w, r)
				return
			}
			_, _ = io.WriteString(w, releaseSig)
			return
		}
		if strings.HasSuffix(r.URL.Path, ".sha256") {
			switch checksum.Load() {
			case "missing":
				http.NotFound(w, r)
			case "bad":
				other := sha256.Sum256([]byte("not the agent"))
				_, _ = io.WriteString(w, hex.EncodeToString(other[:])+"  infrafence-agent\n")
			default:
				_, _ = io.WriteString(w, hex.EncodeToString(sum[:])+"  infrafence-agent\n")
			}
			return
		}
		_, _ = w.Write(bin)
	})
	mux.HandleFunc("/api/v1/agents/register", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		var reg map[string]any
		if json.Unmarshal(body, &reg) == nil {
			if _, ok := reg["install_token"]; ok {
				reg["install_token"] = "(set)"
			}
			body, _ = json.Marshal(reg)
		}
		st.mu.Lock()
		st.Registered = true
		if json.Valid(body) {
			st.LastRegister = body
			st.RegisterBody = body
		}
		st.mu.Unlock()
		reply(w, map[string]any{"token": "distro-test-token", "agent": map[string]any{"id": 1}})
	})
	mux.HandleFunc("/api/v1/agent/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		st.mu.Lock()
		st.Heartbeats++
		if json.Valid(body) {
			st.LastHeartbeat = body
		}
		version := st.version
		st.mu.Unlock()
		reply(w, map[string]any{"status": "ok", "config_version": strconv.Itoa(version)})
	})
	mux.HandleFunc("/api/v1/agent/sync", func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		st.Syncs++
		if q := r.URL.RawQuery; q != "" && len(st.SyncQueries) < 20 {
			st.SyncQueries = append(st.SyncQueries, q)
		}
		out := map[string]any{
			"status": "ok",
			"config": map[string]any{"bf_threshold": 5, "bf_window": 60, "monitor_mode": false},
			"rules":  []any{}, "bans": []any{}, "whitelists": []any{},
		}
		for k, v := range st.extra {
			out[k] = v
		}
		st.mu.Unlock()
		if p := plan.Load().(string); p != "" {
			cfg := map[string]any{}
			if raw, ok := out["config"].(json.RawMessage); ok {
				_ = json.Unmarshal(raw, &cfg)
			} else {
				cfg = maps.Clone(out["config"].(map[string]any))
			}
			cfg["plan"] = p
			out["config"] = cfg
		}
		reply(w, out)
	})
	// The appliance GUI's mode switch: recorded, and applied to the sync's
	// config like the dashboard would (monitor_mode), bumping the version.
	mux.HandleFunc("/api/v1/agent/mode", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Mode string `json:"mode"`
		}
		raw, _ := io.ReadAll(r.Body)
		if json.Unmarshal(raw, &body) != nil || (body.Mode != "protect" && body.Mode != "monitor") {
			http.Error(w, "bad mode", http.StatusUnprocessableEntity)
			return
		}
		st.mu.Lock()
		st.Modes = append(st.Modes, raw)
		cfg := map[string]any{"bf_threshold": 5, "bf_window": 60}
		if old, ok := st.extra["config"]; ok {
			_ = json.Unmarshal(old, &cfg)
		}
		cfg["monitor_mode"] = body.Mode == "monitor"
		b, _ := json.Marshal(cfg)
		st.extra["config"] = b
		st.version++
		st.mu.Unlock()
		reply(w, map[string]any{"status": "ok", "mode": body.Mode})
	})
	// Test control: top-level keys of the posted object replace those of the
	// sync reply (null removes one; send the whole "config" to change it).
	// "resolutions" goes at the top level, as the dashboard sends it.
	mux.HandleFunc("/set-sync", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		st.mu.Lock()
		for k, v := range body {
			if string(v) == "null" {
				delete(st.extra, k)
			} else {
				st.extra[k] = v
			}
		}
		st.version++
		st.mu.Unlock()
		reply(w, map[string]any{"status": "ok"})
	})
	// Test control: /plan?name=starter sets the plan the syncs send
	// (name= empty: none) and makes the agent sync again.
	mux.HandleFunc("/plan", func(w http.ResponseWriter, r *http.Request) {
		plan.Store(r.URL.Query().Get("name"))
		st.mu.Lock()
		st.version++
		st.mu.Unlock()
		reply(w, map[string]any{"status": "ok", "plan": plan.Load()})
	})
	// Test control: /offline?on=1 makes every agent API call fail with 503
	// until /offline?on=0.
	mux.HandleFunc("/offline", func(w http.ResponseWriter, r *http.Request) {
		offline.Store(r.URL.Query().Get("on") == "1")
		reply(w, map[string]any{"status": "ok", "offline": offline.Load()})
	})
	// Test control: /deny?mode=suspended (403 {"error":"suspended"}) or
	// /deny?mode=unauthorized (401) refuses every agent API call until
	// /deny?mode=off.
	mux.HandleFunc("/deny", func(w http.ResponseWriter, r *http.Request) {
		mode := r.URL.Query().Get("mode")
		if mode == "off" {
			mode = ""
		}
		deny.Store(mode)
		reply(w, map[string]any{"status": "ok", "deny": mode})
	})
	// Test control: listen on a TCP port (accept and close), for the
	// close_port / block_egress cases. net=tcp4: IPv4 only (default "tcp":
	// a wildcard address is a dual-stack IPv6 socket). hold=1 keeps each
	// connection open until the client closes it (a database client).
	mux.HandleFunc("/listen", func(w http.ResponseWriter, r *http.Request) {
		network := "tcp"
		if n := r.URL.Query().Get("net"); n == "tcp4" || n == "tcp6" {
			network = n
		}
		ln, err := net.Listen(network, r.URL.Query().Get("addr"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		listenersMu.Lock()
		listeners[r.URL.Query().Get("addr")] = ln
		listenersMu.Unlock()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				if r.URL.Query().Get("hold") == "1" {
					go func() { _, _ = io.Copy(io.Discard, c); c.Close() }()
					continue
				}
				c.Close()
			}
		}()
		reply(w, map[string]any{"status": "ok"})
	})
	// Test control: stop listening on addr (as given to /listen).
	mux.HandleFunc("/unlisten", func(w http.ResponseWriter, r *http.Request) {
		listenersMu.Lock()
		if ln := listeners[r.URL.Query().Get("addr")]; ln != nil {
			ln.Close()
			delete(listeners, r.URL.Query().Get("addr"))
		}
		listenersMu.Unlock()
		reply(w, map[string]any{"status": "ok"})
	})
	// Test control: send msg to the local syslog socket (journald) with the
	// mail facility and tag as the program name, as Postfix does
	// (mail_journal case: no rsyslog, no mail log file).
	mux.HandleFunc("/syslog", func(w http.ResponseWriter, r *http.Request) {
		sl, err := syslog.New(syslog.LOG_MAIL|syslog.LOG_INFO, r.URL.Query().Get("tag"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer sl.Close()
		if err := sl.Info(r.URL.Query().Get("msg")); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		reply(w, map[string]any{"status": "ok"})
	})
	mux.HandleFunc("/api/v1/install/status", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		st.mu.Lock()
		if json.Valid(body) {
			st.InstallReports = append(st.InstallReports, json.RawMessage(body))
		} else {
			st.InstallInvalid++
		}
		st.mu.Unlock()
		reply(w, map[string]any{"status": "ok"})
	})
	mux.HandleFunc("/api/v1/agent/bans", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		st.mu.Lock()
		st.Bans = append(st.Bans, body)
		st.mu.Unlock()
		reply(w, map[string]any{"status": "ok", "id": len(st.Bans)})
	})
	mux.HandleFunc("/api/v1/agent/ssh-logins", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if json.Valid(body) {
			st.mu.Lock()
			st.SSHLogins = body
			st.mu.Unlock()
		}
		reply(w, map[string]any{"status": "ok"})
	})
	mux.HandleFunc("/api/v1/agent/db-clients", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		st.mu.Lock()
		if json.Valid(body) {
			st.DBClients = append(st.DBClients, body)
			if len(st.DBClients) > 200 {
				st.DBClients = st.DBClients[len(st.DBClients)-200:]
			}
		}
		st.mu.Unlock()
		reply(w, map[string]any{"status": "ok"})
	})
	mux.HandleFunc("/api/v1/agent/scan-results", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		st.mu.Lock()
		st.LastScan = body
		st.mu.Unlock()
		reply(w, map[string]any{"status": "ok"})
	})
	mux.HandleFunc("/api/v1/agent/events", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Events []json.RawMessage `json:"events"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		st.mu.Lock()
		st.Events = append(st.Events, body.Events...)
		st.mu.Unlock()
		reply(w, map[string]any{"status": "ok"})
	})
	// The attack map and the security score of "panel map" and "panel
	// score"; /info-down?on=1 answers 404 (a dashboard without them).
	var infoDown atomic.Bool
	mux.HandleFunc("/info-down", func(w http.ResponseWriter, r *http.Request) {
		infoDown.Store(r.URL.Query().Get("on") == "1")
		reply(w, map[string]any{"status": "ok"})
	})
	info := func(key string, body map[string]any) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			k := key
			if key == "map" {
				k = "map:" + r.URL.Query().Get("hours")
			}
			st.mu.Lock()
			st.InfoCalls[k]++
			st.mu.Unlock()
			if infoDown.Load() {
				http.NotFound(w, r)
				return
			}
			// Computed now: an answer older than an hour is stale.
			b := maps.Clone(body)
			b["generated_at"] = time.Now().UTC().Format(time.RFC3339)
			if key == "map" {
				b["hours"] = 24
				if r.URL.Query().Get("hours") == "168" {
					b["hours"] = 168
				}
			}
			reply(w, b)
		}
	}
	mux.HandleFunc("/api/v1/agent/map", info("map", map[string]any{
		"total":      map[string]any{"attacks": 123},
		"countries":  []any{map[string]any{"code": "CN", "attacks": 40}, map[string]any{"code": "US", "attacks": 12}},
		"categories": []any{map[string]any{"cat": "ssh", "attacks": 30}, map[string]any{"cat": "web", "attacks": 5}}}))
	mux.HandleFunc("/api/v1/agent/score", info("score", map[string]any{
		"score": 72, "grade": "C",
		"items": []any{map[string]any{"key": "hardening", "points": 12, "detail": map[string]any{"failed": 22, "total": 43}}},
		"trend": []any{map[string]any{"day": "2026-10-20", "score": 70}, map[string]any{"day": "2026-10-24", "score": 72}}}))
	// The country database, tagged with its SHA-256 like the dashboard.
	mux.HandleFunc("/api/v1/agent/geoip", func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		st.GeoIPRequests++
		st.mu.Unlock()
		data, err := os.ReadFile(*geoip)
		if err != nil {
			http.Error(w, `{"error":"no database"}`, http.StatusServiceUnavailable)
			return
		}
		sum := sha256.Sum256(data)
		tag := `"` + hex.EncodeToString(sum[:]) + `"`
		w.Header().Set("ETag", tag)
		if r.Header.Get("If-None-Match") == tag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(data)
	})
	keep := func(list *[]json.RawMessage, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 8<<20))
		if !json.Valid(body) {
			return
		}
		st.mu.Lock()
		*list = append(*list, body)
		if len(*list) > 200 {
			*list = (*list)[len(*list)-200:]
		}
		st.mu.Unlock()
	}
	mux.HandleFunc("/api/v1/agent/malware-scan-results/chunk", func(w http.ResponseWriter, r *http.Request) {
		keep(&st.MalwareChunks, r)
		reply(w, map[string]any{"status": "ok", "scan_id": 1, "roots_received": 1})
	})
	mux.HandleFunc("/api/v1/agent/malware-scan-results/complete", func(w http.ResponseWriter, r *http.Request) {
		keep(&st.MalwareCompletes, r)
		reply(w, map[string]any{"status": "ok"})
	})
	// Router agent: the domain list (ETag'd, If-None-Match answered 304),
	// the device inventory and rule acknowledgements.
	mux.HandleFunc("/set-domains", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 16<<20))
		st.mu.Lock()
		st.domains = body
		st.version++
		st.mu.Unlock()
		sum := sha256.Sum256(body)
		reply(w, map[string]any{"status": "ok", "etag": `"` + hex.EncodeToString(sum[:8]) + `"`})
	})
	mux.HandleFunc("/api/v1/agent/router/domains", func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		st.DomainLists++
		body := st.domains
		st.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer distro-test-token" {
			http.Error(w, `{"message":"Unauthenticated."}`, http.StatusUnauthorized)
			return
		}
		sum := sha256.Sum256(body)
		tag := `"` + hex.EncodeToString(sum[:8]) + `"`
		w.Header().Set("ETag", tag)
		if r.Header.Get("If-None-Match") == tag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(body)
	})
	mux.HandleFunc("/api/v1/agent/router-devices", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if json.Valid(body) {
			st.mu.Lock()
			st.RouterDevices = body
			st.mu.Unlock()
		}
		reply(w, map[string]any{"status": "ok"})
	})
	mux.HandleFunc("/api/v1/agent/rules/", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		st.mu.Lock()
		if json.Valid(body) && len(st.RuleAcks) < 200 {
			st.RuleAcks = append(st.RuleAcks, json.RawMessage(`{"path":`+strconv.Quote(r.URL.Path)+`,"body":`+string(body)+`}`))
		}
		st.mu.Unlock()
		reply(w, map[string]any{"status": "ok"})
	})
	if *feedDir != "" {
		mux.Handle("/feed/", http.StripPrefix("/feed/", http.FileServer(http.Dir(*feedDir))))
	}
	mux.HandleFunc("/state", func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		defer st.mu.Unlock()
		reply(w, st)
	})
	// Everything else the agent posts (metrics, scans, audits...): accepted.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		reply(w, map[string]any{"status": "ok"})
	})

	// Test control: /ratelimit?path=/api/v1/agent/router-devices&on=1
	// answers 429 (Retry-After: 60) on that path until on=0 (router test).
	var limitedMu sync.Mutex
	limited := map[string]bool{}
	var limitedHits atomic.Int64
	mux.HandleFunc("/ratelimit", func(w http.ResponseWriter, r *http.Request) {
		limitedMu.Lock()
		limited[r.URL.Query().Get("path")] = r.URL.Query().Get("on") == "1"
		limitedMu.Unlock()
		reply(w, map[string]any{"status": "ok", "hits": limitedHits.Load()})
	})

	log.Printf("mockapi listening on %s", *addr)
	log.Fatal(http.ListenAndServe(*addr, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limitedMu.Lock()
		isLimited := limited[r.URL.Path]
		limitedMu.Unlock()
		if isLimited {
			limitedHits.Add(1)
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Retry-After", "60")
			http.Error(w, `{"message":"Too Many Attempts."}`, http.StatusTooManyRequests)
			return
		}
		if offline.Load() && strings.HasPrefix(r.URL.Path, "/api/") {
			http.Error(w, "offline", http.StatusServiceUnavailable)
			return
		}
		if mode := deny.Load().(string); mode != "" && strings.HasPrefix(r.URL.Path, "/api/") {
			_, _ = io.Copy(io.Discard, r.Body)
			st.mu.Lock()
			st.Denied++
			st.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if mode == "unauthorized" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"message":"Unauthenticated."}`)
				return
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":"suspended"}`)
			return
		}
		mux.ServeHTTP(w, r)
	})))
}
