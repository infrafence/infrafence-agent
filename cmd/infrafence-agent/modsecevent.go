package main

import (
	"strconv"
	"strings"
	"time"

	"github.com/infrafence/infrafence-agent/internal/api"
	"github.com/infrafence/infrafence-agent/internal/modsecurity"
)

// modsecEvent is the event of a ModSecurity audit log entry. A request that
// ModSecurity let through is "info" whatever the severity of its rules, with
// blocked=false: the dashboard counts only warning and critical events as
// attacks when it decides on bans.
func modsecEvent(entry modsecurity.AuditEntry) api.EventRequest {
	attackCat := entry.AttackCategory()
	eventType := modsecurity.MapAttackToEventType(attackCat)
	severity := modsecurity.MapSeverityToInfraFence(entry.HighestSeverity())
	blocked := entry.Blocked()
	if !blocked {
		severity = "info"
	}

	// Collect rule IDs and messages for details
	var ruleIDs, ruleMsgs []string
	for _, r := range entry.Rules {
		if r.ID != "" {
			ruleIDs = append(ruleIDs, r.ID)
		}
		if r.Msg != "" {
			ruleMsgs = append(ruleMsgs, r.Msg)
		}
	}

	details := map[string]string{
		"source":      "modsecurity",
		"attack_type": attackCat,
		"rule_ids":    strings.Join(ruleIDs, ","),
		"uri":         entry.URI,
		"action":      entry.Action,
		"engine_mode": entry.EngineMode,
		"blocked":     strconv.FormatBool(blocked),
	}
	if rs := entry.Ruleset(); rs != "" {
		details["waf_ruleset"] = rs
	}
	if entry.Host != "" {
		details["domain"] = entry.Host
	}
	if entry.Method != "" {
		details["method"] = entry.Method
	}
	if entry.StatusCode != "" {
		details["status_code"] = entry.StatusCode
	}
	if len(ruleMsgs) > 0 {
		msg := strings.Join(ruleMsgs, "; ")
		if len(msg) > 500 {
			msg = msg[:500]
		}
		details["rule_messages"] = msg
	}
	if entry.UserAgent != "" {
		details["user_agent"] = entry.UserAgent
	}
	// The CVE the request tried to exploit, when a matched rule is about one.
	if cves := entry.CVEs(); len(cves) > 0 {
		details["cve"] = cves[0]
		if len(cves) > 1 {
			details["cves"] = strings.Join(cves, ",")
		}
	}

	return api.EventRequest{
		Type:       eventType,
		Severity:   severity,
		SourceIP:   entry.SourceIP,
		Details:    details,
		OccurredAt: time.Now().UTC().Format(time.RFC3339),
	}
}
