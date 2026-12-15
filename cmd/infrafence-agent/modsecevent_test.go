package main

import (
	"testing"

	"github.com/infrafence/infrafence-agent/internal/modsecurity"
)

// An attack ModSecurity only logged is not counted towards a ban: "info",
// blocked=false. A block keeps the severity of its rule.
func TestModsecEventSeverity(t *testing.T) {
	e := modsecurity.AuditEntry{SourceIP: "198.51.100.23", StatusCode: "200", Rules: []modsecurity.RuleMatch{
		{ID: "942100", Msg: "SQL Injection Attack", Severity: "CRITICAL", Tags: []string{"attack-sqli"}}}}
	if ev := modsecEvent(e); ev.Type != "sql_injection" || ev.Severity != "info" || ev.Details["blocked"] != "false" {
		t.Errorf("let through: %+v", ev)
	}
	e.Denied, e.StatusCode = true, "403"
	if ev := modsecEvent(e); ev.Type != "sql_injection" || ev.Severity != "critical" || ev.Details["blocked"] != "true" {
		t.Errorf("blocked: %+v", ev)
	}
}
