package updater

import (
	"strings"
	"testing"
)

const oldUnit = `[Unit]
Description=InfraFence Security Agent

[Service]
Type=simple
ExecStartPre=/usr/local/bin/infrafence-agent-recover.sh
ExecStart=/usr/local/bin/infrafence-agent start
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
`

func TestWithMemoryLimits(t *testing.T) {
	got, changed := withMemoryLimits(oldUnit, 252)
	if !changed {
		t.Fatal("unit without a ceiling left unchanged")
	}
	want := "ExecStart=/usr/local/bin/infrafence-agent start\nMemoryHigh=1G\nMemoryMax=2G\nRestart=always\n"
	if !strings.Contains(got, want) {
		t.Errorf("got:\n%s", got)
	}
	if strings.Count(got, "Restart=always") != 1 || !strings.HasSuffix(got, "WantedBy=multi-user.target\n") {
		t.Errorf("rest of the unit changed:\n%s", got)
	}
	// Once there, never added again.
	if again, changed := withMemoryLimits(got, 252); changed || again != got {
		t.Errorf("added twice:\n%s", again)
	}

	// systemd 219 (CentOS 7) knows only MemoryLimit=.
	if got, _ := withMemoryLimits(oldUnit, 219); !strings.Contains(got, "start\nMemoryLimit=2G\nRestart") || strings.Contains(got, "MemoryMax") {
		t.Errorf("systemd 219:\n%s", got)
	}
	// Unknown version: the current keys.
	if got, _ := withMemoryLimits(oldUnit, 0); !strings.Contains(got, "MemoryMax=2G") {
		t.Errorf("unknown version:\n%s", got)
	}
	// An administrator's own limit is kept.
	admin := strings.Replace(oldUnit, "Restart=always", "MemoryMax=4G\nRestart=always", 1)
	if got, changed := withMemoryLimits(admin, 252); changed || got != admin {
		t.Errorf("administrator's limit changed:\n%s", got)
	}
	// An ExecStart= continued on the next line is not split.
	cont := strings.Replace(oldUnit, "infrafence-agent start", "infrafence-agent \\\n  start", 1)
	if _, changed := withMemoryLimits(cont, 252); changed {
		t.Error("continued ExecStart= split")
	}
	// No ExecStart=: not our unit's shape, left alone.
	if _, changed := withMemoryLimits("[Service]\nType=simple\n", 252); changed {
		t.Error("unit without ExecStart= changed")
	}
}
