package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestStandaloneSendsNothing(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "token")
	c.SetStandalone()
	if _, err := c.Sync(); !IsStandalone(err) || !IsHeld(err) {
		t.Fatalf("sync: %v", err)
	}
	if _, err := c.Heartbeat(HeartbeatRequest{Status: "online"}); !IsStandalone(err) || !IsHeld(err) {
		t.Fatalf("heartbeat: %v", err)
	}
	if err := c.ReportBan(BanRequest{IPAddress: "192.0.2.1"}); !IsStandalone(err) {
		t.Fatalf("ban: %v", err)
	}
	if err := c.DeliverEvents([]EventRequest{{Type: "x", Severity: "info"}}); !IsStandalone(err) {
		t.Fatalf("deliver: %v", err)
	}
	var out map[string]any
	if err := c.getInfo(context.Background(), "/api/v1/agent/x", &out); !IsStandalone(err) {
		t.Fatalf("getInfo: %v", err)
	}
	// Even a request built by hand never dials.
	if _, err := c.httpClient.Get(srv.URL); err == nil {
		t.Fatal("the transport dialed")
	}
	if err := c.ReportEvents([]EventRequest{{Type: "ssh_bruteforce", Severity: "high"}}); err != nil {
		t.Fatalf("events are queued: %v", err)
	}
	time.Sleep(2 * eventFlushEvery / 5)
	if q := c.EventQueueInfo(); q.Queued == 0 && q.OnDisk == 0 {
		t.Fatalf("event not kept: %+v", q)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("%d request(s) reached the server", n)
	}
	if IsStandalone(nil) || IsStandalone(&statusError{code: 500}) {
		t.Fatal("IsStandalone of other errors")
	}
}
