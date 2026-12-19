package watcher

import (
	"bytes"
	"errors"
	"log"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Without nginx nothing is logged; a failing nginx -T is logged once until
// the failure changes or nginx -T works again.
func TestDetectNginxLogInfoLogsOnce(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	oldDump := nginxDump
	t.Cleanup(func() {
		log.SetOutput(os.Stderr)
		nginxDump = oldDump
		nginxDumpFailure.last = ""
	})
	var out []byte
	var err error
	nginxDump = func() ([]byte, error) { return out, err }
	count := func() int { return strings.Count(buf.String(), "nginx -T failed") }

	err = &exec.Error{Name: "nginx", Err: exec.ErrNotFound}
	for range 3 {
		detectNginxLogInfo()
	}
	if buf.Len() != 0 {
		t.Fatalf("logged without nginx: %s", buf.String())
	}

	out, err = []byte("nginx: [emerg] unknown directive"), errors.New("exit status 1")
	for range 3 {
		detectNginxLogInfo()
	}
	if count() != 1 {
		t.Fatalf("same failure logged %d times", count())
	}
	out = []byte("nginx: [emerg] another")
	detectNginxLogInfo()
	if count() != 2 {
		t.Fatalf("changed failure not logged: %s", buf.String())
	}

	out, err = []byte("# configuration file /etc/nginx/nginx.conf:\nhttp { server { server_name a.example; access_log /var/log/nginx/a.log; } }\n"), nil
	detectNginxLogInfo()
	if !strings.Contains(buf.String(), "works again") {
		t.Fatalf("recovery not logged: %s", buf.String())
	}
	out, err = []byte("nginx: [emerg] another"), errors.New("exit status 1")
	detectNginxLogInfo()
	if count() != 3 {
		t.Fatalf("failure after recovery not logged: %d", count())
	}
}
