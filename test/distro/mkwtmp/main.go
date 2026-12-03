// Command mkwtmp appends a login record (glibc struct utmp, USER_PROCESS)
// to a wtmp file for test/distro: an SSH login of the past, as sshd writes
// it, with the client's address. Not every test image has utmpdump (Ubuntu
// 26.04 has none). Usage: mkwtmp -out FILE -user deploy -ip 198.18.7.8
// [-line pts/1] [-ago 240h].
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"time"
)

// glibc's struct utmp on every Linux architecture the agent ships for: 384
// bytes, 32-bit times.
const (
	utmpSize    = 384
	userProcess = 7
	offPid      = 4
	offLine     = 8
	offID       = 40
	offUser     = 44
	offHost     = 76
	offSec      = 340
	offAddr     = 348
)

// record returns the login record of user from ip on line at t.
func record(user, ip, line string, pid int, t time.Time) ([]byte, error) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return nil, err
	}
	if len(user) > 32 || len(line) > 32 || len(ip) > 256 {
		return nil, fmt.Errorf("user, line or address too long")
	}
	rec := make([]byte, utmpSize)
	binary.NativeEndian.PutUint16(rec[0:], userProcess)
	binary.NativeEndian.PutUint32(rec[offPid:], uint32(pid))
	copy(rec[offLine:], line)
	id := line
	if len(id) > 4 {
		id = id[len(id)-4:]
	}
	copy(rec[offID:], id)
	copy(rec[offUser:], user)
	copy(rec[offHost:], ip)
	binary.NativeEndian.PutUint32(rec[offSec:], uint32(t.Unix()))
	if addr.Is4() {
		a := addr.As4()
		copy(rec[offAddr:], a[:])
	} else {
		a := addr.As16()
		copy(rec[offAddr:], a[:])
	}
	return rec, nil
}

func main() {
	out := flag.String("out", "", "wtmp file to append to")
	user := flag.String("user", "", "user name")
	ip := flag.String("ip", "", "client address")
	line := flag.String("line", "pts/1", "terminal (pts/N, or ssh:notty)")
	ago := flag.Duration("ago", 0, "how long ago the login was")
	flag.Parse()
	rec, err := record(*user, *ip, *line, 4242, time.Now().Add(-*ago))
	if err != nil {
		log.Fatal(err)
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o664)
	if err != nil {
		log.Fatal(err)
	}
	if _, err := f.Write(rec); err != nil {
		log.Fatal(err)
	}
	if err := f.Close(); err != nil {
		log.Fatal(err)
	}
}
