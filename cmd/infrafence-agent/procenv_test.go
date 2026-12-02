package main

import "testing"

func TestCheckAuthEndpoint(t *testing.T) {
	for _, c := range []struct {
		server, endpoint string
		ok               bool
	}{
		{"https://infrafence.com", "https://infrafence.com/broadcasting/auth", true},
		{"https://infrafence.com", "https://INFRAFENCE.com:443/broadcasting/auth", true},
		{"https://infrafence.com", "http://infrafence.com/broadcasting/auth", false},
		{"https://infrafence.com", "https://evil.example/auth", false},
		{"https://infrafence.com", "https://infrafence.com.evil.example/auth", false},
		{"http://192.168.1.10:8080", "http://192.168.1.10:8080/broadcasting/auth", true},
		{"https://infrafence.com", "", false},
		{"https://infrafence.com", "/broadcasting/auth", false},
	} {
		if err := checkAuthEndpoint(c.server, c.endpoint); (err == nil) != c.ok {
			t.Errorf("%s %s: %v", c.server, c.endpoint, err)
		}
	}
}
