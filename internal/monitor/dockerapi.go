package monitor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/infrafence/infrafence-agent/internal/syspath"
)

// staticSocketPaths are well-known locations for Docker/Podman sockets.
var staticSocketPaths = []string{
	"/var/run/docker.sock",
	"/run/docker.sock",
	"/run/podman/podman.sock",
	"/var/snap/docker/common/run/docker.sock", // Snap Docker
	"/run/user/0/docker.sock",                 // rootless Docker (root)
	"/run/user/0/podman/podman.sock",          // rootless Podman (root)
	"/var/run/podman/podman.sock",             // system Podman
}

var (
	resolvedSocket     string
	resolvedSocketOnce sync.Once
	// trustedSocket is syspath.Socket; replaced in tests.
	trustedSocket = syspath.Socket
)

// findDockerSocket returns the Docker/Podman socket path: the first of the
// well-known paths, or else the first docker*/podman* socket under /run,
// that is a socket owned by root in directories only root can change
// (syspath.Socket). The agent believes what this API says (containers,
// their logs, their mounts), so a socket a local account could have put
// there (in /tmp, in its own /run/user/<uid>, or through $DOCKER_HOST) is
// never used: a fake API would have it ban addresses and read host files.
func findDockerSocket() string {
	resolvedSocketOnce.Do(func() {
		var refused []string
		for _, sock := range staticSocketPaths {
			if !isSocket(sock) {
				continue
			}
			if err := trustedSocket(sock); err != nil {
				refused = append(refused, sock)
				continue
			}
			resolvedSocket = sock
			log.Printf("[docker] found socket at %s", sock)
			return
		}

		// Any other docker or podman socket root keeps under /run.
		filepath.WalkDir("/run", func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				// Not into users' runtime directories, nor too deep.
				if path == "/run/user" || strings.Count(path, "/") > 3 {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type()&fs.ModeSocket == 0 {
				return nil
			}
			base := strings.ToLower(d.Name())
			if !strings.Contains(base, "docker") && !strings.Contains(base, "podman") {
				return nil
			}
			if err := trustedSocket(path); err != nil {
				refused = append(refused, path)
				return nil
			}
			resolvedSocket = path
			log.Printf("[docker] found socket via scan at %s", path)
			return fs.SkipAll
		})
		if resolvedSocket == "" && len(refused) > 0 {
			log.Printf("[docker] not using %s: not a socket owned by root in directories only root can change", strings.Join(refused, ", "))
		}
	})
	return resolvedSocket
}

func isSocket(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode()&os.ModeSocket != 0
}

// dockerHTTPClient creates an HTTP client that talks over a Unix socket.
func dockerHTTPClient(sockPath string) *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				return net.DialTimeout("unix", sockPath, 5*time.Second)
			},
			// A new client per call: an idle connection kept alive would
			// never be closed (one socket and two goroutines per call).
			DisableKeepAlives: true,
		},
	}
}

// DockerContainer represents a running container from the Docker API.
type DockerContainer struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names"`
	Image  string            `json:"Image"`
	Labels map[string]string `json:"Labels"`
	Ports  []DockerPort      `json:"Ports"`
	// NetworkSettings: the container's addresses on its networks (a
	// reverse proxy's are the only ones whose X-Forwarded-For is believed).
	NetworkSettings struct {
		Networks map[string]DockerNetwork `json:"Networks"`
	} `json:"NetworkSettings"`
}

// DockerNetwork is a container's address on one network.
type DockerNetwork struct {
	IPAddress         string `json:"IPAddress"`
	GlobalIPv6Address string `json:"GlobalIPv6Address"`
}

// DockerPort represents a port mapping.
type DockerPort struct {
	PrivatePort int    `json:"PrivatePort"`
	PublicPort  int    `json:"PublicPort"`
	Type        string `json:"Type"`
}

// DockerMount represents a bind mount from container inspect.
type DockerMount struct {
	Type        string `json:"Type"`
	Source      string `json:"Source"`
	Destination string `json:"Destination"`
}

type dockerInspectResult struct {
	Mounts []DockerMount `json:"Mounts"`
}

// ListDockerContainers returns running containers via the Docker socket API.
// Falls back to CLI if socket is not available.
func ListDockerContainers() ([]DockerContainer, error) {
	sock := findDockerSocket()
	if sock == "" {
		return nil, fmt.Errorf("no docker socket found")
	}

	client := dockerHTTPClient(sock)
	filters := url.QueryEscape(`{"status":["running"]}`)
	resp, err := client.Get("http://localhost/containers/json?filters=" + filters)
	if err != nil {
		return nil, fmt.Errorf("docker API: %w", err)
	}
	defer resp.Body.Close()

	// Bounded: the listing is read every few minutes (internal/proxysites).
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, fmt.Errorf("docker API read: %w", err)
	}

	var containers []DockerContainer
	if err := json.Unmarshal(body, &containers); err != nil {
		return nil, fmt.Errorf("docker API parse: %w", err)
	}

	return containers, nil
}

// InspectDockerMounts returns the bind mounts for a container via the Docker socket API.
func InspectDockerMounts(containerID string) map[string]string {
	sock := findDockerSocket()
	if sock == "" {
		return nil
	}

	client := dockerHTTPClient(sock)
	resp, err := client.Get("http://localhost/containers/" + containerID + "/json")
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxInspect))
	if err != nil {
		return nil
	}

	var result dockerInspectResult
	if err := json.Unmarshal(body, &result); err != nil {
		return nil
	}

	mounts := make(map[string]string)
	for _, m := range result.Mounts {
		if m.Type == "bind" && m.Source != "" && m.Destination != "" {
			mounts[m.Destination] = m.Source
		}
	}
	return mounts
}

// DockerVersion returns the Docker daemon version via the socket API.
func DockerVersion() string {
	sock := findDockerSocket()
	if sock == "" {
		return ""
	}

	client := dockerHTTPClient(sock)
	resp, err := client.Get("http://localhost/version")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return ""
	}

	var v struct {
		Version string `json:"Version"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return ""
	}
	return v.Version
}
