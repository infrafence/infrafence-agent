package monitor

import (
	"errors"
	"io/fs"
	"log"
	"sync"

	"github.com/infrafence/infrafence-agent/internal/syspath"
)

// dockerBinaryDirs are where the Docker CLI (or Podman's) is looked for:
// the system's program directories only, never the agent's PATH as it
// came.
var dockerBinaryDirs = syspath.StandardDirs

var (
	dockerBinary     string
	dockerBinaryOnce sync.Once
)

// FindDockerBinary returns the path to the Docker CLI binary (or Podman's),
// or "" if none is found. Only a program that root alone can change is
// used (syspath.Executable): the agent runs it as root. The result is
// cached after the first call.
func FindDockerBinary() string {
	dockerBinaryOnce.Do(func() {
		for _, name := range []string{"docker", "podman"} {
			if p, err := syspath.Find(name, dockerBinaryDirs); err == nil {
				dockerBinary = p
				return
			} else if !errors.Is(err, fs.ErrNotExist) {
				log.Printf("[docker] not running %s: %v", name, err)
			}
		}
	})
	return dockerBinary
}

// HasDockerSocket returns true if a Docker/Podman daemon socket exists.
func HasDockerSocket() bool {
	return findDockerSocket() != ""
}
