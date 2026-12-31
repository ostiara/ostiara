package trace

import (
	"crypto/rand"
	"path"
	"slices"
)

// Mark wraps a shell command so its first process carries a marker that nobody can know before
// the shell opens. Other commands come back as they are, with no marker: the container may have
// no shell to wrap them in.
func Mark(command []string) (marked []string, marker string) {
	shells := []string{"sh", "ash", "bash", "dash", "ksh", "zsh"}
	if len(command) == 0 || !slices.Contains(shells, path.Base(command[0])) {
		return command, ""
	}
	marker = rand.Text()
	return append([]string{command[0], "-c", `exec "$@"`, markPrefix + marker}, command...), marker
}
