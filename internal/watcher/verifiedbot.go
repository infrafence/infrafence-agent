package watcher

import "strings"

// InKnownBotNetwork reports whether ip is in a network a crawler company
// publishes as its own (any bot).
func InKnownBotNetwork(ip string) bool {
	for slug := range knownBotNetworks {
		if inBotNetwork(ip, slug) {
			return true
		}
	}
	return false
}

// VerifiedBotIP reports whether ip is a crawler: in a crawler company's
// published networks, or verified by forward-confirmed reverse DNS on this
// server (cached). Used where only an address is known (a ban from a mesh
// peer), to never ban a real crawler on someone else's word.
func (w *WebWatcher) VerifiedBotIP(ip string) bool {
	if InKnownBotNetwork(ip) {
		return true
	}
	if w == nil || w.fcrdns == nil {
		return false
	}
	prefix := ip + " "
	w.fcrdns.mu.RLock()
	defer w.fcrdns.mu.RUnlock()
	for k, r := range w.fcrdns.entries {
		if r.verified && !r.undecided && strings.HasPrefix(k, prefix) {
			return true
		}
	}
	return false
}
