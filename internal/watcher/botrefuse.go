package watcher

import (
	"maps"
	"strconv"
	"time"
)

// A bot the dashboard blocks is refused, its address is not banned: the
// address is often shared (an office, a hosting provider, the assistant a
// customer uses), and a ban closes mail, SSH and the panel too. The web
// server refuses the bot's requests where the agent may configure it
// (internal/webserver/ua_block.go); elsewhere the address is kept off the
// web ports for BotBlockFor.

// BotBlockFor is how long a blocked bot's address is kept off the web ports.
const BotBlockFor = time.Hour

// SetOnBotBlock sets what keeps an address off the web ports for
// BotBlockFor; it reports whether it did (not for a protected address).
func (w *WebWatcher) SetOnBotBlock(fn func(ip string) bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.onBotBlock = fn
}

// ForgetBotBlocks: the firewall let every blocked bot in again.
func (w *WebWatcher) ForgetBotBlocks() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.botBlocked = nil
}

// authenticated: the web server or the site logged a user for the request
// and did not refuse it. Such a request never counts against its address
// for the bot's name alone: it is a customer's tool.
func (e *accessLogEntry) authenticated() bool {
	return e.user != "" && e.status != 401 && e.status != 403
}

// refuseBot applies a "block" rule to one request of a bot and reports
// whether the request is dealt with; if not, the other rules still see it.
// Must be called with w.mu held.
func (w *WebWatcher) refuseBot(ip, slug string, entry *accessLogEntry, details map[string]string) bool {
	d := maps.Clone(details)
	why := ""
	switch {
	case entry.status == 403 || entry.status == 444:
		why = "refused_by_web_server"
	case entry.authenticated():
		why = "authenticated"
	case !w.mayBan():
		why = "detect_only"
	case w.onBotBlock == nil:
		why = "unavailable"
	}
	if why != "" {
		if w.botEventDue(ip, slug) {
			d["not_banned"] = why
			go w.onEvent(ip, "bot_detected", "info", d)
		}
		return why == "refused_by_web_server"
	}
	now := time.Now()
	if now.Before(w.botBlocked[ip]) {
		return true // requests that were on their way
	}
	if w.botBlocked == nil {
		w.botBlocked = map[string]time.Time{}
	}
	if len(w.botBlocked) >= maxBotBlocked {
		maps.DeleteFunc(w.botBlocked, func(_ string, until time.Time) bool { return !now.Before(until) })
		if len(w.botBlocked) >= maxBotBlocked {
			clear(w.botBlocked)
		}
	}
	w.botBlocked[ip] = now.Add(BotBlockFor)
	block, report := w.onBotBlock, w.onEvent
	go func() {
		severity := "warning"
		if block(ip) {
			d["web_block_minutes"] = strconv.Itoa(int(BotBlockFor / time.Minute))
		} else {
			severity, d["not_banned"] = "info", "protected"
		}
		report(ip, "bot_detected", severity, d)
	}()
	return true
}

// maxBotBlocked bounds w.botBlocked.
const maxBotBlocked = 20000
