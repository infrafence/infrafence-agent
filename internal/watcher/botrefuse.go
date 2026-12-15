package watcher

import (
	"maps"
	"strconv"
	"strings"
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
// BotBlockFor; it returns why it did not ("protected", "firewall_error"),
// "" when it did.
func (w *WebWatcher) SetOnBotBlock(fn func(ip string) (whyNot string)) {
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

// SetBotsRefusedByWebServer says whether the web server's configuration
// refuses the blocked bots: only then is a 403 or 444 the bot rule's doing.
func (w *WebWatcher) SetBotsRefusedByWebServer(on bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.botsRefused = on
}

// botBlock is what became of the last block of a bot's address.
type botBlock struct {
	until  time.Time
	failed bool // not in force: asked again after until
}

// authenticated: the log names a user and the request was answered. It
// never counts against its address for the bot's name alone: it is a
// customer's tool. nginx and LiteSpeed log the name as the client sent it,
// so a bot could claim one; it could as well change its User-Agent, and
// every other rule still sees the request.
func (e *accessLogEntry) authenticated() bool {
	return e.user != "" && e.status >= 200 && e.status < 400
}

// refuseBot applies a "block" rule to one request of a bot and reports
// whether the request is dealt with; if not, the other rules still see it.
// Must be called with w.mu held.
func (w *WebWatcher) refuseBot(ip, slug string, entry *accessLogEntry, details map[string]string) bool {
	d := maps.Clone(details)
	why := ""
	switch {
	case w.botsRefused && (entry.status == 403 || entry.status == 444):
		why = "refused_by_web_server"
	case entry.authenticated():
		why = "authenticated"
	case !w.mayBan():
		why = "detect_only"
	case entry.cfConnectingIP != "" || entry.forwardedFor != "":
		// The connection is the proxy's: the firewall never sees the bot.
		why = "behind_proxy"
	case strings.Contains(ip, ":"):
		why = "ipv6"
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
	if b, ok := w.botBlocked[ip]; ok && now.Before(b.until) {
		return !b.failed // else requests that were on their way
	}
	if spared := w.sparedBot("block", ip); spared != nil {
		if w.botEventDue(ip, slug) {
			maps.Copy(d, spared)
			go w.onEvent(ip, "bot_detected", "warning", d)
		}
		return false
	}
	if !botBlockSlots.TryAcquire() {
		return false // asked again at the next request
	}
	if w.botBlocked == nil {
		w.botBlocked = map[string]botBlock{}
	}
	if len(w.botBlocked) >= maxBotBlocked {
		maps.DeleteFunc(w.botBlocked, func(_ string, b botBlock) bool { return !now.Before(b.until) })
		if len(w.botBlocked) >= maxBotBlocked {
			clear(w.botBlocked)
		}
	}
	w.botBlocked[ip] = botBlock{until: now.Add(BotBlockFor)}
	block, report := w.onBotBlock, w.onEvent
	due := w.botEventDue(ip, slug)
	go func() {
		whyNot := block(ip)
		botBlockSlots.Release()
		if whyNot == "" {
			d["web_block_minutes"] = strconv.Itoa(int(BotBlockFor / time.Minute))
			report(ip, "bot_detected", "warning", d)
			return
		}
		w.mu.Lock()
		if w.botBlocked != nil {
			w.botBlocked[ip] = botBlock{until: time.Now().Add(botBlockRetry), failed: true}
		}
		w.mu.Unlock()
		if due {
			d["not_banned"] = whyNot
			report(ip, "bot_detected", "info", d)
		}
	}()
	return true
}

// botBlockRetry: an address that could not be blocked is tried again.
const botBlockRetry = 5 * time.Minute

// maxBotBlocked bounds w.botBlocked.
const maxBotBlocked = 20000

var botBlockSlots = make(scanSlots, 32)
