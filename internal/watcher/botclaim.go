package watcher

import (
	_ "embed"
	"net/netip"
	"regexp"
	"strings"
)

// What reverse DNS alone gets wrong about a crawler: a company that
// publishes no names for part of its networks, and other programs whose
// User-Agent includes the crawler's name.

//go:embed duckduckbot.txt
var duckduckbotList string

// knownBotNetworks are the networks of crawlers whose company publishes no
// reverse DNS for some of them: an address in one is the real crawler.
var knownBotNetworks = map[string][]netip.Prefix{
	// Registered to Meta and announced by AS32934 (RIPE, ARIN, APNIC and
	// AFRINIC registries, December 2026). 2a03:2880::/32 and 57.141.0.0/16
	// have no PTR records.
	"facebookbot": prefixes(
		"31.13.24.0/21", "31.13.64.0/18", "45.64.40.0/22",
		"57.141.0.0/16", "57.142.0.0/15", "57.144.0.0/14", "57.148.0.0/15",
		"66.220.144.0/20", "69.63.176.0/20", "69.171.224.0/19", "74.119.76.0/22",
		"102.132.96.0/20", "103.4.96.0/22", "129.134.0.0/16", "157.240.0.0/16",
		"163.70.128.0/17", "163.77.128.0/17", "173.252.64.0/18", "179.60.192.0/22",
		"185.60.216.0/22", "185.89.216.0/22", "204.15.20.0/22",
		"2620:0:1c00::/40", "2a03:2880::/32",
	),
	// DuckDuckGo publishes its crawler's addresses; most have no PTR.
	"duckduckbot": addresses(duckduckbotList),
}

// addresses reads one address per line; # starts a comment line.
func addresses(list string) []netip.Prefix {
	var out []netip.Prefix
	for line := range strings.Lines(list) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		a := netip.MustParseAddr(line)
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out
}

func prefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, p := range s {
		out[i] = netip.MustParsePrefix(p)
	}
	return out
}

// inBotNetwork reports whether ip is in one of the networks of the bot.
func inBotNetwork(ip, slug string) bool {
	nets := knownBotNetworks[slug]
	if len(nets) == 0 {
		return false
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap().WithZone("")
	for _, n := range nets {
		if n.Contains(a) {
			return true
		}
	}
	return false
}

// wholeCrawlerUA is the whole User-Agent of crawlers that other programs name in
// theirs when they fetch a link preview, to be given the same page.
var wholeCrawlerUA = map[string]*regexp.Regexp{
	"facebookbot": regexp.MustCompile(`(?i)^\s*facebookexternalhit/[\d.]+\s*(?:\(\+?https?://(?:www\.)?facebook\.com/externalhit_uatext\.php\))?\s*$`),
	"twitterbot":  regexp.MustCompile(`(?i)^\s*twitterbot/[\d.]+\s*$`),
}

// isLinkPreview reports whether a User-Agent that matched the bot is another
// program's. iMessage sends "... Safari/601.2.4 facebookexternalhit/1.1
// Facebot Twitterbot/1.0" from the phone of the person who got the link;
// Google Messages, LINE, KakaoTalk and Telegram do likewise. They do not
// claim to be the crawler, so their address proves nothing against them.
func isLinkPreview(slug, ua string) bool {
	re := wholeCrawlerUA[slug]
	return re != nil && !re.MatchString(ua)
}
