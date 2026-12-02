package watcher

import (
	"net"
	"sync"
)

// CDN and reverse-proxy edge addresses. A request logged with one of them
// as the client was relayed by the CDN for many visitors: the site logs the
// edge, not the visitor (no mod_remoteip or real_ip), and banning the edge
// would cut the site off for everyone behind it. No rule bans them: a
// request from one is counted for http_flood (which reports it, see
// httpflood.go) and otherwise skipped (processLine), and the agent refuses
// to ban one from the web watcher (CDNProvider). The lists are what each provider publishes (fetched
// 2026-11-20); an edge missing from them is treated like any other client,
// an extra address is only never banned for a flood.
var cdnRanges = []struct {
	provider string
	cidrs    []string
}{
	// https://www.cloudflare.com/ips/
	{"Cloudflare", cloudflareCIDRs},
	// https://api.fastly.com/public-ip-list
	{"Fastly", []string{
		"23.235.32.0/20", "43.249.72.0/22", "90.98.0.0/17", "90.98.128.0/18", "103.244.50.0/24",
		"103.245.222.0/23", "103.245.224.0/24", "104.156.80.0/20", "140.248.64.0/18", "140.248.128.0/17",
		"146.75.0.0/17", "151.101.0.0/16", "157.52.64.0/18", "167.82.0.0/17", "167.82.128.0/20",
		"167.82.160.0/20", "167.82.224.0/20", "172.111.64.0/18", "185.31.16.0/22", "199.27.72.0/21",
		"199.232.0.0/16",
		"2a04:4e40::/32", "2a04:4e42::/31", "2a04:4e44::/32",
	}},
	// Akamai's edge network (AS20940). Not Akamai's cloud (Linode), whose
	// servers are ordinary clients.
	{"Akamai", []string{
		"2.16.0.0/13", "23.0.0.0/12", "23.32.0.0/11", "23.64.0.0/14", "23.72.0.0/13", "23.192.0.0/11",
		"72.246.0.0/15", "88.221.0.0/16", "92.122.0.0/15", "95.100.0.0/15", "96.6.0.0/15", "96.16.0.0/15",
		"104.64.0.0/10", "184.24.0.0/13", "184.50.0.0/15", "184.84.0.0/14",
		"2a02:26f0::/29", "2600:1400::/24",
	}},
	// https://docs.sucuri.net/website-firewall/sucuri-firewall-ip-ranges/
	{"Sucuri", []string{
		"192.88.134.0/23", "185.93.228.0/22", "66.248.200.0/22", "208.109.0.0/22",
		"2a02:fe80::/29",
	}},
	// Imperva (Incapsula): https://my.imperva.com/api/integration/v1/ips
	{"Imperva", []string{
		"199.83.128.0/21", "198.143.32.0/19", "149.126.72.0/21", "103.28.248.0/22", "185.11.124.0/22",
		"192.230.64.0/18", "45.64.64.0/22", "107.154.0.0/16", "45.60.0.0/16", "45.223.0.0/16",
		"131.125.128.0/17",
		"2a02:e980::/29",
	}},
	// Amazon CloudFront, origin-facing (CLOUDFRONT_ORIGIN_FACING in
	// https://ip-ranges.amazonaws.com/ip-ranges.json)
	{"Amazon CloudFront", []string{
		"130.176.0.0/16", "15.158.0.0/16", "70.132.0.0/18", "64.252.64.0/18", "64.252.128.0/18",
		"54.239.134.0/23", "54.239.170.0/23", "54.239.204.0/22", "54.239.208.0/21", "52.82.128.0/23",
		"52.82.134.0/23", "52.46.0.0/18", "54.182.128.0/20", "54.182.144.0/21", "54.182.154.0/23",
		"54.182.156.0/22", "54.182.160.0/21", "54.182.172.0/22", "54.182.176.0/21", "54.182.184.0/22",
		"54.182.188.0/23", "54.182.224.0/21", "54.182.240.0/21", "54.182.248.0/22", "204.246.166.0/24",
		"205.251.218.0/24", "51.74.20.0/24", "51.74.21.0/24", "51.74.22.0/24", "3.172.0.0/18",
		"3.172.64.0/18", "18.68.0.0/16", "24.110.128.0/17", "51.72.40.128/28", "51.72.40.144/28",
		"51.72.96.0/23", "13.124.199.0/24", "3.29.57.0/26",
		"2600:9000:1000::/36", "2600:9000:5200::/40", "2600:9000:6000::/36",
	}},
	// Google Cloud load balancers and Cloud CDN (the proxies' source ranges)
	{"Google Cloud", []string{"130.211.0.0/22", "35.191.0.0/16"}},
	// QUIC.cloud (LiteSpeed's CDN) publishes single node addresses:
	// https://quic.cloud/ips
	{"QUIC.cloud", []string{
		"5.134.119.103", "15.204.231.24", "15.235.180.91", "15.235.181.227", "18.192.146.200", "23.95.72.16",
		"23.160.56.125", "31.22.115.186", "31.40.212.152", "31.131.4.244", "37.120.163.165", "38.54.79.187",
		"38.60.253.237", "38.114.121.40", "40.160.225.31", "40.160.241.195", "41.185.29.210", "41.223.52.170",
		"45.32.67.144", "45.32.77.223", "45.32.123.201", "45.32.183.112", "45.32.203.144", "45.63.67.181",
		"45.76.252.131", "45.77.51.171", "45.77.148.74", "45.77.165.216", "45.124.65.86", "45.248.77.61",
		"46.250.220.133", "49.12.102.29", "51.68.143.214", "51.89.11.45", "51.158.202.109", "51.161.196.212",
		"54.36.103.97", "57.129.146.219", "57.131.30.109", "61.219.247.87", "61.219.247.90", "64.176.4.251",
		"64.176.165.8", "64.227.16.93", "65.20.76.133", "65.21.81.51", "65.108.104.232", "65.109.39.175",
		"66.42.75.121", "66.42.124.101", "66.163.114.36", "67.219.99.102", "70.34.206.56", "74.91.25.147",
		"79.172.239.249", "81.31.156.245", "81.31.156.246", "83.138.12.246", "86.105.14.231", "86.105.14.232",
		"91.148.135.53", "91.201.67.121", "91.228.7.67", "92.118.205.75", "93.95.231.22", "94.75.232.90",
		"95.179.145.87", "95.179.245.162", "95.216.116.209", "102.221.36.98", "103.72.163.222", "103.75.117.169",
		"103.106.229.82", "103.106.229.94", "103.146.63.42", "103.152.118.72", "103.152.118.219", "103.164.203.163",
		"103.167.151.84", "104.244.77.37", "108.61.158.223", "108.61.200.94", "109.248.43.195", "135.125.104.145",
		"136.243.106.228", "139.84.230.39", "141.164.38.65", "141.227.158.131", "144.202.90.7", "146.88.239.197",
		"147.78.0.165", "147.78.3.161", "149.28.47.113", "149.28.85.239", "149.28.136.245", "149.104.83.47",
		"152.53.36.14", "152.53.38.14", "152.53.162.246", "152.53.167.143", "152.53.168.39", "152.53.169.106",
		"154.205.144.192", "155.138.221.81", "156.67.218.140", "158.51.123.249", "162.55.9.23", "162.254.117.80",
		"162.254.118.29", "163.47.21.168", "163.182.174.161", "164.52.202.100", "167.71.185.204", "167.88.61.211",
		"170.249.218.98", "173.234.26.74", "176.9.114.118", "178.17.171.177", "178.22.124.251", "178.255.220.12",
		"185.53.57.40", "185.53.57.89", "185.116.60.231", "185.116.60.232", "185.126.237.51", "185.212.169.91",
		"185.228.26.40", "185.231.233.130", "188.64.184.71", "188.172.228.182", "188.172.229.113", "190.92.176.5",
		"191.96.101.140", "192.99.38.117", "192.248.156.201", "192.248.191.135", "193.203.191.189", "195.137.220.243",
		"195.231.17.141", "199.59.247.242", "199.247.28.91", "201.182.97.70", "209.124.84.191", "209.208.26.218",
		"211.23.143.87", "213.159.1.75", "213.184.85.245", "216.106.177.77", "216.128.179.195", "216.238.71.13",
		"216.238.104.48",
	}},
}

type cdnNet struct {
	net      *net.IPNet
	provider string
}

// cdnNet4 is an IPv4 network as integers, for the per-request check.
type cdnNet4 struct {
	addr, mask uint32
	provider   string
}

var (
	cdnNets     []cdnNet // IPv6
	cdnNets4    []cdnNet4
	cdnNetsOnce sync.Once
)

func ipv4Uint(a net.IP) uint32 {
	return uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
}

// CDNProvider names the CDN whose edge ip is, "" when it is none.
func CDNProvider(ip string) string { return cdnProvider(ip) }

// cdnProvider names the CDN whose edge ip is, "" when it is none. Linear
// over a few hundred networks, as integers for IPv4: called once per
// request.
func cdnProvider(ip string) string {
	cdnNetsOnce.Do(func() {
		for _, r := range cdnRanges {
			for _, c := range r.cidrs {
				var n *net.IPNet
				if _, cn, err := net.ParseCIDR(c); err == nil {
					n = cn
				} else if a := net.ParseIP(c); a != nil {
					bits := 128
					if v4 := a.To4(); v4 != nil {
						a, bits = v4, 32
					}
					n = &net.IPNet{IP: a, Mask: net.CIDRMask(bits, bits)}
				} else {
					continue
				}
				if v4 := n.IP.To4(); v4 != nil && len(n.Mask) == net.IPv4len {
					mask := ipv4Uint(net.IP(n.Mask))
					cdnNets4 = append(cdnNets4, cdnNet4{ipv4Uint(v4) & mask, mask, r.provider})
				} else {
					cdnNets = append(cdnNets, cdnNet{n, r.provider})
				}
			}
		}
	})
	a := net.ParseIP(ip)
	if a == nil {
		return ""
	}
	if v4 := a.To4(); v4 != nil {
		u := ipv4Uint(v4)
		for _, n := range cdnNets4 {
			if u&n.mask == n.addr {
				return n.provider
			}
		}
		return ""
	}
	for _, n := range cdnNets {
		if n.net.Contains(a) {
			return n.provider
		}
	}
	return ""
}
