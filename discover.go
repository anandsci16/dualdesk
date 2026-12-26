package main

import (
	"encoding/json"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

type iface struct {
	Addr
	net *net.IPNet
}

func ifaceKind(name string) string {
	n := strings.ToLower(name)
	for _, s := range []string{"vethernet", "vmware", "virtualbox", "vbox", "tailscale", "zerotier", "hamachi", "docker", "wsl", "tap", "tun", "vpn", "wireguard", "bluetooth", "local area connection*", "npcap"} {
		if strings.Contains(n, s) {
			return "Other"
		}
	}
	for _, s := range []string{"wi-fi", "wifi", "wlan", "wlp", "wireless"} {
		if strings.Contains(n, s) {
			return "Wi-Fi"
		}
	}
	return "LAN"
}

func kindRank(k string) int { return map[string]int{"LAN": 0, "Wi-Fi": 1}[k] + b2i(k == "Other")*2 }
func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// localIfaces lists every active IPv4 network this PC is on.
func localIfaces() []iface {
	var out []iface
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		as, _ := i.Addrs()
		for _, a := range as {
			n, ok := a.(*net.IPNet)
			if !ok || n.IP.To4() == nil || n.IP.IsLinkLocalUnicast() {
				continue
			}
			ip := n.IP.To4()
			mask := n.Mask
			if len(mask) == 16 {
				mask = mask[12:]
			}
			out = append(out, iface{Addr{ip.String(), ifaceKind(i.Name)}, &net.IPNet{IP: ip, Mask: mask}})
		}
	}
	sort.SliceStable(out, func(a, b int) bool { return kindRank(out[a].Kind) < kindRank(out[b].Kind) })
	return out
}

func localAddrs() []Addr {
	out := []Addr{}
	for _, i := range localIfaces() {
		out = append(out, i.Addr)
	}
	return out
}

type beacon struct {
	App   string `json:"app"`
	Query bool   `json:"q"`
	ID    string `json:"id"`
	Name  string `json:"name"`
	Port  int    `json:"port"`
	Host  bool   `json:"host"`
	Addrs []Addr `json:"addrs"`
}

type peer struct {
	beacon
	seen time.Time
	from map[string]time.Time // addresses we have really heard from
}

var (
	peersMu sync.Mutex
	peers   = map[string]*peer{}
	tcpPort = portTCP
)

func myBeacon(q bool) []byte {
	cfgMu.Lock()
	b := beacon{appName, q, myID, cfg.Name, tcpPort, cfg.Hosting, nil}
	cfgMu.Unlock()
	b.Addrs = localAddrs()
	j, _ := json.Marshal(b)
	return append([]byte{0}, j...)
}

func heard(p []byte, from *net.UDPAddr) (beacon, bool) {
	var b beacon
	if json.Unmarshal(p, &b) != nil || b.App != appName || len(b.ID) != 64 || b.ID == myID || len(b.Addrs) > 16 {
		return b, false
	}
	if len(b.Name) > 64 {
		b.Name = b.Name[:64]
	}
	peersMu.Lock()
	defer peersMu.Unlock()
	e := peers[b.ID]
	if e == nil {
		if len(peers) > 500 {
			return b, false
		}
		e = &peer{from: map[string]time.Time{}}
		peers[b.ID] = e
	}
	e.beacon, e.seen = b, time.Now()
	e.from[from.IP.String()] = time.Now()
	return b, true
}

func broadcastOf(n *net.IPNet) net.IP {
	ip := make(net.IP, 4)
	for i := range ip {
		ip[i] = n.IP[i] | ^n.Mask[i]
	}
	return ip
}

// probe announces this PC from every network card separately, because Windows
// would otherwise send a broadcast out of only one of them. The sweep also
// writes to each address directly: that finds PCs on Wi-Fi routers that drop
// broadcasts, and opens the reply path through Windows Firewall on both sides.
func probe(sweep bool, extra string) {
	syncNics()
	msg := myBeacon(true)
	if h, _, err := net.SplitHostPort(extra); err == nil {
		extra = h
	}
	for _, n := range allNics() {
		send := func(ip net.IP) { n.UDPConn.WriteToUDP(msg, &net.UDPAddr{IP: ip, Port: portAlt}) }
		if extra != "" {
			if ip := net.ParseIP(extra); ip != nil {
				send(ip)
			}
			continue
		}
		send(net.IPv4bcast)
		send(broadcastOf(n.net))
		peersMu.Lock()
		var known []net.IP
		for _, p := range peers {
			if time.Since(p.seen) < 2*time.Minute {
				for ip := range p.from {
					if v := net.ParseIP(ip); v != nil && n.net.Contains(v) {
						known = append(known, v)
					}
				}
			}
		}
		peersMu.Unlock()
		for _, ip := range known {
			send(ip)
		}
		if sweep {
			go func() {
				base, count := net.IP{n.net.IP[0], n.net.IP[1], n.net.IP[2], 0}, 256
				if ones, _ := n.net.Mask.Size(); ones < 24 && ones >= 22 {
					base, count = n.net.IP.Mask(n.net.Mask), 1<<(32-ones)
				}
				for h := 1; h < count-1; h++ {
					ip := net.IP{base[0], base[1], base[2] + byte(h>>8), byte(h)}
					if n.net.Contains(ip) && !ip.Equal(n.net.IP) {
						send(ip)
						if h%4 == 0 {
							time.Sleep(4 * time.Millisecond)
						}
					}
				}
			}()
		}
	}
}

func discoveryLoop() {
	for n := 0; ; n++ {
		probe(n%5 == 0, "") // every 4 s to known PCs, every 20 s to the whole subnet
		time.Sleep(4 * time.Second)
	}
}
