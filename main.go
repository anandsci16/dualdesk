// DualDesk: portable remote desktop for PCs on the same LAN and/or Wi-Fi.
package main

import (
	"crypto/subtle"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

//go:embed web
var webFS embed.FS

var (
	uiKey   = randHex(24)
	uiURL   string
	uiAddr  string
	fwReady bool
)

func instanceFile() string { return filepath.Join(dataDir(), "running.txt") }

// openExisting brings up the window of a copy that is already running.
func openExisting(show bool) bool {
	b, err := os.ReadFile(instanceFile())
	if err != nil {
		return false
	}
	u := strings.TrimSpace(string(b))
	if !strings.HasPrefix(u, "http://127.0.0.1:") {
		return false
	}
	base, key, ok := strings.Cut(u, "/#")
	if !ok {
		return false
	}
	req, _ := http.NewRequest("GET", base+"/api/state", nil)
	req.Header.Set("X-Key", key)
	r, err := (&http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}}).Do(req)
	if err != nil {
		return false
	}
	r.Body.Close()
	if r.StatusCode != 200 {
		return false
	}
	if show {
		openUI(u)
	}
	return true
}

func main() {
	background := false
	for _, a := range os.Args[1:] {
		switch a {
		case "--background":
			background = true
		case "--firewall":
			if !setupFirewall() {
				os.Exit(1)
			}
			return
		}
	}
	initPlatform()
	if err := loadConfig(); err != nil {
		fatal("Could not open the settings folder: " + err.Error())
	}
	if openExisting(!background) {
		return
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		fatal("Could not start: " + err.Error())
	}
	uiAddr = l.Addr().String()
	uiURL = "http://" + uiAddr + "/#" + uiKey
	os.WriteFile(instanceFile(), []byte(uiURL), 0o600)
	// Firewall first, so Windows never shows its own "blocked" prompt.
	fwReady = firewallOK()
	startHost()
	syncNics()
	go discoveryLoop()
	go http.Serve(l, uiHandler())
	go func() { // keep the startup entry pointing at wherever the file is now
		if autostart() {
			setAutostart(true)
		}
	}()
	if !background {
		openUI(uiURL)
	}
	// On the very first launch, set DualDesk to start with Windows (hidden, in the
	// background) from then on. No admin needed: it goes in the per-user startup list.
	cfgMu.Lock()
	first := !cfg.Setup
	cfg.Setup = true
	if first {
		saveLocked()
	}
	cfgMu.Unlock()
	if first {
		go setAutostart(true)
	}
	// No window of its own and no tray icon: once the browser window is closed the
	// app keeps hosting in the background. Reopen it by running DualDesk again;
	// stop it from Task Manager (End task).
	runForever()
}

func quit() {
	hostMu.Lock()
	for _, s := range sessions {
		s.releaseAll()
	}
	hostMu.Unlock()
	os.Remove(instanceFile())
	os.Exit(0)
}

type devView struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Online bool   `json:"online"`
	Host   bool   `json:"host"`
	Known  bool   `json:"known"`
	Addrs  []Addr `json:"addrs"`
}

func state() map[string]any {
	devs := map[string]*devView{}
	cfgMu.Lock()
	for id, s := range cfg.Saved {
		devs[id] = &devView{ID: id, Name: s.Name, Host: true, Known: s.Key != nil, Addrs: s.Addrs}
	}
	me := map[string]any{"id": myID, "name": cfg.Name, "code": cfg.Code, "hosting": cfg.Hosting}
	cfgMu.Unlock()
	peersMu.Lock()
	for id, p := range peers {
		if time.Since(p.seen) > 14*time.Second {
			continue
		}
		d := devs[id]
		if d == nil {
			d = &devView{ID: id}
			devs[id] = d
		}
		d.Name, d.Online, d.Host, d.Addrs = p.Name, true, p.Host, p.Addrs
	}
	peersMu.Unlock()
	list := []*devView{}
	for _, d := range devs {
		if d.Addrs == nil {
			d.Addrs = []Addr{}
		}
		list = append(list, d)
	}
	sort.Slice(list, func(a, b int) bool {
		if list[a].Online != list[b].Online {
			return list[a].Online
		}
		if x, y := strings.ToLower(list[a].Name), strings.ToLower(list[b].Name); x != y {
			return x < y
		}
		return list[a].ID < list[b].ID
	})
	hostMu.Lock()
	ss := []map[string]string{}
	for _, s := range sessions {
		s.mu.Lock()
		doing := "watching"
		if s.control {
			doing = "controlling"
		}
		s.mu.Unlock()
		ss = append(ss, map[string]string{"doing": doing, "id": s.id, "name": s.Name, "ip": s.IP, "kind": s.Kind})
	}
	hostMu.Unlock()
	sort.Slice(ss, func(a, b int) bool { return ss[a]["id"] < ss[b]["id"] })
	me["addrs"], me["port"], me["listening"] = localAddrs(), tcpPort, len(portsOK)+len(allNics()) > 0
	return map[string]any{"me": me, "devices": list, "sessions": ss, "firewall": fwReady,
		"admin": isAdmin(), "autostart": autostart(), "version": version, "windows": onWindows, "os": osName}
}

func uiHandler() http.Handler {
	sub, _ := fs.Sub(webFS, "web")
	files := http.FileServerFS(sub)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; connect-src 'self' ws://"+uiAddr+"; frame-ancestors 'none'")
		w.Header().Set("Cache-Control", "no-store")
		files.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /{file}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		files.ServeHTTP(w, r)
	})
	// Every API call needs the random key that only this app's own window was given.
	guard := func(f http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			k := r.Header.Get("X-Key")
			if k == "" {
				k = r.URL.Query().Get("k")
			}
			if subtle.ConstantTimeCompare([]byte(k), []byte(uiKey)) != 1 {
				http.Error(w, "no", 403)
				return
			}
			f(w, r)
		}
	}
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /api/state", guard(func(w http.ResponseWriter, r *http.Request) { reply(w, state()) }))
	mux.HandleFunc("GET /api/qr", guard(func(w http.ResponseWriter, r *http.Request) {
		ip := net.ParseIP(r.URL.Query().Get("ip"))
		if ip == nil || len(portsOK) == 0 {
			http.Error(w, "unavailable", 400)
			return
		}
		u := phoneURL(ip.String())
		rows, err := qrCode(u)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		reply(w, map[string]any{"url": u, "rows": rows})
	}))
	mux.HandleFunc("GET /ws", guard(func(w http.ResponseWriter, r *http.Request) {
		if ws, err := upgrade(w, r); err == nil {
			viewerBridge(ws)
		}
	}))
	mux.HandleFunc("POST /api/do", guard(func(w http.ResponseWriter, r *http.Request) {
		var m struct{ Do, V string }
		if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&m) != nil {
			http.Error(w, "bad request", 400)
			return
		}
		msg := ""
		switch m.Do {
		case "hosting":
			cfgMu.Lock()
			cfg.Hosting = m.V == "on"
			saveLocked()
			cfgMu.Unlock()
			if m.V != "on" {
				kick("")
			}
			probe(false, "")
		case "newcode":
			setCode(newCode())
		case "code":
			if c := normCode(m.V); len(c) < 6 || len(c) > 64 {
				msg = "Use at least 6 letters or numbers."
			} else {
				setCode(c)
			}
		case "name":
			if n := strings.TrimSpace(m.V); n != "" && len(n) <= 64 {
				cfgMu.Lock()
				cfg.Name = n
				saveLocked()
				cfgMu.Unlock()
				probe(false, "")
			}
		case "newqr":
			cfgMu.Lock()
			cfg.PhoneKey = newPhoneKey()
			saveLocked()
			cfgMu.Unlock()
			kickPhones()
		case "scan":
			probe(true, "")
		case "kick":
			kick(m.V)
		case "forget":
			cfgMu.Lock()
			delete(cfg.Saved, m.V)
			saveLocked()
			cfgMu.Unlock()
			viewMu.Lock()
			delete(tokens, m.V)
			viewMu.Unlock()
		case "firewall":
			elevateFirewall()
			fwReady = firewallOK()
		case "autostart":
			if err := setAutostart(m.V == "on"); err != nil {
				msg = err.Error()
			}
		case "folder":
			os.MkdirAll(downloadsDir(), 0o755)
			openFolder(downloadsDir())
		}
		reply(w, map[string]string{"err": msg})
	}))
	mux.HandleFunc("POST /api/upload", guard(func(w http.ResponseWriter, r *http.Request) {
		viewMu.Lock()
		v := views[r.URL.Query().Get("sid")]
		viewMu.Unlock()
		e := ""
		if v == nil {
			e = "Not connected."
		} else if r.ContentLength < 0 {
			e = "Unknown file size."
		} else if err := v.upload(r.URL.Query().Get("name"), r.ContentLength, r.Body); err != nil {
			e = err.Error()
		}
		reply(w, map[string]string{"err": e})
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Blocks other websites from reaching this local page.
		if r.Host != uiAddr || (r.Header.Get("Origin") != "" && r.Header.Get("Origin") != "http://"+uiAddr) {
			http.Error(w, "no", 403)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func fatal(s string) {
	fmt.Fprintln(os.Stderr, s)
	alert(s)
	os.Exit(1)
}
