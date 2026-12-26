package main

import (
	"crypto/hmac"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

func hmacEq(a, b []byte) bool { return len(a) > 0 && hmac.Equal(a, b) }

type hostSession struct {
	id, Name, IP, Kind string
	link               *Link
	mu                 sync.Mutex
	acks               map[uint32]time.Time
	ackMs              float64
	control            bool
	mode               string // auto | sharp | fast
	disp               int
	displays           []Display
	region             Display
	curX, curY         int // last position this viewer set
	keys               map[[2]uint16]bool
	btns               map[int]bool
	wake               chan struct{}
	done               chan struct{}
}

type grant struct {
	until time.Time
	sess  string
}

var (
	hostMu   sync.Mutex
	sessions = map[string]*hostSession{}
	grants   = map[string]*grant{} // resume tokens
	fails    = map[string][]time.Time{}
	tickets  = map[string]string{} // download ticket -> path
	asking   bool
	preAuth  = make(chan struct{}, 24)
	portsOK  []int
)

// allowedIP keeps the app private: LAN, Wi-Fi and VPN ranges only, never the internet.
func allowedIP(ip net.IP) bool {
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return true
	}
	if v := ip.To4(); v != nil && v[0] == 100 && v[1]&0xc0 == 64 {
		return true
	}
	for _, i := range localIfaces() {
		if i.net.Contains(ip) {
			return true
		}
	}
	return false
}

func startHost() {
	go servePhones()
	listen := func(p int) bool {
		l, err := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", p)) // 0.0.0.0 = every network card
		if err != nil {
			return false
		}
		portsOK = append(portsOK, p)
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					time.Sleep(50 * time.Millisecond)
					continue
				}
				cfgMu.Lock()
				on := cfg.Hosting
				cfgMu.Unlock()
				if !on || !allowedIP(c.RemoteAddr().(*net.TCPAddr).IP) {
					c.Close()
					continue
				}
				select {
				case preAuth <- struct{}{}:
					go func() {
						c.SetDeadline(time.Now().Add(8 * time.Second))
						fb := &firstByte{Conn: c}
						one := make([]byte, 1)
						if _, err := io.ReadFull(c, one); err != nil {
							c.Close()
							<-preAuth
							return
						}
						fb.b = one[0]
						if one[0] != 0x16 { // not TLS: a phone browser
							<-preAuth
							c.SetDeadline(time.Time{})
							select {
							case phoneConns <- fb:
							default:
								c.Close()
							}
							return
						}
						t := tls.Server(fb, &tls.Config{Certificates: []tls.Certificate{tlsCert}, MinVersion: tls.VersionTLS13,
							GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
								if len(h.SupportedProtos) > 0 { // a browser trying https first: refuse, so it uses http
									return nil, errors.New("use http")
								}
								return nil, nil
							}})
						if t.Handshake() != nil {
							c.Close()
							<-preAuth
							return
						}
						t.SetDeadline(time.Time{})
						serve(tcpPipe{t})
					}()
				default:
					c.Close()
				}
			}
		}()
		return true
	}
	if noTCP {
		return
	}
	for p := portTCP; p < portTCP+10; p++ {
		if listen(p) {
			tcpPort = p
			break
		}
	}
	if listen(portAlt) && len(portsOK) == 1 {
		tcpPort = portAlt
	}
}

func tooManyFails(ip string) bool {
	hostMu.Lock()
	defer hostMu.Unlock()
	var keep []time.Time
	for _, t := range fails[ip] {
		if time.Since(t) < time.Minute {
			keep = append(keep, t)
		}
	}
	if len(keep) == 0 {
		delete(fails, ip)
	} else {
		fails[ip] = keep
	}
	return len(keep) >= 5
}

func addFail(ip string) {
	hostMu.Lock()
	fails[ip] = append(fails[ip], time.Now())
	hostMu.Unlock()
}

func serve(c pipe) {
	released := false
	release := func() {
		if !released {
			released = true
			<-preAuth
		}
	}
	defer release()
	defer c.Close()
	if c.Proto() == "UDP" {
		var b [1]byte
		c.SetReadDeadline(time.Now().Add(8 * time.Second))
		if _, err := c.Read(b[:]); err != nil {
			return
		}
	}
	ip := c.Remote().String()
	l := &Link{c: c}
	nonce := randHex(16)
	cfgMu.Lock()
	h := hello{appName, 1, myID, cfg.Name, cfg.Salt, nonce}
	key := hostKey
	cfgMu.Unlock()
	if l.SendJSON(h) != nil {
		return
	}
	bind := ekm(c)
	if bind == nil {
		return
	}
	for range 8 {
		var r authReq
		if l.RecvJSON(4096, 3*time.Minute, &r) != nil {
			return
		}
		r.Name = strings.Map(func(x rune) rune {
			if x < 32 {
				return -1
			}
			return x
		}, r.Name)
		if len(r.Name) > 64 {
			r.Name = r.Name[:64]
		}
		var resp authResp
		tok := ""
		switch r.Mode {
		case "token":
			hostMu.Lock()
			for t, g := range grants {
				if time.Now().After(g.until) {
					delete(grants, t)
				} else if hmacEq(r.Proof, proof([]byte(t), "viewer", bind, nonce)) {
					tok = t
				}
			}
			hostMu.Unlock()
			if tok != "" {
				resp.Proof = proof([]byte(tok), "host", bind, nonce)
			} else {
				resp.Err = "Session expired."
			}
		case "code":
			if tooManyFails(ip) {
				resp.Err = "Too many wrong codes. Wait a minute and try again."
			} else if hmacEq(r.Proof, proof(key, "viewer", bind, nonce)) {
				tok = randHex(24)
				resp.Proof = proof(key, "host", bind, nonce)
			} else {
				addFail(ip)
				time.Sleep(700 * time.Millisecond)
				resp.Err = "That code is not right."
			}
		case "ask":
			if r.Kind != "session" || tooManyFails(ip) {
				resp.Err = "Asking is paused for a minute. Use the code instead."
				break
			}
			hostMu.Lock()
			busy := asking
			asking = true
			hostMu.Unlock()
			if busy {
				resp.Err = "That PC is already answering another request."
				break
			}
			ans := make(chan bool, 1)
			go func() {
				ok := askUser(fmt.Sprintf("%s (%s) wants to see and control this PC.\n\nMatching number: %s\nIt must be the same on their screen.\n\nAllow it?", r.Name, ip, matchCode(bind)))
				hostMu.Lock()
				asking = false
				hostMu.Unlock()
				ans <- ok
			}()
			select {
			case ok := <-ans:
				if ok {
					tok = randHex(24)
				} else {
					addFail(ip)
					addFail(ip)
					resp.Err = "The other PC said no."
				}
			case <-time.After(60 * time.Second):
				resp.Err = "Nobody answered on the other PC."
			}
		default:
			return
		}
		if tok == "" {
			if l.SendJSON(resp) != nil {
				return
			}
			continue
		}
		resp.OK, resp.Token = true, tok
		if r.Kind != "session" && r.Mode != "token" {
			return
		}
		switch r.Kind {
		case "session":
			hostMu.Lock()
			grants[tok] = &grant{until: time.Now().Add(12 * time.Hour)}
			hostMu.Unlock()
			if l.SendJSON(resp) != nil {
				return
			}
			release()
			runSession(l, r.Name, ip, tok, r.V < 2)
		case "put":
			if l.SendJSON(resp) != nil {
				return
			}
			release()
			var a authResp
			if err := receiveFile(l, r.File, r.Size, nil); err != nil {
				a.Err = err.Error()
			} else {
				a.OK = true
				notify("File received", cleanName(r.File)+" is in Downloads\\"+appName)
			}
			l.SendJSON(a)
			l.Recv(16, 3*time.Second)
		case "get":
			hostMu.Lock()
			p := tickets[r.File]
			delete(tickets, r.File)
			hostMu.Unlock()
			f, err := os.Open(p)
			if p == "" || err != nil {
				l.SendJSON(authResp{Err: "That file is no longer available."})
				return
			}
			defer f.Close()
			if l.SendJSON(resp) != nil {
				return
			}
			release()
			buf := make([]byte, 256<<10)
			for {
				n, err := f.Read(buf)
				if n > 0 && l.Send(mData, buf[:n]) != nil {
					return
				}
				if err != nil {
					break
				}
			}
			l.Recv(16, 30*time.Second)
		}
		return
	}
}

func kindOfLocal(ip string) string {
	for _, i := range localIfaces() {
		if i.IP == ip {
			return i.Kind
		}
	}
	return "LAN"
}

// control is false until the viewer asks for it; version 1.0 viewers never ask.
func runSession(l *Link, name, ip, tok string, control bool) {
	local := l.c.Local().String()
	s := &hostSession{id: randHex(6), Name: name, IP: ip, Kind: kindOfLocal(local), link: l, control: control,
		acks: map[uint32]time.Time{}, mode: "auto", keys: map[[2]uint16]bool{}, btns: map[int]bool{},
		wake: make(chan struct{}, 1), done: make(chan struct{})}
	hostMu.Lock()
	sessions[s.id] = s
	hostMu.Unlock()
	notify(name+" is connected", "They can see this PC over "+s.Kind+".")
	defer func() {
		close(s.done)
		s.releaseAll()
		hostMu.Lock()
		delete(sessions, s.id)
		if g := grants[tok]; g != nil {
			g.until = time.Now().Add(10 * time.Minute)
		}
		hostMu.Unlock()
	}()
	go s.captureLoop()
	go s.statusLoop()
	if l.web == nil {
		go clipWatch(s.done, false, func(t string) { l.SendJSON(map[string]any{"t": "clip", "s": t}) })
	}
	for {
		t, p, err := l.Recv(4<<20, 9*time.Second)
		if err != nil {
			return
		}
		switch t {
		case mPing:
			if len(p) == 8 && l.Send(mPing, p) != nil {
				return
			}
		case mJSON:
			s.input(p)
		}
	}
}

func kick(id string) {
	hostMu.Lock()
	var hit []*hostSession
	for _, s := range sessions {
		if id == "" || s.id == id {
			hit = append(hit, s)
		}
	}
	if len(hit) > 0 {
		clear(grants) // a kicked viewer must log in again
	}
	hostMu.Unlock()
	for _, s := range hit {
		s.link.SendJSON(map[string]any{"t": "bye"})
		time.AfterFunc(300*time.Millisecond, func() { s.link.c.Close() })
	}
}

func (s *hostSession) poke() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

type inMsg struct {
	T    string   `json:"t"`
	X    float64  `json:"x"`
	Y    float64  `json:"y"`
	B    int      `json:"b"`
	D    bool     `json:"d"`
	On   bool     `json:"on"`
	K    uint16   `json:"k"`
	S    string   `json:"s"`
	N    uint32   `json:"n"`
	I    int      `json:"i"`
	Keys []uint16 `json:"keys"`
}

func clampf(v float64) float64 { return max(0, min(1, v)) }

func (s *hostSession) input(p []byte) {
	var m inMsg
	if json.Unmarshal(p, &m) != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch m.T {
	case "m", "b", "w", "k", "combo", "text", "clip", "pick":
		if !s.control { // enforced here, not just hidden in the viewer
			return
		}
	case "control":
		if m.On && !s.control {
			go notify(s.Name+" took control", "They can now use the mouse and keyboard.")
		}
		s.control = m.On
		if !m.On {
			s.releaseLocked()
		}
		return
	}
	switch m.T {
	case "ack":
		if t, ok := s.acks[m.N]; ok {
			delete(s.acks, m.N)
			s.ackMs = s.ackMs*0.7 + float64(time.Since(t).Microseconds())/1000*0.3
		}
		s.poke()
	case "m", "b":
		if s.region.W == 0 {
			return
		}
		s.curX = s.region.X + min(s.region.W-1, int(clampf(m.X)*float64(s.region.W)))
		s.curY = s.region.Y + min(s.region.H-1, int(clampf(m.Y)*float64(s.region.H)))
		injectMove(s.curX, s.curY)
		if m.T == "b" && m.B >= 0 && m.B < 5 {
			if m.D {
				s.btns[m.B] = true
			} else {
				delete(s.btns, m.B)
			}
			injectButton(m.B, m.D)
		}
	case "w":
		injectWheel(int(max(-2400, min(2400, m.X))), int(max(-2400, min(2400, m.Y))))
	case "k":
		s.key(m.K, m.D)
	case "combo":
		if len(m.Keys) > 6 {
			return
		}
		for _, k := range m.Keys {
			s.key(k, true)
		}
		for i := len(m.Keys) - 1; i >= 0; i-- {
			s.key(m.Keys[i], false)
		}
	case "text":
		if len(m.S) < 10000 {
			injectText(m.S)
		}
	case "up":
		s.releaseLocked()
	case "mode":
		s.mode = m.S
	case "disp":
		s.disp = m.I
		s.poke()
	case "clip":
		go clipApply(m.S)
	case "pick":
		go s.pick()
	}
}

// key codes: low byte = set-1 scan code, 0xE000 = extended key.
func (s *hostSession) key(k uint16, down bool) {
	id := [2]uint16{k & 0xff, k >> 8}
	if id[0] == 0 {
		return
	}
	if down {
		s.keys[id] = true
	} else {
		delete(s.keys, id)
	}
	injectKey(id[0], id[1] == 0xE0, down)
}

func (s *hostSession) releaseLocked() {
	for k := range s.keys {
		injectKey(k[0], k[1] == 0xE0, false)
	}
	for b := range s.btns {
		injectButton(b, false)
	}
	clear(s.keys)
	clear(s.btns)
}

func (s *hostSession) releaseAll() { s.mu.Lock(); s.releaseLocked(); s.mu.Unlock() }

func (s *hostSession) pick() {
	var out []map[string]any
	for _, p := range pickFiles() {
		st, err := os.Stat(p)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		t := randHex(16)
		hostMu.Lock()
		tickets[t] = p
		hostMu.Unlock()
		out = append(out, map[string]any{"ticket": t, "name": filepath.Base(p), "size": st.Size()})
	}
	if len(out) > 0 {
		s.link.SendJSON(map[string]any{"t": "files", "files": out})
	}
}

// statusLoop tells the viewer about cursor shape, local mouse movement and blocked screens.
func (s *hostSession) statusLoop() {
	tk := time.NewTicker(60 * time.Millisecond)
	defer tk.Stop()
	lastShape, lx, ly, blocked := "", -1<<30, 0, false
	for n := 0; ; n++ {
		select {
		case <-s.done:
			return
		case <-tk.C:
		}
		if n%10 == 0 {
			if b := screenBlocked(); b != blocked {
				blocked = b
				s.link.SendJSON(map[string]any{"t": "blocked", "on": b})
			}
		}
		x, y, shape, ok := cursorInfo()
		if !ok {
			continue
		}
		if shape != lastShape {
			lastShape = shape
			s.link.SendJSON(map[string]any{"t": "cursor", "s": shape})
		}
		if x != lx || y != ly {
			lx, ly = x, y
			s.mu.Lock()
			mine := abs(x-s.curX) < 3 && abs(y-s.curY) < 3
			r := s.region
			s.mu.Unlock()
			if r.W > 0 {
				s.link.SendJSON(map[string]any{"t": "pos", "mine": mine,
					"x": float64(x-r.X) / float64(r.W), "y": float64(y-r.Y) / float64(r.H)})
			}
		}
	}
}

func abs(a int) int { return max(a, -a) }

func (s *hostSession) captureLoop() {
	runtime.LockOSThread() // GDI objects belong to one thread
	defer s.link.c.Close()
	g := newGrabber()
	defer g.Close()
	keepAwake(true)
	defer keepAwake(false)
	var enc encoder
	var id uint32
	var region Display
	first, lastList := true, time.Time{}
	lastChange := time.Now()
	for {
		gap := 33 * time.Millisecond
		if time.Since(lastChange) > 3*time.Second {
			gap = 80 * time.Millisecond
		}
		next := time.Now().Add(gap)

		if time.Since(lastList) > time.Second || s.dispChanged(region, first) {
			lastList = time.Now()
			ds := listDisplays()
			s.mu.Lock()
			r := chooseDisplay(ds, s.disp)
			changed := first || r != region || len(ds) != len(s.displays)
			s.displays, s.region = ds, r
			sel := r.Idx
			s.mu.Unlock()
			if changed && r.W > 0 {
				first, region = false, r
				enc.reset(r.W, r.H)
				if s.link.SendJSON(map[string]any{"t": "display", "w": r.W, "h": r.H, "sel": sel, "list": ds}) != nil {
					return
				}
			}
		}
		// Flow control: never queue more than 3 pictures, so Wi-Fi stalls don't build up lag.
		s.mu.Lock()
		inflight, ackMs, mode := len(s.acks), s.ackMs, s.mode
		s.mu.Unlock()
		if region.W > 0 && inflight < 3 {
			pix, err := g.Grab(region)
			if err == nil {
				msg, changed := enc.encode(pix, id+1, mode, ackMs, inflight)
				if changed {
					lastChange = time.Now()
				}
				if msg != nil {
					id++
					s.mu.Lock()
					s.acks[id] = time.Now()
					s.mu.Unlock()
					if s.link.Send(mFrame, msg) != nil {
						return
					}
				}
			}
		} else {
			next = time.Now().Add(100 * time.Millisecond)
		}
		for {
			w := time.Until(next)
			if w <= 0 {
				break
			}
			woke := false
			select {
			case <-s.done:
				return
			case <-time.After(w):
			case <-s.wake:
				woke = inflight >= 3
			}
			if woke {
				break
			}
		}
		select {
		case <-s.done:
			return
		default:
		}
	}
}

func (s *hostSession) dispChanged(r Display, first bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	valid := s.disp >= 0 && s.disp < len(s.displays) || s.disp == -1 && len(s.displays) > 1
	return first || valid && s.disp != r.Idx
}

type Display struct {
	Idx     int  `json:"i"` // -1 = all screens
	X       int  `json:"x"`
	Y       int  `json:"y"`
	W       int  `json:"w"`
	H       int  `json:"h"`
	Primary bool `json:"p"`
}

func chooseDisplay(ds []Display, want int) Display {
	if len(ds) == 0 {
		return Display{}
	}
	if want == -1 && len(ds) > 1 {
		a := Display{Idx: -1, X: ds[0].X, Y: ds[0].Y}
		x2, y2 := a.X, a.Y
		for _, d := range ds {
			a.X, a.Y = min(a.X, d.X), min(a.Y, d.Y)
			x2, y2 = max(x2, d.X+d.W), max(y2, d.Y+d.H)
		}
		a.W, a.H = x2-a.X, y2-a.Y
		return a
	}
	if want >= 0 && want < len(ds) {
		return ds[want]
	}
	return ds[0]
}
