package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type target struct {
	id    string // empty when the user typed an address
	addrs []Addr
	port  int
}

func targetFor(id, ip string) target {
	if id == "" {
		port := portTCP
		if h, p, err := net.SplitHostPort(ip); err == nil {
			fmt.Sscanf(p, "%d", &port)
			ip = h
		}
		if net.ParseIP(ip) == nil {
			if r, err := net.DefaultResolver.LookupIP(context.Background(), "ip4", ip); err == nil && len(r) > 0 {
				ip = r[0].String()
			}
		}
		return target{addrs: []Addr{{ip, "Direct"}}, port: port}
	}
	t := target{id: id, port: portTCP}
	seen := map[string]bool{}
	add := func(a Addr) {
		if !seen[a.IP] && net.ParseIP(a.IP) != nil {
			seen[a.IP] = true
			t.addrs = append(t.addrs, a)
		}
	}
	peersMu.Lock()
	if p := peers[id]; p != nil {
		t.port = p.Port
		for _, a := range p.Addrs {
			add(a)
		}
		for ip := range p.from {
			add(Addr{ip, "Other"})
		}
	}
	peersMu.Unlock()
	cfgMu.Lock()
	if s := cfg.Saved[id]; s != nil {
		for _, a := range s.Addrs {
			add(a)
		}
		if t.port == 0 {
			t.port = s.Port
		}
	}
	cfgMu.Unlock()
	sort.SliceStable(t.addrs, func(a, b int) bool { return kindRank(t.addrs[a].Kind) < kindRank(t.addrs[b].Kind) })
	return t
}

type dialed struct {
	l   *Link
	h   hello
	via Addr
}

// dial tries every known address of the other PC at once, out of every
// network card that can reach it, and keeps the first that proves its identity.
// Cable gets a small head start over Wi-Fi.
func dial(t target) (*dialed, error) {
	if len(t.addrs) == 0 {
		return nil, errors.New("no known address for that PC")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	type try struct {
		a     Addr
		local net.IP
		port  int
		delay time.Duration
		udp   *nic
	}
	var tries []try
	locals := localIfaces()
	for _, a := range t.addrs {
		d := time.Duration(kindRank(a.Kind)) * 200 * time.Millisecond
		srcs := []net.IP{nil}
		ip := net.ParseIP(a.IP)
		for _, l := range locals {
			if l.net.Contains(ip) && !l.net.IP.Equal(ip) {
				srcs = append(srcs, l.net.IP)
			}
		}
		for _, n := range allNics() {
			if n.net.Contains(ip) || len(srcs) == 1 {
				tries = append(tries, try{a, nil, 0, d + 250*time.Millisecond, n})
			}
		}
		if noTCP {
			continue
		}
		for i, s := range srcs {
			sd := d + time.Duration(i)*80*time.Millisecond
			tries = append(tries, try{a, s, t.port, sd, nil})
			if t.port != portAlt {
				tries = append(tries, try{a, s, portAlt, sd + 500*time.Millisecond, nil})
			}
		}
	}
	res := make(chan *dialed, len(tries))
	errs := make(chan error, len(tries))
	for _, tr := range tries {
		go func() {
			select {
			case <-time.After(tr.delay):
			case <-ctx.Done():
				errs <- ctx.Err()
				return
			}
			d, err := dialOne(ctx, tr.a, tr.local, tr.port, tr.udp, t.id)
			if err != nil {
				errs <- err
			} else {
				res <- d
			}
		}()
	}
	var last error
	finish := func(d *dialed, left int) *dialed {
		cancel()
		go func() { // close the slower winners
			for range left {
				select {
				case o := <-res:
					o.l.c.Close()
				case <-errs:
				}
			}
		}()
		return d
	}
	for i := range tries {
		select {
		case d := <-res:
			return finish(d, len(tries)-i-1), nil
		case err := <-errs:
			if last == nil || !errors.Is(err, context.Canceled) {
				last = err
			}
		}
	}
	if errors.Is(last, errIdentity) {
		return nil, last
	}
	return nil, errors.New("could not reach that PC. Check that DualDesk is open there and both PCs are on the same LAN or Wi-Fi")
}

var errIdentity = errors.New("a different PC answered at that address")

func dialOne(ctx context.Context, a Addr, local net.IP, port int, udp *nic, id string) (*dialed, error) {
	var c pipe
	if udp != nil {
		var err error
		if c, err = udp.dial(ctx, a.IP); err != nil {
			return nil, err
		}
	} else {
		nd := net.Dialer{KeepAlive: 5 * time.Second}
		if local != nil {
			nd.LocalAddr = &net.TCPAddr{IP: local}
		}
		raw, err := nd.DialContext(ctx, "tcp4", net.JoinHostPort(a.IP, fmt.Sprint(port)))
		if err != nil {
			return nil, err
		}
		// The certificate is self-signed on purpose: its fingerprint is the PC's identity,
		// and it is checked right below.
		t := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
		if err := t.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, err
		}
		c = tcpPipe{t}
	}
	fp := fingerprint(c.State().PeerCertificates[0].Raw)
	if id != "" && fp != id {
		c.Close()
		return nil, errIdentity
	}
	l := &Link{c: c}
	var h hello
	if err := l.RecvJSON(4096, 5*time.Second, &h); err != nil {
		c.Close()
		return nil, err
	}
	if h.App != appName || h.ID != fp {
		c.Close()
		return nil, errIdentity
	}
	return &dialed{l, h, a}, nil
}

func (d *dialed) auth(mode, kind string, key []byte, file string, size int64) (authResp, error) {
	cfgMu.Lock()
	name := cfg.Name
	cfgMu.Unlock()
	bind := ekm(d.l.c)
	r := authReq{V: 2, Mode: mode, Kind: kind, Name: name, File: file, Size: size}
	if mode != "ask" {
		r.Proof = proof(key, "viewer", bind, d.h.Nonce)
	}
	if err := d.l.SendJSON(r); err != nil {
		return authResp{}, err
	}
	var a authResp
	if err := d.l.RecvJSON(4096, 75*time.Second, &a); err != nil {
		return a, err
	}
	if a.OK && mode != "ask" && !hmacEq(a.Proof, proof(key, "host", bind, d.h.Nonce)) {
		return authResp{}, errors.New("the other PC could not prove its identity")
	}
	return a, nil
}

type viewSession struct {
	sid, id, token string
	link           *Link
}

var (
	viewMu   sync.Mutex
	views    = map[string]*viewSession{}
	tokens   = map[string]string{} // device id -> resume token, memory only
	clipLast string
	clipMu   sync.Mutex
)

type connectMsg struct {
	ID       string `json:"id"`
	IP       string `json:"ip"`
	Code     string `json:"code"`
	Ask      bool   `json:"ask"`
	Remember bool   `json:"remember"`
}

func viewerBridge(ws *WS) {
	defer ws.Close()
	say := func(m map[string]any) { b, _ := json.Marshal(m); ws.WriteText(b) }
	fail := func(e string, final bool) { say(map[string]any{"t": "state", "s": "error", "err": e, "final": final}) }
	next := func(m *connectMsg) bool {
		_, b, err := ws.Read()
		*m = connectMsg{}
		return err == nil && json.Unmarshal(b, m) == nil
	}
	var m connectMsg
	if !next(&m) {
		return
	}
	d, err := dial(targetFor(m.ID, m.IP))
	if err != nil && m.ID == "" { // typed address: maybe it uses another port; ask it
		probe(false, m.IP)
		time.Sleep(700 * time.Millisecond)
		peersMu.Lock()
		id := ""
		for k, p := range peers {
			if t, ok := p.from[m.IP]; ok && time.Since(t) < 10*time.Second {
				id = k
			}
		}
		peersMu.Unlock()
		if id != "" {
			d, err = dial(targetFor(id, ""))
		}
	}
	if err != nil {
		fail(err.Error(), errors.Is(err, errIdentity))
		return
	}
	defer d.l.c.Close()
	id := d.h.ID
	if id == myID {
		fail("That address is this PC.", true)
		return
	}
	var tok string
	var key []byte
	ok := func(a authResp) bool { tok = a.Token; return a.OK }

	viewMu.Lock()
	old := tokens[id]
	viewMu.Unlock()
	if old != "" {
		if a, err := d.auth("token", "session", []byte(old), "", 0); err == nil {
			ok(a)
		} else {
			fail("Connection lost.", false)
			return
		}
	}
	if tok == "" {
		cfgMu.Lock()
		if s := cfg.Saved[id]; s != nil && s.Salt == d.h.Salt {
			key = s.Key
		}
		cfgMu.Unlock()
		if key != nil {
			if a, err := d.auth("code", "session", key, "", 0); err == nil {
				ok(a)
			}
		}
	}
	for tok == "" {
		if m.Code == "" && !m.Ask {
			say(map[string]any{"t": "state", "s": "auth", "name": d.h.Name, "id": id})
			if !next(&m) {
				return
			}
			continue
		}
		mode := "code"
		if m.Ask {
			mode = "ask"
			say(map[string]any{"t": "state", "s": "asking", "name": d.h.Name, "match": matchCode(ekm(d.l.c))})
		} else {
			key = deriveKey(m.Code, d.h.Salt)
		}
		a, err := d.auth(mode, "session", key, "", 0)
		if err != nil {
			fail("The other PC closed the connection.", false)
			return
		}
		if !ok(a) {
			say(map[string]any{"t": "state", "s": "auth", "name": d.h.Name, "id": id, "err": a.Err})
			key = nil
			if !next(&m) {
				return
			}
			continue
		}
		if m.Ask || !m.Remember {
			key = nil
		}
	}

	cfgMu.Lock()
	s := cfg.Saved[id]
	if s == nil {
		s = &Saved{}
		cfg.Saved[id] = s
	}
	s.Name = d.h.Name
	if t := targetFor2(id); len(t) > 0 {
		s.Addrs = t
	} else if len(s.Addrs) == 0 {
		s.Addrs = []Addr{{d.via.IP, "LAN"}}
	}
	if key != nil {
		s.Key, s.Salt = key, d.h.Salt
	}
	saveLocked()
	cfgMu.Unlock()

	v := &viewSession{randHex(8), id, tok, d.l}
	viewMu.Lock()
	views[v.sid] = v
	tokens[id] = tok
	viewMu.Unlock()
	defer func() { viewMu.Lock(); delete(views, v.sid); viewMu.Unlock() }()
	say(map[string]any{"t": "state", "s": "connected", "sid": v.sid, "id": id, "name": d.h.Name, "ip": d.via.IP, "kind": d.via.Kind, "proto": d.l.c.Proto()})
	v.pump(ws, say)
}

// targetFor2 returns the addresses currently advertised by a peer (cfgMu may be held).
func targetFor2(id string) []Addr {
	peersMu.Lock()
	defer peersMu.Unlock()
	if p := peers[id]; p != nil {
		return append([]Addr(nil), p.Addrs...)
	}
	return nil
}

func (v *viewSession) pump(ws *WS, say func(map[string]any)) {
	done := make(chan struct{})
	clipOn, control, clipHeld := true, false, ""
	var cm sync.Mutex
	go func() { // browser -> host
		defer v.link.c.Close()
		for {
			_, b, err := ws.Read()
			if err != nil {
				return
			}
			var h struct {
				T  string `json:"t"`
				On bool   `json:"on"`
			}
			if json.Unmarshal(b, &h) != nil {
				continue
			}
			if h.T == "clipsync" {
				cm.Lock()
				clipOn = h.On
				cm.Unlock()
			}
			if v.link.Send(mJSON, b) != nil {
				return
			}
			if h.T == "control" { // text copied while only watching goes over once control starts
				cm.Lock()
				control = h.On
				held := clipHeld
				if control && clipOn {
					clipHeld = ""
				}
				on := control && clipOn && held != ""
				cm.Unlock()
				if on {
					v.link.SendJSON(map[string]any{"t": "clip", "s": held})
				}
			}
		}
	}()
	go func() { // keep-alive, so a pulled cable is noticed in seconds
		tk := time.NewTicker(time.Second)
		defer tk.Stop()
		for {
			var p [8]byte
			binary.BigEndian.PutUint64(p[:], uint64(time.Now().UnixNano()))
			if v.link.Send(mPing, p[:]) != nil {
				return
			}
			select {
			case <-tk.C:
			case <-done:
				return
			}
		}
	}()
	go clipWatch(done, true, func(s string) {
		cm.Lock()
		on := clipOn && control
		clipHeld = ""
		if !on {
			clipHeld = s
		}
		cm.Unlock()
		if on {
			v.link.SendJSON(map[string]any{"t": "clip", "s": s})
		}
	})
	defer close(done)
	for {
		t, p, err := v.link.Recv(96<<20, 5*time.Second)
		if err != nil {
			say(map[string]any{"t": "state", "s": "lost"})
			return
		}
		switch t {
		case mFrame:
			if ws.WriteBinary(p) != nil {
				return
			}
		case mPing:
			if len(p) == 8 {
				say(map[string]any{"t": "rtt", "ms": float64(time.Now().UnixNano()-int64(binary.BigEndian.Uint64(p))) / 1e6})
			}
		case mJSON:
			var h struct {
				T     string `json:"t"`
				S     string `json:"s"`
				Files []struct {
					Ticket string `json:"ticket"`
					Name   string `json:"name"`
					Size   int64  `json:"size"`
				} `json:"files"`
			}
			json.Unmarshal(p, &h)
			switch h.T {
			case "clip":
				cm.Lock()
				on := clipOn
				cm.Unlock()
				if on {
					clipApply(h.S)
				}
			case "files":
				go func() {
					for _, f := range h.Files {
						err := v.download(f.Ticket, f.Name, f.Size, func(n int64) {
							say(map[string]any{"t": "xfer", "dir": "down", "name": f.Name, "n": n, "size": f.Size})
						})
						e := ""
						if err != nil {
							e = err.Error()
						}
						say(map[string]any{"t": "xfer", "dir": "down", "name": f.Name, "done": true, "err": e})
					}
				}()
			case "bye":
				viewMu.Lock()
				delete(tokens, v.id)
				viewMu.Unlock()
				say(map[string]any{"t": "state", "s": "ended"})
				return
			default:
				if ws.WriteText(p) != nil {
					return
				}
			}
		}
	}
}

// Files use their own connection so a big transfer never freezes the picture.
func (v *viewSession) fileLink(kind, name string, size int64) (*Link, error) {
	d, err := dial(targetForSession(v))
	if err != nil {
		return nil, err
	}
	a, err := d.auth("token", kind, []byte(v.token), name, size)
	if err == nil && !a.OK {
		err = errors.New(a.Err)
	}
	if err != nil {
		d.l.c.Close()
		return nil, err
	}
	return d.l, nil
}

func targetForSession(v *viewSession) target {
	t := targetFor(v.id, "")
	return target{id: v.id, addrs: append([]Addr{{v.link.c.Remote().String(), "LAN"}}, t.addrs...), port: v.link.c.Port()}
}

func (v *viewSession) upload(name string, size int64, r io.Reader) error {
	l, err := v.fileLink("put", name, size)
	if err != nil {
		return err
	}
	defer l.c.Close()
	buf := make([]byte, 256<<10)
	for {
		n, err := io.ReadFull(r, buf)
		if n > 0 {
			if e := l.Send(mData, buf[:n]); e != nil {
				return e
			}
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			return err
		}
	}
	var a authResp
	if err := l.RecvJSON(4096, 60*time.Second, &a); err != nil {
		return err
	}
	if !a.OK {
		return errors.New(a.Err)
	}
	return nil
}

func (v *viewSession) download(ticket, name string, size int64, prog func(int64)) error {
	l, err := v.fileLink("get", ticket, 0)
	if err != nil {
		return err
	}
	defer l.c.Close()
	return receiveFile(l, name, size, prog)
}

func receiveFile(l *Link, name string, size int64, prog func(int64)) error {
	if size < 0 {
		return errors.New("bad size")
	}
	f, final, err := createDownload(name)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		f.Close()
		if !ok {
			os.Remove(f.Name())
		}
	}()
	var got int64
	last := time.Now()
	for got < size {
		t, p, err := l.Recv(1<<20, 30*time.Second)
		if err != nil || t != mData {
			return errors.New("transfer interrupted")
		}
		if got += int64(len(p)); got > size {
			return errors.New("file is larger than announced")
		}
		if _, err := f.Write(p); err != nil {
			return err
		}
		if prog != nil && time.Since(last) > 200*time.Millisecond {
			last = time.Now()
			prog(got)
		}
	}
	if err := f.Close(); err != nil {
		return err
	}
	ok = true
	return os.Rename(f.Name(), final)
}

func downloadsDir() string {
	h, _ := os.UserHomeDir()
	if d := os.Getenv("DUALDESK_HOME"); d != "" {
		h = d
	}
	return filepath.Join(h, "Downloads", appName)
}

func cleanName(n string) string {
	if i := strings.LastIndexAny(n, `/\`); i >= 0 {
		n = n[i+1:]
	}
	n = strings.Map(func(r rune) rune {
		if r < 32 || strings.ContainsRune(`<>:"|?*`, r) {
			return '_'
		}
		return r
	}, n)
	n = strings.TrimRight(strings.TrimSpace(n), ". ")
	base := strings.ToUpper(strings.SplitN(n, ".", 2)[0])
	for _, r := range []string{"CON", "PRN", "AUX", "NUL"} {
		if base == r {
			n = "_" + n
		}
	}
	if len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) {
		n = "_" + n
	}
	if n == "" {
		n = "file"
	}
	if r := []rune(n); len(r) > 150 {
		ext := []rune(filepath.Ext(n))
		if len(ext) > 20 {
			ext = nil
		}
		n = string(r[:150-len(ext)]) + string(ext)
	}
	return n
}

func createDownload(name string) (*os.File, string, error) {
	dir := downloadsDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, "", err
	}
	name = cleanName(name)
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for i := 1; i < 1000; i++ {
		p := filepath.Join(dir, name)
		if i > 1 {
			p = filepath.Join(dir, fmt.Sprintf("%s (%d)%s", stem, i, ext))
		}
		if _, err := os.Stat(p); err == nil {
			continue
		}
		f, err := os.OpenFile(p+".part", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if os.IsExist(err) {
			continue
		}
		return f, p, err
	}
	return nil, "", errors.New("too many files with that name")
}

// ---- clipboard (text), shared by both roles ----

func clipApply(s string) {
	if len(s) > 1<<20 {
		return
	}
	clipMu.Lock()
	clipLast = s
	clipMu.Unlock()
	clipSet(s)
}

func clipWatch(done <-chan struct{}, sendFirst bool, fn func(string)) {
	seq := clipSeq()
	if sendFirst {
		seq--
	}
	tk := time.NewTicker(400 * time.Millisecond)
	defer tk.Stop()
	for {
		select {
		case <-done:
			return
		case <-tk.C:
		}
		n := clipSeq()
		if n == seq {
			continue
		}
		seq = n
		s, ok := clipGet()
		if !ok || s == "" || len(s) > 1<<20 {
			continue
		}
		clipMu.Lock()
		same := s == clipLast
		clipMu.Unlock()
		if !same {
			fn(s)
		}
	}
}
