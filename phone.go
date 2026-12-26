package main

import (
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"time"

	"dualdesk/third/crypto/chacha20"
	"dualdesk/third/crypto/chacha20poly1305"
)

// Phones open a normal web page on this PC. The secret in the QR code sits after
// the # in the address, so the browser never sends it. Everything on the
// connection is encrypted with a key made from it (ChaCha20-Poly1305), because
// phones would show certificate warnings for a local https page.

type sealed struct {
	ws       *WS
	aead     cipher.AEAD
	out, inp uint64
}

func seqNonce(dir byte, n uint64) []byte {
	b := make([]byte, 12)
	b[0] = dir
	binary.BigEndian.PutUint64(b[4:], n)
	return b
}

func (s *sealed) send(t byte, p []byte) error { // caller holds the link's write lock
	msg := append(append(make([]byte, 0, len(p)+17), t), p...)
	s.out++
	return s.ws.WriteBinary(s.aead.Seal(msg[:0], seqNonce(1, s.out), msg, nil))
}

func (s *sealed) open(b []byte) (byte, []byte, error) {
	s.inp++
	m, err := s.aead.Open(b[:0], seqNonce(2, s.inp), b, nil)
	if err != nil || len(m) == 0 {
		return 0, nil, errors.New("not authentic")
	}
	return m[0], m[1:], nil
}

type rawPipe struct{ net.Conn }

func (rawPipe) State() tls.ConnectionState { return tls.ConnectionState{} }
func (r rawPipe) Remote() net.IP           { return r.RemoteAddr().(*net.TCPAddr).IP }
func (r rawPipe) Local() net.IP            { return r.LocalAddr().(*net.TCPAddr).IP }
func (r rawPipe) Port() int                { return 0 }
func (r rawPipe) Proto() string            { return "WEB" }

// firstByte lets one port serve both DualDesk (TLS) and phone browsers (HTTP).
type firstByte struct {
	net.Conn
	b    byte
	done bool
}

func (f *firstByte) Read(p []byte) (int, error) {
	if !f.done && len(p) > 0 {
		p[0], f.done = f.b, true
		return 1, nil
	}
	return f.Conn.Read(p)
}

type connQueue chan net.Conn

func (q connQueue) Accept() (net.Conn, error) { return <-q, nil }
func (q connQueue) Close() error              { return nil }
func (q connQueue) Addr() net.Addr            { return &net.TCPAddr{} }

var phoneConns = make(connQueue, 16)

func newPhoneKey() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func phoneURL(ip string) string {
	cfgMu.Lock()
	defer cfgMu.Unlock()
	return "http://" + net.JoinHostPort(ip, itoa(tcpPort)) + "/#" + cfg.PhoneKey
}

func servePhones() {
	sub, _ := fs.Sub(webFS, "web")
	page := map[string]string{"/": "phone.html", "/phone.js": "phone.js", "/icon.svg": "icon.svg", "/icon.png": "icon.png"}
	h := func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.Host)
		// Only plain IP addresses: stops other websites reaching in through DNS tricks.
		if net.ParseIP(host) == nil || (r.Header.Get("Origin") != "" && r.Header.Get("Origin") != "http://"+r.Host) {
			http.Error(w, "no", 403)
			return
		}
		if r.URL.Path == "/ws" {
			if ws, err := upgrade(w, r); err == nil {
				phoneSession(ws, r.UserAgent())
			}
			return
		}
		f, ok := page[r.URL.Path]
		if !ok || r.Method != "GET" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; img-src 'self' blob:; connect-src 'self' ws://"+r.Host+"; frame-ancestors 'none'")
		http.ServeFileFS(w, r, sub, f)
	}
	(&http.Server{Handler: http.HandlerFunc(h), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10}).Serve(phoneConns)
}

func phoneName(ua string) string {
	for _, n := range []string{"iPhone", "iPad", "Android"} {
		if strings.Contains(ua, n) {
			if n == "Android" {
				return "Android phone"
			}
			return n
		}
	}
	return "Web browser"
}

func phoneSession(ws *WS, ua string) {
	defer ws.Close()
	select {
	case preAuth <- struct{}{}:
	default:
		return
	}
	var nonce [16]byte
	rand.Read(nonce[:8])
	ok := func() bool {
		defer func() { <-preAuth }()
		ws.c.SetReadDeadline(time.Now().Add(8 * time.Second))
		return ws.WriteBinary(nonce[:8]) == nil
	}
	if !ok() {
		return
	}
	_, b, err := ws.Read()
	if err != nil || len(b) < 8 {
		return
	}
	copy(nonce[8:], b[:8])
	cfgMu.Lock()
	k := cfg.PhoneKey
	cfgMu.Unlock()
	secret, _ := base64.RawURLEncoding.DecodeString(k)
	sk, err := chacha20.HChaCha20(secret, nonce[:])
	if err != nil {
		return
	}
	aead, err := chacha20poly1305.New(sk)
	if err != nil {
		return
	}
	s := &sealed{ws: ws, aead: aead}
	if t, _, err := s.open(b[8:]); err != nil || t != mJSON {
		ws.WriteText([]byte("bad"))
		time.Sleep(300 * time.Millisecond)
		return
	}
	l := &Link{c: rawPipe{ws.c}, web: s}
	cfgMu.Lock()
	name := cfg.Name
	cfgMu.Unlock()
	if l.SendJSON(map[string]any{"t": "hello", "name": name}) != nil {
		return
	}
	runSession(l, phoneName(ua), l.c.Remote().String(), "", false)
}

func kickPhones() {
	hostMu.Lock()
	var hit []*hostSession
	for _, s := range sessions {
		if s.link.web != nil {
			hit = append(hit, s)
		}
	}
	hostMu.Unlock()
	for _, s := range hit {
		s.link.SendJSON(map[string]any{"t": "bye"})
		time.AfterFunc(300*time.Millisecond, func() { s.link.c.Close() })
	}
}
