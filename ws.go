package main

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// WS is a small WebSocket server side, used only on 127.0.0.1 between this app and its own window.
type WS struct {
	c  net.Conn
	r  *bufio.Reader
	wm sync.Mutex
}

func upgrade(w http.ResponseWriter, r *http.Request) (*WS, error) {
	k := r.Header.Get("Sec-WebSocket-Key")
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || k == "" {
		http.Error(w, "websocket only", 400)
		return nil, errors.New("not a websocket")
	}
	c, rw, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Time{})
	h := sha1.Sum([]byte(k + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+base64.StdEncoding.EncodeToString(h[:])+"\r\n\r\n")
	return &WS{c: c, r: rw.Reader}, nil
}

func (w *WS) Close() { w.c.Close() }

func (w *WS) write(op byte, p []byte) error {
	w.wm.Lock()
	defer w.wm.Unlock()
	h := []byte{0x80 | op}
	switch {
	case len(p) < 126:
		h = append(h, byte(len(p)))
	case len(p) < 65536:
		h = binary.BigEndian.AppendUint16(append(h, 126), uint16(len(p)))
	default:
		h = binary.BigEndian.AppendUint64(append(h, 127), uint64(len(p)))
	}
	w.c.SetWriteDeadline(time.Now().Add(20 * time.Second))
	b := net.Buffers{h, p}
	_, err := b.WriteTo(w.c)
	return err
}
func (w *WS) WriteText(p []byte) error   { return w.write(1, p) }
func (w *WS) WriteBinary(p []byte) error { return w.write(2, p) }

func (w *WS) Read() (byte, []byte, error) {
	var msg []byte
	var kind byte
	for {
		var h [2]byte
		if _, err := io.ReadFull(w.r, h[:]); err != nil {
			return 0, nil, err
		}
		n := uint64(h[1] & 127)
		var x [8]byte
		if n == 126 {
			if _, err := io.ReadFull(w.r, x[:2]); err != nil {
				return 0, nil, err
			}
			n = uint64(binary.BigEndian.Uint16(x[:]))
		} else if n == 127 {
			if _, err := io.ReadFull(w.r, x[:]); err != nil {
				return 0, nil, err
			}
			n = binary.BigEndian.Uint64(x[:])
		}
		if h[1]&0x80 == 0 || n > 4<<20 || len(msg) > 4<<20 {
			return 0, nil, errors.New("bad frame")
		}
		var mask [4]byte
		if _, err := io.ReadFull(w.r, mask[:]); err != nil {
			return 0, nil, err
		}
		p := make([]byte, n)
		if _, err := io.ReadFull(w.r, p); err != nil {
			return 0, nil, err
		}
		for i := range p {
			p[i] ^= mask[i&3]
		}
		switch op := h[0] & 15; op {
		case 8:
			return 0, nil, io.EOF
		case 9:
			w.write(10, p)
			continue
		case 10:
			continue
		case 1, 2:
			kind = op
		}
		msg = append(msg, p...)
		if h[0]&0x80 != 0 {
			return kind, msg, nil
		}
	}
}
