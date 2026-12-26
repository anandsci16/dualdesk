package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// Wire format inside TLS: u32 length | u8 type | payload.
const (
	mJSON  = 'J'
	mFrame = 'F'
	mPing  = 'P'
	mData  = 'D'

	portTCP = 5910  // VNC family (TightVNC itself keeps 5900)
	portAlt = 53318 // LocalSend family (LocalSend itself keeps 53317); also UDP discovery
)

type Link struct {
	c   pipe
	wm  sync.Mutex
	web *sealed // set for phones
}

func (l *Link) Send(t byte, p []byte) error {
	l.wm.Lock()
	defer l.wm.Unlock()
	if l.web != nil {
		return l.web.send(t, p)
	}
	l.c.SetWriteDeadline(time.Now().Add(15 * time.Second))
	b := make([]byte, 5+len(p))
	binary.BigEndian.PutUint32(b, uint32(len(p)))
	b[4] = t
	copy(b[5:], p)
	_, err := l.c.Write(b)
	return err
}

func (l *Link) SendJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return l.Send(mJSON, b)
}

func (l *Link) Recv(max uint32, wait time.Duration) (byte, []byte, error) {
	l.c.SetReadDeadline(time.Now().Add(wait))
	if l.web != nil {
		_, b, err := l.web.ws.Read()
		if err != nil {
			return 0, nil, err
		}
		return l.web.open(b)
	}
	var h [5]byte
	if _, err := io.ReadFull(l.c, h[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[:])
	if n > max {
		return 0, nil, errors.New("message too large")
	}
	p := make([]byte, n)
	_, err := io.ReadFull(l.c, p)
	return h[4], p, err
}

func (l *Link) RecvJSON(max uint32, wait time.Duration, v any) error {
	t, p, err := l.Recv(max, wait)
	if err != nil {
		return err
	}
	if t != mJSON {
		return errors.New("unexpected message")
	}
	return json.Unmarshal(p, v)
}

type hello struct { // host -> viewer
	App   string `json:"app"`
	V     int    `json:"v"`
	ID    string `json:"id"`
	Name  string `json:"name"`
	Salt  string `json:"salt"`
	Nonce string `json:"nonce"`
}
type authReq struct { // viewer -> host
	V     int    `json:"v"`    // 2 = starts view-only and asks for control
	Mode  string `json:"mode"` // code | ask | token
	Kind  string `json:"kind"` // session | put | get
	Name  string `json:"name"`
	Proof []byte `json:"proof,omitempty"`
	File  string `json:"file,omitempty"`
	Size  int64  `json:"size,omitempty"`
}
type authResp struct {
	OK    bool   `json:"ok"`
	Err   string `json:"err,omitempty"`
	Proof []byte `json:"proof,omitempty"`
	Token string `json:"token,omitempty"`
}

func ekm(c pipe) []byte {
	st := c.State()
	b, err := st.ExportKeyingMaterial("EXPORTER-dualdesk", nil, 32)
	if err != nil {
		return nil
	}
	return b
}

// proof ties the secret to this exact TLS connection, so a machine in the
// middle can neither replay it nor relay it.
func proof(key []byte, role string, bind []byte, nonce string) []byte {
	m := hmac.New(sha256.New, key)
	io.WriteString(m, role+"|"+nonce+"|")
	m.Write(bind)
	return m.Sum(nil)
}

func matchCode(bind []byte) string {
	h := sha256.Sum256(append([]byte("match"), bind...))
	return fmt.Sprintf("%04d", binary.BigEndian.Uint32(h[:])%10000)
}
