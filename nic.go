package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"sync"
	"time"

	"dualdesk/third/net/quic"
)

// pipe is one encrypted two-way connection, over TCP or over UDP (QUIC).
type pipe interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
	Close() error
	State() tls.ConnectionState
	Remote() net.IP
	Local() net.IP
	Port() int
	Proto() string
}

type tcpPipe struct{ *tls.Conn }

func (t tcpPipe) State() tls.ConnectionState { return t.ConnectionState() }
func (t tcpPipe) Remote() net.IP             { return t.RemoteAddr().(*net.TCPAddr).IP }
func (t tcpPipe) Local() net.IP              { return t.LocalAddr().(*net.TCPAddr).IP }
func (t tcpPipe) Port() int                  { return t.RemoteAddr().(*net.TCPAddr).Port }
func (t tcpPipe) Proto() string              { return "TCP" }

type udpPipe struct {
	c      *quic.Conn
	s      *quic.Stream
	local  net.IP
	rc, wc context.CancelFunc
}

func (u *udpPipe) Read(b []byte) (int, error) { return u.s.Read(b) }
func (u *udpPipe) Write(b []byte) (int, error) {
	n, err := u.s.Write(b)
	if err == nil {
		err = u.s.Flush()
	}
	return n, err
}
func (u *udpPipe) SetReadDeadline(t time.Time) error {
	if u.rc != nil {
		u.rc()
	}
	ctx, c := context.WithDeadline(context.Background(), t)
	u.rc = c
	u.s.SetReadContext(ctx)
	return nil
}
func (u *udpPipe) SetWriteDeadline(t time.Time) error {
	if u.wc != nil {
		u.wc()
	}
	ctx, c := context.WithDeadline(context.Background(), t)
	u.wc = c
	u.s.SetWriteContext(ctx)
	return nil
}
func (u *udpPipe) Close() error               { u.c.Abort(nil); return nil }
func (u *udpPipe) State() tls.ConnectionState { return u.c.ConnectionState() }
func (u *udpPipe) Remote() net.IP             { return net.IP(u.c.RemoteAddr().Addr().AsSlice()) }
func (u *udpPipe) Local() net.IP              { return u.local }
func (u *udpPipe) Port() int                  { return portTCP }
func (u *udpPipe) Proto() string              { return "UDP" }

// nic is one network card's UDP socket on the fixed port. Discovery and
// connections share it: because both PCs regularly send to each other from and
// to this same port, Windows Firewall sees the other side's packets as replies
// and lets them in, so no firewall rule (and no admin rights) is needed.
type nic struct {
	*net.UDPConn
	iface
	ep *quic.Endpoint
}

var (
	nicMu sync.Mutex
	nics  = map[string]*nic{}
)

func allNics() []*nic {
	nicMu.Lock()
	defer nicMu.Unlock()
	var out []*nic
	for _, n := range nics {
		out = append(out, n)
	}
	return out
}

// ReadFrom feeds QUIC, handing discovery messages (first byte 0) to us.
func (n *nic) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		c, from, err := n.UDPConn.ReadFromUDP(b)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return 0, nil, err
			}
			time.Sleep(time.Millisecond) // Windows reports ICMP "unreachable" as a read error
			continue
		}
		if c > 0 && b[0] == 0 {
			if m, ok := heard(b[1:c], from); ok && m.Query {
				n.UDPConn.WriteToUDP(myBeacon(false), from)
			}
			continue
		}
		return c, from, nil
	}
}

func quicConfig() *quic.Config {
	return &quic.Config{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{tlsCert}, MinVersion: tls.VersionTLS13,
			NextProtos: []string{"dualdesk"}, InsecureSkipVerify: true, ServerName: "dualdesk"}, // identity is checked by fingerprint in dialOne
		MaxStreamReadBufferSize: 4 << 20, MaxConnReadBufferSize: 4 << 20,
		MaxIdleTimeout: 12 * time.Second, HandshakeTimeout: 7 * time.Second,
		MaxBidiRemoteStreams: 1, MaxUniRemoteStreams: -1,
	}
}

// syncNics follows cables being plugged in and Wi-Fi coming and going.
func syncNics() {
	want := map[string]iface{}
	for _, i := range localIfaces() {
		want[i.IP] = i
	}
	nicMu.Lock()
	defer nicMu.Unlock()
	for ip, n := range nics {
		if _, ok := want[ip]; !ok {
			delete(nics, ip)
			go func() {
				ctx, c := context.WithTimeout(context.Background(), time.Second)
				defer c()
				n.ep.Close(ctx)
			}()
		}
	}
	for ip, i := range want {
		if nics[ip] != nil {
			continue
		}
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: i.net.IP, Port: portAlt})
		if err != nil {
			continue
		}
		u.SetReadBuffer(4 << 20)
		u.SetWriteBuffer(4 << 20)
		n := &nic{UDPConn: u, iface: i}
		if n.ep, err = quic.NewEndpoint(n, quicConfig()); err != nil {
			u.Close()
			continue
		}
		nics[ip] = n
		go n.accept()
	}
}

func (n *nic) accept() {
	for {
		c, err := n.ep.Accept(context.Background())
		if err != nil {
			return
		}
		cfgMu.Lock()
		on := cfg.Hosting
		cfgMu.Unlock()
		if !on || !allowedIP(net.IP(c.RemoteAddr().Addr().AsSlice())) {
			c.Abort(nil)
			continue
		}
		select {
		case preAuth <- struct{}{}:
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
				defer cancel()
				s, err := c.AcceptStream(ctx)
				if err != nil {
					c.Abort(nil)
					<-preAuth
					return
				}
				serve(&udpPipe{c: c, s: s, local: n.net.IP})
			}()
		default:
			c.Abort(nil)
		}
	}
}

func (n *nic) dial(ctx context.Context, ip string) (pipe, error) {
	c, err := n.ep.Dial(ctx, "udp", net.JoinHostPort(ip, "53318"), quicConfig())
	if err != nil {
		return nil, err
	}
	s, err := c.NewStream(ctx)
	if err == nil {
		_, err = s.Write([]byte{'H'}) // a stream only exists for the other side once it carries data
	}
	if err == nil {
		err = s.Flush()
	}
	if err != nil {
		c.Abort(nil)
		return nil, err
	}
	return &udpPipe{c: c, s: s, local: n.net.IP}, nil
}

var noTCP = os.Getenv("DD_NOTCP") != ""
