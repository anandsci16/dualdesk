//go:build !windows

package main

// Test stand-in for the Windows layer: a synthetic screen and an input log.

import (
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync"
	"time"
)

const onWindows = false
const osName = "linux"

var (
	logMu  sync.Mutex
	clipS  string
	clipN  uint32
	mx, my int
	fakeN  int
)

func logf(f string, a ...any) { logMu.Lock(); fmt.Printf(f+"\n", a...); logMu.Unlock() }
func initPlatform()           {}
func alert(string)            {}
func notify(a, b string)      { logf("NOTIFY %s: %s", a, b) }
func openUI(u string)         { logf("UI %s", u) }
func openFolder(string)       {}
func isAdmin() bool           { return true }
func setupFirewall() bool     { return true }
func elevateFirewall()        {}
func firewallOK() bool        { return os.Getenv("DD_NOFW") == "" }
func autostart() bool         { return false }
func setAutostart(bool) error { return nil }
func keepAwake(bool)          {}
func screenBlocked() bool     { return false }
func askUser(s string) bool {
	logf("ASK %s", strings.ReplaceAll(s, "\n", " "))
	time.Sleep(1500 * time.Millisecond)
	return os.Getenv("DD_ASK") != "no"
}
func pickFiles() []string                  { return []string{os.Getenv("DD_PICK")} }
func cursorInfo() (int, int, string, bool) { return mx, my, "text", true }
func clipSeq() uint32 {
	clipMuL()
	defer logMu.Unlock()
	if b, e := os.ReadFile(os.Getenv("DUALDESK_HOME") + "/clip"); e == nil && string(b) != clipS {
		clipS = string(b)
		clipN++
	}
	return clipN
}
func clipMuL()                { logMu.Lock() }
func clipGet() (string, bool) { clipMuL(); defer logMu.Unlock(); return clipS, true }
func clipSet(s string) {
	clipMuL()
	clipS = s
	clipN++
	os.WriteFile(os.Getenv("DUALDESK_HOME")+"/clip", []byte(s), 0o600)
	logMu.Unlock()
	logf("CLIP %s", s)
}
func injectMove(x, y int) {
	mx, my = x, y
	logf("MOVE %d %d", x, y)
}
func injectButton(b int, d bool)    { logf("BTN %d %v", b, d) }
func injectWheel(x, y int)          { logf("WHEEL %d %d", x, y) }
func injectKey(k uint16, e, d bool) { logf("KEY %02x ext=%v %v", k, e, d) }
func injectText(s string)           { logf("TEXT %s", s) }
func listDisplays() []Display {
	return []Display{{0, 0, 0, 1920, 1080, true}, {1, 1920, 0, 1280, 720, false}}
}

func runForever() {
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt)
	<-c
}

type grabber struct{ n int }

func newGrabber() *grabber { return &grabber{} }
func (g *grabber) Close()  {}
func (g *grabber) Grab(d Display) ([]byte, error) {
	g.n++
	p := make([]byte, d.W*d.H*4)
	for y := 0; y < d.H; y++ {
		for x := 0; x < d.W; x++ {
			i := (y*d.W + x) * 4
			p[i], p[i+1], p[i+2] = byte(200-y/12), byte(90+x/32), byte(40+d.Idx*120)
			if x > 200 && x < 1100 && y > 150 && y < 640 {
				v := byte(250)
				if y%18 > 10 && (x*7/5+y*3)%11 < 5 {
					v = 30
				}
				p[i], p[i+1], p[i+2] = v, v, v
			}
		}
	}
	if os.Getenv("DD_STATIC") == "" {
		bx := 100 + (g.n*9)%(d.W-500)
		for y := d.H - 300; y < d.H-60; y++ {
			for x := bx; x < bx+320; x++ {
				i := (y*d.W + x) * 4
				p[i], p[i+1], p[i+2] = 60, byte(x-bx), 240
			}
		}
	}
	return p, nil
}
