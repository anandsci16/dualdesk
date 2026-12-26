package main

/*
#cgo CFLAGS: -x objective-c -Wno-deprecated-declarations
#cgo LDFLAGS: -framework Cocoa -framework CoreGraphics -framework ApplicationServices

#import <Cocoa/Cocoa.h>
#import <CoreGraphics/CoreGraphics.h>
#include <stdlib.h>
#include <string.h>

// CGSessionCopyCurrentDictionary is stable but not in the public headers.
extern CFDictionaryRef CGSessionCopyCurrentDictionary(void);

// ddGrab captures a rectangle of the desktop (global points, top-left origin)
// into a caller-supplied BGRX buffer of dw*dh pixels. Needs Screen Recording
// permission; without it macOS returns only the wallpaper.
static int ddGrab(double x, double y, double w, double h, void *dst, int dw, int dh) {
	CGRect r = CGRectMake(x, y, w, h);
	CGImageRef img = CGWindowListCreateImage(r, kCGWindowListOptionOnScreenOnly,
		kCGNullWindowID, kCGWindowImageDefault | kCGWindowImageNominalResolution);
	if (!img) return 1;
	CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
	CGContextRef ctx = CGBitmapContextCreate(dst, dw, dh, 8, dw * 4, cs,
		kCGImageAlphaNoneSkipFirst | kCGBitmapByteOrder32Little);
	if (!ctx) { CGColorSpaceRelease(cs); CGImageRelease(img); return 2; }
	CGContextSetInterpolationQuality(ctx, kCGInterpolationNone);
	// CoreGraphics draws bottom-up; flip so our buffer is top-down like Windows.
	CGContextTranslateCTM(ctx, 0, dh);
	CGContextScaleCTM(ctx, 1, -1);
	CGContextDrawImage(ctx, CGRectMake(0, 0, dw, dh), img);
	CGContextRelease(ctx);
	CGColorSpaceRelease(cs);
	CGImageRelease(img);
	return 0;
}

static int ddDisplays(double *bounds, int *primary, int max) {
	uint32_t n = 0;
	CGDirectDisplayID ids[16];
	if (max > 16) max = 16;
	CGGetActiveDisplayList(max, ids, &n);
	for (uint32_t i = 0; i < n; i++) {
		CGRect b = CGDisplayBounds(ids[i]);
		bounds[i*4] = b.origin.x; bounds[i*4+1] = b.origin.y;
		bounds[i*4+2] = b.size.width; bounds[i*4+3] = b.size.height;
		primary[i] = CGDisplayIsMain(ids[i]) ? 1 : 0;
	}
	return (int)n;
}

// Synthetic input needs Accessibility permission, or the events are dropped.
static void ddMouse(int type, int button, double x, double y) {
	CGEventRef e = CGEventCreateMouseEvent(NULL, (CGEventType)type, CGPointMake(x, y), (CGMouseButton)button);
	if (e) { CGEventPost(kCGHIDEventTap, e); CFRelease(e); }
}
static void ddScroll(int vy, int vx) {
	CGEventRef e = CGEventCreateScrollWheelEvent(NULL, kCGScrollEventUnitPixel, 2, vy, vx);
	if (e) { CGEventPost(kCGHIDEventTap, e); CFRelease(e); }
}
static void ddKey(int vk, int down) {
	CGEventRef e = CGEventCreateKeyboardEvent(NULL, (CGKeyCode)vk, down ? true : false);
	if (e) { CGEventPost(kCGHIDEventTap, e); CFRelease(e); }
}
static void ddText(const char *s) {
	CFStringRef str = CFStringCreateWithCString(NULL, s, kCFStringEncodingUTF8);
	if (!str) return;
	CFIndex n = CFStringGetLength(str);
	if (n > 0 && n < 8192) {
		UniChar *buf = (UniChar *)malloc(sizeof(UniChar) * n);
		CFStringGetCharacters(str, CFRangeMake(0, n), buf);
		CGEventRef d = CGEventCreateKeyboardEvent(NULL, 0, true);
		CGEventKeyboardSetUnicodeString(d, n, buf);
		CGEventPost(kCGHIDEventTap, d); CFRelease(d);
		CGEventRef u = CGEventCreateKeyboardEvent(NULL, 0, false);
		CGEventKeyboardSetUnicodeString(u, n, buf);
		CGEventPost(kCGHIDEventTap, u); CFRelease(u);
		free(buf);
	}
	CFRelease(str);
}
static void ddCursor(double *x, double *y) {
	CGEventRef e = CGEventCreate(NULL);
	CGPoint p = CGEventGetLocation(e);
	*x = p.x; *y = p.y;
	CFRelease(e);
}
static int ddLocked(void) {
	CFDictionaryRef d = CGSessionCopyCurrentDictionary();
	if (!d) return 1; // no session dict usually means the login window
	int locked = 0;
	CFBooleanRef v = (CFBooleanRef)CFDictionaryGetValue(d, CFSTR("CGSSessionScreenIsLocked"));
	if (v && CFBooleanGetValue(v)) locked = 1;
	CFRelease(d);
	return locked;
}

// Clipboard via AppKit (text only). Each call is wrapped in its own autorelease
// pool because these run on Go goroutines, which have no pool of their own.
static long ddClipSeq(void) {
	long n = 0;
	@autoreleasepool { n = (long)[[NSPasteboard generalPasteboard] changeCount]; }
	return n;
}
static char *ddClipGet(void) {
	char *out = NULL;
	@autoreleasepool {
		NSString *s = [[NSPasteboard generalPasteboard] stringForType:NSPasteboardTypeString];
		if (s) {
			const char *c = [s UTF8String];
			if (c) out = strdup(c);
		}
	}
	return out;
}
static void ddClipSet(const char *s) {
	@autoreleasepool {
		NSPasteboard *pb = [NSPasteboard generalPasteboard];
		NSString *v = [NSString stringWithUTF8String:s];
		if (v) { [pb clearContents]; [pb setString:v forType:NSPasteboardTypeString]; }
	}
}
*/
import "C"

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"
)

const onWindows = false
const osName = "mac"

func initPlatform() {}

// ---------- screen ----------

type grabber struct {
	buf  []byte
	w, h int
}

func newGrabber() *grabber { return &grabber{} }
func (g *grabber) Close()  { g.buf = nil }

func (g *grabber) Grab(d Display) ([]byte, error) {
	if d.W <= 0 || d.H <= 0 {
		return nil, errors.New("no display")
	}
	if g.w != d.W || g.h != d.H || g.buf == nil {
		g.buf = make([]byte, d.W*d.H*4)
		g.w, g.h = d.W, d.H
	}
	r := C.ddGrab(C.double(d.X), C.double(d.Y), C.double(d.W), C.double(d.H),
		unsafe.Pointer(&g.buf[0]), C.int(d.W), C.int(d.H))
	if r != 0 {
		return nil, errors.New("screen capture failed; grant Screen Recording in System Settings > Privacy")
	}
	return g.buf, nil
}

func listDisplays() []Display {
	const max = 16
	var bounds [max * 4]C.double
	var prim [max]C.int
	n := int(C.ddDisplays(&bounds[0], &prim[0], max))
	out := make([]Display, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, Display{Idx: i,
			X: int(bounds[i*4]), Y: int(bounds[i*4+1]),
			W: int(bounds[i*4+2]), H: int(bounds[i*4+3]), Primary: prim[i] != 0})
	}
	for i := range out {
		if out[i].Primary && i > 0 {
			out[0], out[i] = out[i], out[0]
			break
		}
	}
	for i := range out {
		out[i].Idx = i
	}
	return out
}

func screenBlocked() bool { return C.ddLocked() != 0 }

func cursorInfo() (int, int, string, bool) {
	var x, y C.double
	C.ddCursor(&x, &y)
	return int(x), int(y), "default", true
}

// ---------- input ----------

var (
	lastX, lastY int64
	downBtn      int32 = -1 // our button index currently held, for drag events
)

// macBtn maps our button index (0 left, 1 middle, 2 right, 3+ extra) to the
// CoreGraphics button number and the down/up/drag event types.
func macBtn(b int) (mb, down, up, drag int) {
	switch b {
	case 0:
		return 0, 1, 2, 6 // Left: Down, Up, Dragged
	case 2:
		return 1, 3, 4, 7 // Right
	case 1:
		return 2, 25, 26, 27 // Middle: Other*
	default:
		return b, 25, 26, 27
	}
}

func injectMove(x, y int) {
	atomic.StoreInt64(&lastX, int64(x))
	atomic.StoreInt64(&lastY, int64(y))
	t := 5 // MouseMoved
	if b := int(atomic.LoadInt32(&downBtn)); b >= 0 {
		mb, _, _, drag := macBtn(b)
		C.ddMouse(C.int(drag), C.int(mb), C.double(x), C.double(y))
		return
	}
	C.ddMouse(C.int(t), 0, C.double(x), C.double(y))
}

func injectButton(b int, down bool) {
	if b < 0 || b > 6 {
		return
	}
	mb, dn, up, _ := macBtn(b)
	if down {
		atomic.StoreInt32(&downBtn, int32(b))
	} else {
		atomic.StoreInt32(&downBtn, -1)
	}
	t := up
	if down {
		t = dn
	}
	x := C.double(atomic.LoadInt64(&lastX))
	y := C.double(atomic.LoadInt64(&lastY))
	C.ddMouse(C.int(t), C.int(mb), x, y)
}

func injectWheel(x, y int) { C.ddScroll(C.int(-y), C.int(-x)) }

func injectKey(scan uint16, ext, down bool) {
	k := scan
	if ext {
		k |= 0xE000
	}
	if vk, ok := macVK[k]; ok {
		C.ddKey(C.int(vk), C.int(b2i(down)))
	}
}

func injectText(s string) {
	c := C.CString(s)
	C.ddText(c)
	C.free(unsafe.Pointer(c))
}

// macVK maps the viewer's set-1 scan codes (extended keys OR'd with 0xE000) to
// macOS virtual key codes, so the host's own keyboard layout is applied.
var macVK = map[uint16]uint16{
	0x01: 53, 0x02: 18, 0x03: 19, 0x04: 20, 0x05: 21, 0x06: 23, 0x07: 22, 0x08: 26,
	0x09: 28, 0x0A: 25, 0x0B: 29, 0x0C: 27, 0x0D: 24, 0x0E: 51, 0x0F: 48,
	0x10: 12, 0x11: 13, 0x12: 14, 0x13: 15, 0x14: 17, 0x15: 16, 0x16: 32, 0x17: 34,
	0x18: 31, 0x19: 35, 0x1A: 33, 0x1B: 30, 0x1C: 36, 0x1D: 59,
	0x1E: 0, 0x1F: 1, 0x20: 2, 0x21: 3, 0x22: 5, 0x23: 4, 0x24: 38, 0x25: 40,
	0x26: 37, 0x27: 41, 0x28: 39, 0x29: 50, 0x2A: 56, 0x2B: 42,
	0x2C: 6, 0x2D: 7, 0x2E: 8, 0x2F: 9, 0x30: 11, 0x31: 45, 0x32: 46,
	0x33: 43, 0x34: 47, 0x35: 44, 0x36: 60, 0x37: 67, 0x38: 58, 0x39: 49, 0x3A: 57,
	0x3B: 122, 0x3C: 120, 0x3D: 99, 0x3E: 118, 0x3F: 96, 0x40: 97, 0x41: 98, 0x42: 100,
	0x43: 101, 0x44: 109, 0x45: 71, 0x47: 89, 0x48: 91, 0x49: 92, 0x4A: 78,
	0x4B: 86, 0x4C: 87, 0x4D: 88, 0x4E: 69, 0x4F: 83, 0x50: 84, 0x51: 85, 0x52: 82,
	0x53: 65, 0x56: 10, 0x57: 103, 0x58: 111, 0x5D: 93, 0x73: 94, 0x70: 104,
	// extended keys (0xE000 | set-1 code)
	0xE01C: 76, 0xE01D: 62, 0xE035: 75, 0xE038: 61,
	0xE047: 115, 0xE048: 126, 0xE049: 116, 0xE04B: 123, 0xE04D: 124, 0xE04F: 119,
	0xE050: 125, 0xE051: 121, 0xE052: 114, 0xE053: 117, 0xE05B: 55, 0xE05C: 54,
	0xE020: 74, 0xE02E: 73, 0xE030: 72,
}

// ---------- keep awake ----------

var (
	cafMu sync.Mutex
	caf   *exec.Cmd
)

func keepAwake(on bool) {
	cafMu.Lock()
	defer cafMu.Unlock()
	if on {
		if caf == nil {
			caf = exec.Command("/usr/bin/caffeinate", "-d")
			if caf.Start() != nil {
				caf = nil
			} else {
				go caf.Wait()
			}
		}
	} else if caf != nil {
		caf.Process.Kill()
		caf = nil
	}
}

// ---------- clipboard ----------

func clipSeq() uint32 { return uint32(C.ddClipSeq()) }
func clipGet() (string, bool) {
	c := C.ddClipGet()
	if c == nil {
		return "", false
	}
	s := C.GoString(c)
	C.free(unsafe.Pointer(c))
	return s, true
}
func clipSet(s string) {
	c := C.CString(strings.ReplaceAll(s, "\x00", ""))
	C.ddClipSet(c)
	C.free(unsafe.Pointer(c))
}

// ---------- dialogs and shell helpers ----------

func osa(script string) (string, bool) {
	out, err := exec.Command("/usr/bin/osascript", "-e", script).Output()
	return strings.TrimSpace(string(out)), err == nil
}

func notify(title, msg string) {} // kept quiet, like the Windows build

func alert(s string) {
	osa(`display alert "DualDesk" message ` + quote(s))
}

func askUser(s string) bool {
	// Both buttons exit 0; only "Yes" yields "button returned:Yes".
	out, ok := osa(`display dialog ` + quote(s) + ` with title "DualDesk: allow connection?" buttons {"No","Yes"} default button "No" with icon caution giving up after 60`)
	return ok && strings.Contains(out, "button returned:Yes")
}

func pickFiles() []string {
	out, ok := osa(`set fs to choose file with prompt "Choose files to send to the other computer" with multiple selections allowed
set t to ""
repeat with f in fs
set t to t & POSIX path of f & linefeed
end repeat
return t`)
	if !ok {
		return nil
	}
	var files []string
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			files = append(files, l)
		}
	}
	return files
}

func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// ---------- opening the window ----------

func browserApp() (string, bool) {
	for _, p := range []string{
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
		"/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
		"/Applications/Chromium.app/Contents/MacOS/Chromium",
	} {
		if _, err := os.Stat(p); err == nil {
			return p, true
		}
	}
	return "", false
}

func openUI(u string) {
	if exe, ok := browserApp(); ok {
		c := exec.Command(exe, "--app="+u, "--window-size=1060,760")
		if c.Start() == nil {
			go c.Wait()
			return
		}
	}
	exec.Command("/usr/bin/open", u).Start()
}

func openFolder(p string) { exec.Command("/usr/bin/open", p).Start() }

// ---------- no firewall / admin step on mac ----------

func isAdmin() bool       { return false }
func setupFirewall() bool { return true }
func elevateFirewall()    {}
func firewallOK() bool    { return true }

// ---------- start at login (per-user LaunchAgent, no admin) ----------

func plistPath() string {
	h, _ := os.UserHomeDir()
	return filepath.Join(h, "Library", "LaunchAgents", "com.dualdesk.app.plist")
}

func autostart() bool {
	_, err := os.Stat(plistPath())
	return err == nil
}

func setAutostart(on bool) error {
	p := plistPath()
	if !on {
		exec.Command("/bin/launchctl", "unload", p).Run()
		os.Remove(p)
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return errors.New("could not find the app location")
	}
	xml := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>com.dualdesk.app</string>
<key>ProgramArguments</key><array><string>` + xmlEsc(exe) + `</string><string>--background</string></array>
<key>RunAtLoad</key><true/>
<key>ProcessType</key><string>Interactive</string>
</dict></plist>`
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(p, []byte(xml), 0o644); err != nil {
		return err
	}
	exec.Command("/bin/launchctl", "unload", p).Run()
	exec.Command("/bin/launchctl", "load", p).Run()
	return nil
}

func xmlEsc(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// ---------- background ----------

func runForever() {
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt)
	<-c
}
