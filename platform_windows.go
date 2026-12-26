package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

const onWindows = true
const osName = "windows"

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")
	advapi32 = syscall.NewLazyDLL("advapi32.dll")
	comdlg32 = syscall.NewLazyDLL("comdlg32.dll")
	ole32    = syscall.NewLazyDLL("ole32.dll")

	pSetDpiCtx        = user32.NewProc("SetProcessDpiAwarenessContext")
	pSetDpiAware      = user32.NewProc("SetProcessDPIAware")
	pEnumMonitors     = user32.NewProc("EnumDisplayMonitors")
	pGetMonitorInfo   = user32.NewProc("GetMonitorInfoW")
	pGetSystemMetrics = user32.NewProc("GetSystemMetrics")
	pGetDC            = user32.NewProc("GetDC")
	pReleaseDC        = user32.NewProc("ReleaseDC")
	pSendInput        = user32.NewProc("SendInput")
	pGetCursorInfo    = user32.NewProc("GetCursorInfo")
	pLoadCursor       = user32.NewProc("LoadCursorW")
	pLoadIcon         = user32.NewProc("LoadIconW")
	pOpenInputDesktop = user32.NewProc("OpenInputDesktop")
	pCloseDesktop     = user32.NewProc("CloseDesktop")
	pGetUserObjInfo   = user32.NewProc("GetUserObjectInformationW")
	pOpenClipboard    = user32.NewProc("OpenClipboard")
	pCloseClipboard   = user32.NewProc("CloseClipboard")
	pEmptyClipboard   = user32.NewProc("EmptyClipboard")
	pGetClipboardData = user32.NewProc("GetClipboardData")
	pSetClipboardData = user32.NewProc("SetClipboardData")
	pClipSeq          = user32.NewProc("GetClipboardSequenceNumber")
	pClipHas          = user32.NewProc("IsClipboardFormatAvailable")
	pRegClipFormat    = user32.NewProc("RegisterClipboardFormatW")
	pMessageBox       = user32.NewProc("MessageBoxW")
	pRegisterClass    = user32.NewProc("RegisterClassExW")
	pCreateWindow     = user32.NewProc("CreateWindowExW")
	pDestroyWindow    = user32.NewProc("DestroyWindow")
	pDefWindowProc    = user32.NewProc("DefWindowProcW")
	pGetMessage       = user32.NewProc("GetMessageW")
	pTranslateMessage = user32.NewProc("TranslateMessage")
	pDispatchMessage  = user32.NewProc("DispatchMessageW")
	pPostQuit         = user32.NewProc("PostQuitMessage")
	pRegWindowMessage = user32.NewProc("RegisterWindowMessageW")
	pMsgFilter        = user32.NewProc("ChangeWindowMessageFilterEx")
	pCreatePopupMenu  = user32.NewProc("CreatePopupMenu")
	pDestroyMenu      = user32.NewProc("DestroyMenu")
	pAppendMenu       = user32.NewProc("AppendMenuW")
	pTrackPopupMenu   = user32.NewProc("TrackPopupMenu")
	pSetForeground    = user32.NewProc("SetForegroundWindow")
	pGetCursorPos     = user32.NewProc("GetCursorPos")
	pGetShellWindow   = user32.NewProc("GetShellWindow")
	pWindowPid        = user32.NewProc("GetWindowThreadProcessId")

	pCreateCompatDC = gdi32.NewProc("CreateCompatibleDC")
	pDeleteDC       = gdi32.NewProc("DeleteDC")
	pCreateDIB      = gdi32.NewProc("CreateDIBSection")
	pSelectObject   = gdi32.NewProc("SelectObject")
	pDeleteObject   = gdi32.NewProc("DeleteObject")
	pBitBlt         = gdi32.NewProc("BitBlt")
	pGdiFlush       = gdi32.NewProc("GdiFlush")

	pGlobalAlloc  = kernel32.NewProc("GlobalAlloc")
	pGlobalFree   = kernel32.NewProc("GlobalFree")
	pGlobalLock   = kernel32.NewProc("GlobalLock")
	pGlobalUnlock = kernel32.NewProc("GlobalUnlock")
	pGlobalSize   = kernel32.NewProc("GlobalSize")
	pExecState    = kernel32.NewProc("SetThreadExecutionState")
	pModuleHandle = kernel32.NewProc("GetModuleHandleW")

	pNotifyIcon    = shell32.NewProc("Shell_NotifyIconW")
	pShellExecute  = shell32.NewProc("ShellExecuteW")
	pShellExecEx   = shell32.NewProc("ShellExecuteExW")
	pDupTokenEx    = advapi32.NewProc("DuplicateTokenEx")
	pCreateProcTok = advapi32.NewProc("CreateProcessWithTokenW")
	pGetOpenFile   = comdlg32.NewProc("GetOpenFileNameW")
	pCoInit        = ole32.NewProc("CoInitializeEx")
	pCoUninit      = ole32.NewProc("CoUninitialize")
)

type wPoint struct{ X, Y int32 }
type wRect struct{ L, T, R, B int32 }

// at turns an address owned by Windows into a pointer.
func at(p uintptr) unsafe.Pointer { return *(*unsafe.Pointer)(unsafe.Pointer(&p)) }
func u16(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(strings.ReplaceAll(s, "\x00", ""))
	return p
}

func initPlatform() {
	if pSetDpiCtx.Find() == nil {
		if r, _, _ := pSetDpiCtx.Call(^uintptr(3)); r != 0 { // PER_MONITOR_AWARE_V2 = -4
			return
		}
	}
	pSetDpiAware.Call()
}

// ---------- screen ----------

type monitorInfo struct {
	Size      uint32
	Mon, Work wRect
	Flags     uint32
}

var (
	monMu   sync.Mutex
	monList []Display
	monCB   = syscall.NewCallback(func(h, dc, r, l uintptr) uintptr {
		mi := monitorInfo{Size: uint32(unsafe.Sizeof(monitorInfo{}))}
		if ok, _, _ := pGetMonitorInfo.Call(h, uintptr(unsafe.Pointer(&mi))); ok != 0 {
			m := mi.Mon
			monList = append(monList, Display{0, int(m.L), int(m.T), int(m.R - m.L), int(m.B - m.T), mi.Flags&1 != 0})
		}
		return 1
	})
)

func listDisplays() []Display {
	monMu.Lock()
	defer monMu.Unlock()
	monList = nil
	pEnumMonitors.Call(0, 0, monCB, 0)
	out := append([]Display(nil), monList...)
	for i := range out { // main screen first
		if out[i].Primary && i > 0 {
			out[0], out[i] = out[i], out[0]
		}
	}
	for i := range out {
		out[i].Idx = i
	}
	return out
}

type bitmapInfo struct {
	Size         uint32
	W, H         int32
	Planes, Bits uint16
	Compression  uint32
	SizeImage    uint32
	XPPM, YPPM   int32
	Used, Import uint32
	Colors       [4]uint32
}

type grabber struct {
	dc, bmp, old uintptr
	bits         uintptr
	w, h         int
}

func newGrabber() *grabber { return &grabber{} }

func (g *grabber) Close() {
	if g.dc != 0 {
		pSelectObject.Call(g.dc, g.old)
		pDeleteObject.Call(g.bmp)
		pDeleteDC.Call(g.dc)
	}
	*g = grabber{}
}

func (g *grabber) Grab(d Display) ([]byte, error) {
	scr, _, _ := pGetDC.Call(0)
	if scr == 0 {
		return nil, errors.New("no screen")
	}
	defer pReleaseDC.Call(0, scr)
	if g.dc == 0 || g.w != d.W || g.h != d.H {
		g.Close()
		dc, _, _ := pCreateCompatDC.Call(scr)
		if dc == 0 {
			return nil, errors.New("no memory DC")
		}
		bi := bitmapInfo{Size: 40, W: int32(d.W), H: int32(-d.H), Planes: 1, Bits: 32}
		var bits uintptr
		bmp, _, _ := pCreateDIB.Call(scr, uintptr(unsafe.Pointer(&bi)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
		if bmp == 0 || bits == 0 {
			pDeleteDC.Call(dc)
			return nil, errors.New("no bitmap")
		}
		old, _, _ := pSelectObject.Call(dc, bmp)
		*g = grabber{dc, bmp, old, bits, d.W, d.H}
	}
	const srcCopy = 0x00CC0020
	r, _, _ := pBitBlt.Call(g.dc, 0, 0, uintptr(d.W), uintptr(d.H), scr, uintptr(d.X), uintptr(d.Y), srcCopy)
	if r == 0 {
		return nil, errors.New("screen not readable")
	}
	pGdiFlush.Call()
	return unsafe.Slice((*byte)(at(g.bits)), d.W*d.H*4), nil
}

func keepAwake(on bool) {
	f := uintptr(0x80000000) // ES_CONTINUOUS
	if on {
		f |= 1 | 2 // system + display required
	}
	pExecState.Call(f)
}

// screenBlocked is true at the lock screen and on admin (UAC) prompts, which
// Windows draws on a separate protected desktop.
func screenBlocked() bool {
	h, _, _ := pOpenInputDesktop.Call(0, 0, 1)
	if h == 0 {
		return true
	}
	defer pCloseDesktop.Call(h)
	var name [64]uint16
	var need uint32
	r, _, _ := pGetUserObjInfo.Call(h, 2, uintptr(unsafe.Pointer(&name[0])), unsafe.Sizeof(name), uintptr(unsafe.Pointer(&need)))
	return r != 0 && !strings.EqualFold(syscall.UTF16ToString(name[:]), "Default")
}

type cursorInfoT struct {
	Size, Flags uint32
	Cursor      uintptr
	Pos         wPoint
}

var cursorNames = sync.OnceValue(func() map[uintptr]string {
	m := map[uintptr]string{}
	for id, n := range map[uintptr]string{32512: "default", 32513: "text", 32514: "wait", 32515: "crosshair", 32516: "n-resize",
		32642: "nwse-resize", 32643: "nesw-resize", 32644: "ew-resize", 32645: "ns-resize", 32646: "move", 32648: "not-allowed",
		32649: "pointer", 32650: "progress", 32651: "help"} {
		if h, _, _ := pLoadCursor.Call(0, id); h != 0 {
			m[h] = n
		}
	}
	return m
})

func cursorInfo() (int, int, string, bool) {
	c := cursorInfoT{Size: uint32(unsafe.Sizeof(cursorInfoT{}))}
	if r, _, _ := pGetCursorInfo.Call(uintptr(unsafe.Pointer(&c))); r == 0 {
		return 0, 0, "", false
	}
	n := cursorNames()[c.Cursor]
	if n == "" {
		n = "default"
	}
	return int(c.Pos.X), int(c.Pos.Y), n, true
}

// ---------- input ----------

type mouseInput struct {
	Type   uint32
	_      uint32
	Dx, Dy int32
	Data   uint32
	Flags  uint32
	Time   uint32
	_      uint32
	Extra  uintptr
}
type keyInput struct {
	Type     uint32
	_        uint32
	Vk, Scan uint16
	Flags    uint32
	Time     uint32
	_        uint32
	Extra    uintptr
	_        [8]byte
}

// Compile-time checks that these match the 64-bit Windows layouts.
var _ [40 - unsafe.Sizeof(mouseInput{})]byte
var _ [unsafe.Sizeof(mouseInput{}) - 40]byte
var _ [40 - unsafe.Sizeof(keyInput{})]byte
var _ [unsafe.Sizeof(keyInput{}) - 40]byte
var _ [40 - unsafe.Sizeof(monitorInfo{})]byte
var _ [unsafe.Sizeof(monitorInfo{}) - 40]byte
var _ [24 - unsafe.Sizeof(cursorInfoT{})]byte
var _ [unsafe.Sizeof(cursorInfoT{}) - 24]byte
var _ [976 - unsafe.Sizeof(notifyIcon{})]byte
var _ [unsafe.Sizeof(notifyIcon{}) - 976]byte
var _ [80 - unsafe.Sizeof(wndClass{})]byte
var _ [unsafe.Sizeof(wndClass{}) - 80]byte
var _ [48 - unsafe.Sizeof(wMsg{})]byte
var _ [unsafe.Sizeof(wMsg{}) - 48]byte
var _ [152 - unsafe.Sizeof(openFileName{})]byte
var _ [unsafe.Sizeof(openFileName{}) - 152]byte
var _ [112 - unsafe.Sizeof(shellExecInfo{})]byte
var _ [unsafe.Sizeof(shellExecInfo{}) - 112]byte

func sendMouse(m mouseInput) { pSendInput.Call(1, uintptr(unsafe.Pointer(&m)), 40) }
func sendKeys(k []keyInput) {
	if len(k) > 0 {
		pSendInput.Call(uintptr(len(k)), uintptr(unsafe.Pointer(&k[0])), 40)
	}
}
func metric(i uintptr) int { r, _, _ := pGetSystemMetrics.Call(i); return int(int32(r)) }

func injectMove(x, y int) {
	vx, vy, vw, vh := metric(76), metric(77), metric(78), metric(79)
	if vw <= 0 || vh <= 0 {
		return
	}
	n := func(p, size int) int32 { return int32((p*65536 + size - 1) / size) }
	sendMouse(mouseInput{Dx: n(x-vx, vw), Dy: n(y-vy, vh), Flags: 0x0001 | 0x8000 | 0x4000}) // move, absolute, all screens
}

func injectButton(b int, down bool) {
	if metric(23) != 0 && b != 1 { // left-handed mouse setting swaps injected buttons too
		if b == 0 {
			b = 2
		} else if b == 2 {
			b = 0
		}
	}
	f := [][2]uint32{{2, 4}, {0x20, 0x40}, {8, 0x10}, {0x80, 0x100}, {0x80, 0x100}}[b]
	m := mouseInput{Flags: f[1]}
	if down {
		m.Flags = f[0]
	}
	if b >= 3 {
		m.Data = uint32(b - 2)
	}
	sendMouse(m)
}

func injectWheel(x, y int) {
	if y != 0 {
		sendMouse(mouseInput{Data: uint32(int32(-y)), Flags: 0x800})
	}
	if x != 0 {
		sendMouse(mouseInput{Data: uint32(int32(x)), Flags: 0x1000})
	}
}

func injectKey(scan uint16, ext, down bool) {
	k := keyInput{Type: 1, Scan: scan, Flags: 8} // KEYEVENTF_SCANCODE
	if ext {
		k.Flags |= 1
	}
	if scan == 0x7e { // Pause has no plain scan code
		k = keyInput{Type: 1, Vk: 0x13}
	}
	if !down {
		k.Flags |= 2
	}
	sendKeys([]keyInput{k})
}

func injectText(s string) {
	var ks []keyInput
	for _, u := range utf16.Encode([]rune(strings.ReplaceAll(s, "\r\n", "\n"))) {
		if u == '\n' {
			ks = append(ks, keyInput{Type: 1, Vk: 0x0D}, keyInput{Type: 1, Vk: 0x0D, Flags: 2})
			continue
		}
		ks = append(ks, keyInput{Type: 1, Scan: u, Flags: 4}, keyInput{Type: 1, Scan: u, Flags: 4 | 2})
	}
	sendKeys(ks)
}

// ---------- clipboard ----------

func clipSeq() uint32 { r, _, _ := pClipSeq.Call(); return uint32(r) }

var clipPrivate = sync.OnceValue(func() uintptr {
	r, _, _ := pRegClipFormat.Call(uintptr(unsafe.Pointer(u16("ExcludeClipboardContentFromMonitorProcessing"))))
	return r
})

func openClip() bool {
	for range 10 {
		if r, _, _ := pOpenClipboard.Call(0); r != 0 {
			return true
		}
		time.Sleep(15 * time.Millisecond)
	}
	return false
}

func clipGet() (string, bool) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if r, _, _ := pClipHas.Call(clipPrivate()); r != 0 { // password managers mark secrets with this
		return "", false
	}
	if !openClip() {
		return "", false
	}
	defer pCloseClipboard.Call()
	h, _, _ := pGetClipboardData.Call(13)
	if h == 0 {
		return "", false
	}
	p, _, _ := pGlobalLock.Call(h)
	if p == 0 {
		return "", false
	}
	defer pGlobalUnlock.Call(h)
	n, _, _ := pGlobalSize.Call(h)
	if n < 2 || n > 4<<20 {
		return "", false
	}
	return syscall.UTF16ToString(unsafe.Slice((*uint16)(at(p)), n/2)), true
}

func clipSet(s string) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	u, err := syscall.UTF16FromString(strings.ReplaceAll(s, "\x00", ""))
	if err != nil || !openClip() {
		return
	}
	defer pCloseClipboard.Call()
	h, _, _ := pGlobalAlloc.Call(2, uintptr(len(u)*2))
	if h == 0 {
		return
	}
	p, _, _ := pGlobalLock.Call(h)
	if p == 0 {
		pGlobalFree.Call(h)
		return
	}
	copy(unsafe.Slice((*uint16)(at(p)), len(u)), u)
	pGlobalUnlock.Call(h)
	pEmptyClipboard.Call()
	if r, _, _ := pSetClipboardData.Call(13, h); r == 0 {
		pGlobalFree.Call(h)
	}
}

// ---------- dialogs ----------

func alert(s string) {
	pMessageBox.Call(0, uintptr(unsafe.Pointer(u16(s))), uintptr(unsafe.Pointer(u16(appName))), 0x10|0x10000)
}

func askUser(s string) bool {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// Yes/No, question icon, "No" is the default button, always on top.
	r, _, _ := pMessageBox.Call(0, uintptr(unsafe.Pointer(u16(s))), uintptr(unsafe.Pointer(u16(appName+": allow connection?"))), 0x4|0x20|0x100|0x1000|0x10000|0x40000)
	return r == 6
}

type openFileName struct {
	Size                 uint32
	Owner, Inst          uintptr
	Filter, CustomFilter *uint16
	MaxCust, FilterIdx   uint32
	File                 *uint16
	MaxFile              uint32
	FileTitle            *uint16
	MaxFileTitle         uint32
	InitialDir, Title    *uint16
	Flags                uint32
	FileOff, ExtOff      uint16
	DefExt               *uint16
	CustData, Hook       uintptr
	Template             *uint16
	Reserved             uintptr
	Reserved2, FlagsEx   uint32
}

var pickBusy sync.Mutex

// pickFiles opens the normal Windows file chooser on this PC; the viewer drives it remotely.
func pickFiles() []string {
	if !pickBusy.TryLock() {
		return nil
	}
	defer pickBusy.Unlock()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	pCoInit.Call(0, 2)
	defer pCoUninit.Call()
	owner, _, _ := pCreateWindow.Call(0x8|0x80, uintptr(unsafe.Pointer(u16("STATIC"))), uintptr(unsafe.Pointer(u16(appName))), 0x80000000|0x10000000, 200, 200, 1, 1, 0, 0, 0, 0)
	defer pDestroyWindow.Call(owner)
	pSetForeground.Call(owner)
	buf := make([]uint16, 32768)
	o := openFileName{Owner: owner, File: &buf[0], MaxFile: uint32(len(buf)), Title: u16("Choose files to send to the other PC"),
		Flags: 0x80000 | 0x200 | 0x1000 | 0x800 | 0x8 | 0x4} // explorer, multi-select, must exist
	o.Size = uint32(unsafe.Sizeof(o))
	r, _, _ := pGetOpenFile.Call(uintptr(unsafe.Pointer(&o)))
	runtime.KeepAlive(buf)
	if r == 0 {
		return nil
	}
	var parts []string
	for i := 0; i < len(buf) && buf[i] != 0; {
		s := syscall.UTF16ToString(buf[i:])
		parts = append(parts, s)
		i += len(utf16.Encode([]rune(s))) + 1
	}
	if len(parts) < 2 {
		return parts
	}
	var out []string
	for _, f := range parts[1:] {
		out = append(out, filepath.Join(parts[0], f))
	}
	return out
}

// ---------- opening the window ----------

func hidden(name string, a ...string) *exec.Cmd {
	c := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", name), a...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	return c
}

func browserPath() string {
	for _, rel := range []string{`Microsoft\Edge\Application\msedge.exe`, `Google\Chrome\Application\chrome.exe`, `BraveSoftware\Brave-Browser\Application\brave.exe`} {
		for _, e := range []string{"ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"} {
			if d := os.Getenv(e); d != "" {
				p := filepath.Join(d, rel)
				if _, err := os.Stat(p); err == nil {
					return p
				}
			}
		}
	}
	return ""
}

func openUI(u string) {
	if exe := browserPath(); exe != "" {
		args := `"` + exe + `" --app="` + u + `" --window-size=1060,760`
		if isAdmin() && startAsDesktopUser(exe, args) == nil {
			return
		}
		c := exec.Command(exe)
		c.SysProcAttr = &syscall.SysProcAttr{CmdLine: args}
		if c.Start() == nil {
			go c.Wait()
			return
		}
	}
	pShellExecute.Call(0, uintptr(unsafe.Pointer(u16("open"))), uintptr(unsafe.Pointer(u16(u))), 0, 0, 1)
}

func openFolder(p string) {
	pShellExecute.Call(0, uintptr(unsafe.Pointer(u16("open"))), uintptr(unsafe.Pointer(u16(p))), 0, 0, 1)
}

// startAsDesktopUser launches the browser with the normal desktop rights
// instead of passing on this app's admin rights.
func startAsDesktopUser(exe, cmd string) error {
	w, _, _ := pGetShellWindow.Call()
	var pid uint32
	pWindowPid.Call(w, uintptr(unsafe.Pointer(&pid)))
	if w == 0 || pid == 0 {
		return errors.New("no desktop")
	}
	ph, err := syscall.OpenProcess(0x1000, false, pid)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(ph)
	var tok syscall.Token
	if err := syscall.OpenProcessToken(ph, 0x2, &tok); err != nil {
		return err
	}
	defer tok.Close()
	var dup syscall.Token
	r, _, e := pDupTokenEx.Call(uintptr(tok), 0x18B, 0, 2, 1, uintptr(unsafe.Pointer(&dup)))
	if r == 0 {
		return e
	}
	defer dup.Close()
	si := syscall.StartupInfo{}
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi syscall.ProcessInformation
	r, _, e = pCreateProcTok.Call(uintptr(dup), 0, uintptr(unsafe.Pointer(u16(exe))), uintptr(unsafe.Pointer(u16(cmd))), 0, 0, 0, uintptr(unsafe.Pointer(&si)), uintptr(unsafe.Pointer(&pi)))
	if r == 0 {
		return e
	}
	syscall.CloseHandle(pi.Thread)
	syscall.CloseHandle(pi.Process)
	return nil
}

// ---------- admin rights, firewall, autostart ----------

var isAdmin = sync.OnceValue(func() bool {
	t, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return false
	}
	defer t.Close()
	var on, n uint32
	return syscall.GetTokenInformation(t, 20, (*byte)(unsafe.Pointer(&on)), 4, &n) == nil && on != 0
})

func exePath() string {
	p, err := os.Executable()
	if err != nil {
		return os.Args[0]
	}
	return p
}

func fwMarker() string { return filepath.Join(dataDir(), "firewall.txt") }

// setupFirewall allows this one program in, on every network profile (home, work
// and "public" Wi-Fi), but only from private addresses, never the internet.
func setupFirewall() bool {
	exe := exePath()
	const from = "remoteip=LocalSubnet,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,100.64.0.0/10"
	hidden("netsh.exe", "advfirewall", "firewall", "delete", "rule", "name=all", "program="+exe).Run()
	hidden("netsh.exe", "advfirewall", "firewall", "delete", "rule", "name="+appName).Run()
	ok := true
	for _, p := range []string{"TCP", "UDP"} {
		if hidden("netsh.exe", "advfirewall", "firewall", "add", "rule", "name="+appName, "dir=in", "action=allow",
			"program="+exe, "enable=yes", "profile=any", "protocol="+p, from).Run() != nil {
			ok = false
		}
	}
	return ok
}

func firewallOK() bool {
	if isAdmin() && setupFirewall() {
		os.WriteFile(fwMarker(), []byte(exePath()), 0o600)
	}
	b, _ := os.ReadFile(fwMarker())
	return strings.EqualFold(string(b), exePath())
}

type shellExecInfo struct {
	Size, Mask              uint32
	Hwnd                    uintptr
	Verb, File, Params, Dir *uint16
	Show                    int32
	Inst, IDList            uintptr
	Class                   *uint16
	Key                     uintptr
	HotKey                  uint32
	Icon, Process           uintptr
}

func elevateFirewall() {
	if isAdmin() {
		return
	}
	si := shellExecInfo{Mask: 0x40, Verb: u16("runas"), File: u16(exePath()), Params: u16("--firewall")}
	si.Size = uint32(unsafe.Sizeof(si))
	if r, _, _ := pShellExecEx.Call(uintptr(unsafe.Pointer(&si))); r != 0 && si.Process != 0 {
		syscall.WaitForSingleObject(syscall.Handle(si.Process), 30000)
		var code uint32
		if syscall.GetExitCodeProcess(syscall.Handle(si.Process), &code) == nil && code == 0 {
			os.WriteFile(fwMarker(), []byte(exePath()), 0o600)
		}
		syscall.CloseHandle(syscall.Handle(si.Process))
	}
}

var (
	autoMu    sync.Mutex
	autoKnown bool
	autoOn    bool
)

func autostart() bool {
	autoMu.Lock()
	defer autoMu.Unlock()
	if !autoKnown {
		autoKnown = true
		autoOn = hidden("reg.exe", "query", runKey, "/v", appName).Run() == nil
	}
	return autoOn
}

const runKey = `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`

// setAutostart uses the per-user startup list, which needs no admin rights.
func setAutostart(on bool) error {
	autoMu.Lock()
	defer autoMu.Unlock()
	a := []string{"delete", runKey, "/v", appName, "/f"}
	if on {
		a = []string{"add", runKey, "/v", appName, "/t", "REG_SZ", "/d", `"` + exePath() + `" --background`, "/f"}
	}
	if hidden("reg.exe", a...).Run() != nil {
		return errors.New("Windows did not allow that change.")
	}
	autoOn, autoKnown = on, true
	return nil
}

// ---------- tray icon ----------

type wndClass struct {
	Size, Style        uint32
	Proc               uintptr
	ClsExtra, WndExtra int32
	Inst, Icon, Cursor uintptr
	Bg                 uintptr
	Menu, Class        *uint16
	IconSm             uintptr
}
type wMsg struct {
	Hwnd    uintptr
	Message uint32
	W, L    uintptr
	Time    uint32
	Pt      wPoint
	Priv    uint32
}
type notifyIcon struct {
	Size       uint32
	Hwnd       uintptr
	ID, Flags  uint32
	Callback   uint32
	Icon       uintptr
	Tip        [128]uint16
	State      uint32
	StateMask  uint32
	Info       [256]uint16
	Version    uint32
	InfoTitle  [64]uint16
	InfoFlags  uint32
	Guid       [16]byte
	BalloonIco uintptr
}

var (
	trayMu sync.Mutex
	tray   notifyIcon
)

func setU16(dst []uint16, s string) {
	clear(dst)
	copy(dst[:len(dst)-1], utf16.Encode([]rune(s)))
}

// notify is intentionally a no-op: DualDesk runs with no tray icon, so there is
// no place to show a balloon. The viewer still sees in-app messages.
func notify(title, msg string) {}

// runForever keeps the app hosting in the background after the window is closed.
// There is no tray icon and no window of its own; the process is ended from
// Task Manager (End task) and reopened by running DualDesk again.
func runForever() {
	_ = tray // keep the tray struct referenced for the size checks above
	select {}
}
