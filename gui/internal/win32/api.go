package win32

import (
	"fmt"
	"runtime"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	user32   = syscall.NewLazyDLL("user32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")
	comctl32 = syscall.NewLazyDLL("comctl32.dll")
	comdlg32 = syscall.NewLazyDLL("comdlg32.dll")

	procGetModuleHandleW        = kernel32.NewProc("GetModuleHandleW")
	procGetUserDefaultUILang    = kernel32.NewProc("GetUserDefaultUILanguage")
	procGlobalAlloc             = kernel32.NewProc("GlobalAlloc")
	procGlobalFree              = kernel32.NewProc("GlobalFree")
	procGlobalLock              = kernel32.NewProc("GlobalLock")
	procGlobalUnlock            = kernel32.NewProc("GlobalUnlock")
	procRtlMoveMemory           = kernel32.NewProc("RtlMoveMemory")

	procRegisterClassExW        = user32.NewProc("RegisterClassExW")
	procCreateWindowExW         = user32.NewProc("CreateWindowExW")
	procDefWindowProcW          = user32.NewProc("DefWindowProcW")
	procCallWindowProcW         = user32.NewProc("CallWindowProcW")
	procDestroyWindow           = user32.NewProc("DestroyWindow")
	procShowWindow              = user32.NewProc("ShowWindow")
	procUpdateWindow            = user32.NewProc("UpdateWindow")
	procGetMessageW             = user32.NewProc("GetMessageW")
	procTranslateMessage        = user32.NewProc("TranslateMessage")
	procDispatchMessageW        = user32.NewProc("DispatchMessageW")
	procIsDialogMessageW        = user32.NewProc("IsDialogMessageW")
	procPostQuitMessage         = user32.NewProc("PostQuitMessage")
	procPostMessageW            = user32.NewProc("PostMessageW")
	procSendMessageW            = user32.NewProc("SendMessageW")
	procSetWindowTextW          = user32.NewProc("SetWindowTextW")
	procGetWindowTextLengthW    = user32.NewProc("GetWindowTextLengthW")
	procGetWindowTextW          = user32.NewProc("GetWindowTextW")
	procGetClientRect           = user32.NewProc("GetClientRect")
	procMoveWindow              = user32.NewProc("MoveWindow")
	procEnableWindow            = user32.NewProc("EnableWindow")
	procLoadCursorW             = user32.NewProc("LoadCursorW")
	procBeginPaint              = user32.NewProc("BeginPaint")
	procEndPaint                = user32.NewProc("EndPaint")
	procFillRect                = user32.NewProc("FillRect")
	procInvalidateRect          = user32.NewProc("InvalidateRect")
	procSystemParametersInfoW   = user32.NewProc("SystemParametersInfoW")
	procOpenClipboard           = user32.NewProc("OpenClipboard")
	procCloseClipboard          = user32.NewProc("CloseClipboard")
	procEmptyClipboard          = user32.NewProc("EmptyClipboard")
	procSetClipboardData        = user32.NewProc("SetClipboardData")
	procGetKeyState             = user32.NewProc("GetKeyState")
	procMessageBeep             = user32.NewProc("MessageBeep")
	procSetWindowLongPtrW       = user32.NewProc("SetWindowLongPtrW")

	procCreateFontIndirectW     = gdi32.NewProc("CreateFontIndirectW")
	procCreateFontW             = gdi32.NewProc("CreateFontW")
	procGetStockObject          = gdi32.NewProc("GetStockObject")
	procDeleteObject            = gdi32.NewProc("DeleteObject")

	procInitCommonControlsEx    = comctl32.NewProc("InitCommonControlsEx")
	procDllGetVersion           = comctl32.NewProc("DllGetVersion")

	procGetSaveFileNameW        = comdlg32.NewProc("GetSaveFileNameW")
)

// Win32 constants.
const (
	// Window styles.
	WS_OVERLAPPEDWINDOW = 0x00CF0000
	WS_CHILD            = 0x40000000
	WS_VISIBLE          = 0x10000000
	WS_TABSTOP          = 0x00010000
	WS_GROUP            = 0x00020000
	WS_VSCROLL          = 0x00200000
	WS_HSCROLL          = 0x00100000
	WS_CLIPCHILDREN     = 0x02000000
	WS_EX_CLIENTEDGE    = 0x00000200
	WS_EX_CONTROLPARENT = 0x00010000

	// Class styles.
	CS_HREDRAW = 0x0002
	CS_VREDRAW = 0x0001

	// Button styles & messages.
	BS_PUSHBUTTON      = 0x0000
	BS_DEFPUSHBUTTON   = 0x0001
	BS_AUTORADIOBUTTON = 0x0009
	BM_GETCHECK        = 0x00F0
	BM_SETCHECK        = 0x00F1
	BST_UNCHECKED      = 0
	BST_CHECKED        = 1
	BN_CLICKED         = 0

	// Static styles.
	SS_LEFT        = 0x0000
	SS_CENTERIMAGE = 0x0200

	// Edit styles & messages.
	ES_MULTILINE   = 0x0004
	ES_AUTOVSCROLL = 0x0040
	ES_AUTOHSCROLL = 0x0080
	ES_READONLY    = 0x0800
	ES_NUMBER      = 0x2000
	EM_SETSEL      = 0x00B1

	// ComboBox styles & messages.
	CBS_DROPDOWN     = 0x0002
	CBS_DROPDOWNLIST = 0x0003
	CBS_AUTOHSCROLL  = 0x0040
	CB_ADDSTRING     = 0x0143
	CB_RESETCONTENT  = 0x014B
	CB_GETCURSEL     = 0x0147
	CB_SETCURSEL     = 0x014E
	CBN_SELCHANGE    = 1
	CBN_EDITCHANGE   = 5

	// Window messages.
	WM_CREATE         = 0x0001
	WM_DESTROY        = 0x0002
	WM_SIZE           = 0x0005
	WM_PAINT          = 0x000F
	WM_GETMINMAXINFO  = 0x0024
	WM_SETFONT        = 0x0030
	WM_NOTIFY         = 0x004E
	WM_KEYDOWN        = 0x0100
	WM_COMMAND        = 0x0111
	WM_APP              = 0x8000
	WM_APP_GEN_DONE     = WM_APP + 1
	WM_APP_GEN_PROGRESS = WM_APP + 2

	// Common controls init flags.
	ICC_LISTVIEW_CLASSES = 0x0001
	ICC_BAR_CLASSES      = 0x0004
	ICC_STANDARD_CLASSES = 0x4000

	// ListView styles & messages.
	LVS_REPORT                 = 0x0001
	LVS_SINGLESEL              = 0x0004
	LVS_SHOWSELALWAYS          = 0x0008
	LVS_EX_FULLROWSELECT       = 0x0020
	LVS_EX_GRIDLINES           = 0x0001
	LVM_FIRST                  = 0x1000
	LVM_SETITEMSTATE           = LVM_FIRST + 43
	LVM_SETEXTENDEDLISTVIEWSTY = LVM_FIRST + 54
	LVM_INSERTITEMW            = LVM_FIRST + 77
	LVM_INSERTCOLUMNW          = LVM_FIRST + 97
	LVM_SETCOLUMNW             = LVM_FIRST + 96
	LVM_SETITEMTEXTW           = LVM_FIRST + 116
	LVM_ENSUREVISIBLE          = LVM_FIRST + 19

	LVCF_FMT     = 0x0001
	LVCF_WIDTH   = 0x0002
	LVCF_TEXT    = 0x0004
	LVCF_SUBITEM = 0x0008
	LVCFMT_LEFT  = 0x0000

	LVIF_TEXT  = 0x0001
	LVIF_STATE = 0x0008

	LVIS_FOCUSED  = 0x0001
	LVIS_SELECTED = 0x0002

	LVN_FIRST       = 0xFFFFFF9C // (UINT)-100
	LVN_ITEMCHANGED = LVN_FIRST - 1

	// StatusBar styles & messages.
	SBARS_SIZEGRIP = 0x0100
	SB_SETPARTS    = 0x0404 // WM_USER + 4
	SB_SETTEXTW    = 0x040B // WM_USER + 11

	// Colors / brushes / cursors / fonts.
	COLOR_BTNFACE           = 15
	WHITE_BRUSH             = 0
	BLACK_BRUSH             = 4
	DEFAULT_GUI_FONT        = 17
	IDC_ARROW               = 32512
	SW_HIDE                 = 0
	SW_SHOW                 = 5
	CW_USEDEFAULT           = uintptr(0x80000000)
	SPI_GETNONCLIENTMETRICS = 0x0029
	DEFAULT_CHARSET         = 1
	GWLP_WNDPROC            = ^uintptr(3) // -4

	// Clipboard & memory.
	CF_UNICODETEXT = 13
	GMEM_MOVEABLE  = 0x0002

	// Misc.
	VK_CONTROL = 0x11
	MB_ICONHAND = 0x0010

	// OPENFILENAME flags.
	OFN_OVERWRITEPROMPT = 0x00000002
	OFN_NOCHANGEDIR     = 0x00000008
	OFN_PATHMUSTEXIST   = 0x00000800
)

// Win32 structs (exact Windows amd64 ABI layout).

type INITCOMMONCONTROLSEX struct {
	DwSize uint32
	DwICC  uint32
}

type DLLVERSIONINFO struct {
	CbSize         uint32
	DwMajorVersion uint32
	DwMinorVersion uint32
	DwBuildNumber  uint32
	DwPlatformID   uint32
}

type POINT struct {
	X int32
	Y int32
}

type RECT struct {
	Left   int32
	Top    int32
	Right  int32
	Bottom int32
}

type MINMAXINFO struct {
	PtReserved     POINT
	PtMaxSize      POINT
	PtMaxPosition  POINT
	PtMinTrackSize POINT
	PtMaxTrackSize POINT
}

type MSG struct {
	Hwnd    uintptr
	Message uint32
	_       uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      POINT
	_       uint32
}

type PAINTSTRUCT struct {
	Hdc         uintptr
	FErase      int32
	RcPaint     RECT
	FRestore    int32
	FIncUpdate  int32
	RgbReserved [32]byte
	_           uint32
}

type WNDCLASSEXW struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

type LOGFONTW struct {
	LfHeight         int32
	LfWidth          int32
	LfEscapement     int32
	LfOrientation    int32
	LfWeight         int32
	LfItalic         byte
	LfUnderline      byte
	LfStrikeOut      byte
	LfCharSet        byte
	LfOutPrecision   byte
	LfClipPrecision  byte
	LfQuality        byte
	LfPitchAndFamily byte
	LfFaceName       [32]uint16
}

type NONCLIENTMETRICSW struct {
	CbSize             uint32
	IBorderWidth       int32
	IScrollWidth       int32
	IScrollHeight      int32
	ICaptionWidth      int32
	ICaptionHeight     int32
	LfCaptionFont      LOGFONTW
	ISmCaptionWidth    int32
	ISmCaptionHeight   int32
	LfSmCaptionFont    LOGFONTW
	IMenuWidth         int32
	IMenuHeight        int32
	LfMenuFont         LOGFONTW
	LfStatusFont       LOGFONTW
	LfMessageFont      LOGFONTW
	IPaddedBorderWidth int32
}

type NMHDR struct {
	HwndFrom uintptr
	IdFrom   uintptr
	Code     uint32
	_        uint32
}

type NMLISTVIEW struct {
	Hdr       NMHDR
	IItem     int32
	ISubItem  int32
	UNewState uint32
	UOldState uint32
	UChanged  uint32
	PtAction  POINT
	_         uint32
	LParam    uintptr
}

type LVCOLUMNW struct {
	Mask       uint32
	Fmt        int32
	Cx         int32
	_          uint32
	PszText    *uint16
	CchTextMax int32
	ISubItem   int32
	IImage     int32
	IOrder     int32
	CxMin      int32
	CxDefault  int32
	CxIdeal    int32
	_          uint32
}

type LVITEMW struct {
	Mask       uint32
	IItem      int32
	ISubItem   int32
	State      uint32
	StateMask  uint32
	_          uint32
	PszText    *uint16
	CchTextMax int32
	IImage     int32
	LParam     uintptr
	IIndent    int32
	IGroupId   int32
	CColumns   uint32
	_          uint32
	PuColumns  *uint32
	PiColFmt   *int32
	IGroup     int32
	_          uint32
}

type OPENFILENAMEW struct {
	LStructSize       uint32
	_                 uint32
	HwndOwner         uintptr
	HInstance         uintptr
	LpstrFilter       *uint16
	LpstrCustomFilter *uint16
	NMaxCustFilter    uint32
	NFilterIndex      uint32
	LpstrFile         *uint16
	NMaxFile          uint32
	_                 uint32
	LpstrFileTitle    *uint16
	NMaxFileTitle     uint32
	_                 uint32
	LpstrInitialDir   *uint16
	LpstrTitle        *uint16
	Flags             uint32
	NFileOffset       uint16
	NFileExtension    uint16
	LpstrDefExt       *uint16
	LCustData         uintptr
	LpfnHook          uintptr
	LpTemplateName    *uint16
	PvReserved        uintptr
	DwReserved        uint32
	FlagsEx           uint32
}

// Helper utilities.

func utf16Ptr(s string) *uint16 {
	p, err := syscall.UTF16PtrFromString(s)
	if err != nil {
		p, _ = syscall.UTF16PtrFromString("")
	}
	return p
}

func getWindowText(hwnd uintptr) string {
	n, _, _ := procGetWindowTextLengthW.Call(hwnd)
	if n == 0 {
		return ""
	}
	buf := make([]uint16, int(n)+1)
	procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	runtime.KeepAlive(buf)
	return syscall.UTF16ToString(buf)
}

func loword(v uintptr) uint16 { return uint16(v & 0xFFFF) }
func hiword(v uintptr) uint16 { return uint16((v >> 16) & 0xFFFF) }

func getModuleHandle() uintptr {
	r, _, _ := procGetModuleHandleW.Call(0)
	return r
}

// GetUserDefaultUILanguage returns the current user's Windows UI language ID.
func GetUserDefaultUILanguage() uint16 {
	r, _, _ := procGetUserDefaultUILang.Call()
	return uint16(r)
}

// InitComCtlV5 initializes Common Controls and returns the loaded comctl32.dll major/minor version.
func InitComCtlV5() (major, minor uint32, err error) {
	icc := INITCOMMONCONTROLSEX{
		DwSize: uint32(unsafe.Sizeof(INITCOMMONCONTROLSEX{})),
		DwICC:  ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES,
	}
	r, _, callErr := procInitCommonControlsEx.Call(uintptr(unsafe.Pointer(&icc)))
	if r == 0 {
		return 0, 0, fmt.Errorf("InitCommonControlsEx failed: %v", callErr)
	}
	dvi := DLLVERSIONINFO{
		CbSize: uint32(unsafe.Sizeof(DLLVERSIONINFO{})),
	}
	hr, _, _ := procDllGetVersion.Call(uintptr(unsafe.Pointer(&dvi)))
	if hr != 0 {
		return 0, 0, fmt.Errorf("DllGetVersion failed: 0x%x", uint32(hr))
	}
	return dvi.DwMajorVersion, dvi.DwMinorVersion, nil
}

// SetClipboardText places UTF-16LE text onto the Windows clipboard.
func SetClipboardText(hwnd uintptr, text string) error {
	r, _, err := procOpenClipboard.Call(hwnd)
	if r == 0 {
		return fmt.Errorf("OpenClipboard failed: %v", err)
	}
	defer procCloseClipboard.Call()

	procEmptyClipboard.Call()

	u16 := utf16.Encode([]rune(text))
	u16 = append(u16, 0)
	byteLen := uintptr(len(u16) * 2)

	hMem, _, err := procGlobalAlloc.Call(GMEM_MOVEABLE, byteLen)
	if hMem == 0 {
		return fmt.Errorf("GlobalAlloc failed: %v", err)
	}
	ptr, _, err := procGlobalLock.Call(hMem)
	if ptr == 0 {
		procGlobalFree.Call(hMem)
		return fmt.Errorf("GlobalLock failed: %v", err)
	}
	procRtlMoveMemory.Call(ptr, uintptr(unsafe.Pointer(&u16[0])), byteLen)
	procGlobalUnlock.Call(hMem)

	res, _, err := procSetClipboardData.Call(CF_UNICODETEXT, hMem)
	if res == 0 {
		procGlobalFree.Call(hMem)
		return fmt.Errorf("SetClipboardData failed: %v", err)
	}
	return nil
}

// SaveFileDialog opens the classic Win32 Save File dialog and returns the chosen path.
func SaveFileDialog(hwnd uintptr, defaultFile, filter, defExt string) (path string, ok bool, err error) {
	buf := make([]uint16, 1024)
	def := utf16.Encode([]rune(defaultFile))
	if len(def) >= len(buf) {
		def = def[:len(buf)-1]
	}
	copy(buf, def)

	filterSlice := utf16.Encode([]rune(filter))
	var filterPtr *uint16
	if len(filterSlice) > 0 {
		filterPtr = &filterSlice[0]
	}

	defExtPtr := utf16Ptr(defExt)
	ofn := OPENFILENAMEW{
		LStructSize: uint32(unsafe.Sizeof(OPENFILENAMEW{})),
		HwndOwner:   hwnd,
		LpstrFilter: filterPtr,
		LpstrFile:   &buf[0],
		NMaxFile:    uint32(len(buf)),
		Flags:       OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
		LpstrDefExt: defExtPtr,
	}
	r, _, _ := procGetSaveFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
	runtime.KeepAlive(buf)
	runtime.KeepAlive(filterSlice)
	runtime.KeepAlive(defExtPtr)
	if r == 0 {
		return "", false, nil
	}
	return syscall.UTF16ToString(buf), true, nil
}
