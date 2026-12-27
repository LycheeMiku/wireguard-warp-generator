package win32

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"wireguard-warp-generator/gui/internal/i18n"
	"wireguard-warp-generator/gui/internal/qr"
	"wireguard-warp-generator/gui/internal/warp"
)

const mainClassName = "WarpConfigGenV5Main"

// Control IDs.
const (
	idProtoLabel   = 100
	idRadioWG      = 101
	idRadioMasq    = 102
	idBtnGen       = 103
	idBtnAdv       = 104
	idBtnLang      = 105
	idHistLabel    = 106
	idListHist     = 107
	idFmtLabel     = 108
	idComboFmt     = 109
	idBtnCopy      = 110
	idBtnExport    = 111
	idEditCfg      = 112
	idQRView       = 113
	idStatusBar    = 114
	idLblDNS       = 200
	idEditDNS      = 201
	idLblMTU       = 202
	idEditMTU      = 203
	idLblAllowed   = 204
	idEditAllowed  = 205
	idLblKeepalive = 206
	idEditKeepalive = 207
	idLblDevType   = 208
	idEditDevType  = 209
	idLblLocale    = 210
	idEditLocale   = 211
	idLblProxy     = 212
	idEditProxy    = 213
	idBtnReset      = 214
	idLblMasqueEP   = 300
	idComboMasqueEP = 301
	idLblMasqueHost = 302
	idEditMasqueHost = 303
	idLblMasquePort = 304
	idComboMasquePort = 305
	idLblMasqueNet  = 306
	idComboMasqueNet = 307
)

type genResult struct {
	cfg *warp.GeneratedConfig
	err error
}

// App owns the Win32 Common Controls v5.82 main window and UI state.
type App struct {
	client *warp.Client
	lang   i18n.Lang
	ccMaj  uint32
	ccMin  uint32

	hInst    uintptr
	hwnd     uintptr
	uiFont   uintptr
	monoFont uintptr

	// Top bar controls.
	hProtoLabel uintptr
	hRadioWG    uintptr
	hRadioMasq  uintptr
	hBtnGen     uintptr
	hBtnAdv     uintptr
	hBtnLang    uintptr

	// Dynamic MASQUE options row (shown only when MASQUE is selected).
	hLblMasqueEP     uintptr
	hComboMasqueEP   uintptr
	hLblMasqueHost   uintptr
	hEditMasqueHost  uintptr
	hLblMasquePort   uintptr
	hComboMasquePort uintptr
	hLblMasqueNet    uintptr
	hComboMasqueNet  uintptr

	// Collapsible advanced panel controls.
	hLblDNS       uintptr
	hEditDNS      uintptr
	hLblMTU       uintptr
	hEditMTU      uintptr
	hLblAllowed   uintptr
	hEditAllowed  uintptr
	hLblKeepalive uintptr
	hEditKeepalive uintptr
	hLblDevType   uintptr
	hEditDevType  uintptr
	hLblLocale    uintptr
	hEditLocale   uintptr
	hLblProxy     uintptr
	hEditProxy    uintptr
	hBtnReset     uintptr

	// Main pane controls.
	hHistLabel uintptr
	hListHist  uintptr
	hFmtLabel  uintptr
	hComboFmt  uintptr
	hBtnCopy   uintptr
	hBtnExport uintptr
	hEditCfg   uintptr
	hQRView    uintptr
	hStatusBar uintptr

	// Session state (UI thread only).
	history        []*warp.GeneratedConfig
	selectedIdx    int
	activeFormats  []warp.FormatMode
	currentFormat  warp.FormatMode
	comboProto     warp.Protocol
	hasComboProto  bool
	masqueEPItems  []string
	masqueShowHost bool
	nextSeq        int
	advOpen        bool
	generating     bool
	genCancel      context.CancelFunc
	waitSeconds    int
	suppressSelect bool
	lastStatusKey  string
	lastStatusErr  string

	// Async handoff from background goroutine.
	resMu   sync.Mutex
	pending *genResult

	origEditProc uintptr
}

var (
	activeApp  *App
	mainProcCB uintptr
	editProcCB uintptr
)

// NewApp constructs a new App instance.
func NewApp(client *warp.Client, initialLang i18n.Lang, ccMajor, ccMinor uint32) *App {
	return &App{
		client:      client,
		lang:        initialLang,
		ccMaj:       ccMajor,
		ccMin:       ccMinor,
		selectedIdx: -1,
		nextSeq:     1,
	}
}

// Run creates the main window and runs the classic Win32 message loop.
func (a *App) Run() error {
	activeApp = a
	a.hInst = getModuleHandle()

	if err := registerQRViewClass(a.hInst); err != nil {
		return fmt.Errorf("register QR view class: %w", err)
	}

	mainProcCB = syscall.NewCallback(mainWndProc)
	cursor, _, _ := procLoadCursorW.Call(0, IDC_ARROW)

	wc := WNDCLASSEXW{
		CbSize:        uint32(unsafe.Sizeof(WNDCLASSEXW{})),
		Style:         CS_HREDRAW | CS_VREDRAW,
		LpfnWndProc:   mainProcCB,
		HInstance:     a.hInst,
		HCursor:       cursor,
		HbrBackground: COLOR_BTNFACE + 1,
		LpszClassName: utf16Ptr(mainClassName),
	}
	if r, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return fmt.Errorf("RegisterClassExW failed: %w", err)
	}

	s := i18n.Get(a.lang)
	hwnd, _, err := procCreateWindowExW.Call(
		WS_EX_CONTROLPARENT,
		uintptr(unsafe.Pointer(utf16Ptr(mainClassName))),
		uintptr(unsafe.Pointer(utf16Ptr(s.WindowTitle))),
		WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,
		CW_USEDEFAULT, CW_USEDEFAULT,
		840, 580,
		0, 0, a.hInst, 0,
	)
	if hwnd == 0 {
		return fmt.Errorf("CreateWindowExW failed: %w", err)
	}
	a.hwnd = hwnd

	procShowWindow.Call(hwnd, SW_SHOW)
	procUpdateWindow.Call(hwnd)

	var msg MSG
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		if dlg, _, _ := procIsDialogMessageW.Call(hwnd, uintptr(unsafe.Pointer(&msg))); dlg != 0 {
			continue
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}
	return nil
}

func (a *App) createFonts() {
	var ncm NONCLIENTMETRICSW
	ncm.CbSize = uint32(unsafe.Sizeof(ncm))
	if r, _, _ := procSystemParametersInfoW.Call(SPI_GETNONCLIENTMETRICS, uintptr(ncm.CbSize), uintptr(unsafe.Pointer(&ncm)), 0); r != 0 {
		a.uiFont, _, _ = procCreateFontIndirectW.Call(uintptr(unsafe.Pointer(&ncm.LfMessageFont)))
	}
	if a.uiFont == 0 {
		a.uiFont, _, _ = procGetStockObject.Call(DEFAULT_GUI_FONT)
	}

	h := -13
	height := uintptr(h)
	a.monoFont, _, _ = procCreateFontW.Call(
		height, 0, 0, 0, 400, 0, 0, 0,
		DEFAULT_CHARSET, 0, 0, 0, 0,
		uintptr(unsafe.Pointer(utf16Ptr("Consolas"))),
	)
	if a.monoFont == 0 {
		a.monoFont, _, _ = procCreateFontW.Call(
			height, 0, 0, 0, 400, 0, 0, 0,
			DEFAULT_CHARSET, 0, 0, 0, 0,
			uintptr(unsafe.Pointer(utf16Ptr("Courier New"))),
		)
	}
}

func (a *App) createCtrl(exStyle uintptr, className, text string, style uintptr, id int, font uintptr) uintptr {
	h, _, _ := procCreateWindowExW.Call(
		exStyle,
		uintptr(unsafe.Pointer(utf16Ptr(className))),
		uintptr(unsafe.Pointer(utf16Ptr(text))),
		WS_CHILD|WS_VISIBLE|style,
		0, 0, 10, 10,
		a.hwnd, uintptr(id), a.hInst, 0,
	)
	if h != 0 && font != 0 {
		procSendMessageW.Call(h, WM_SETFONT, font, 1)
	}
	return h
}

func (a *App) advControls() []uintptr {
	return []uintptr{
		a.hLblDNS, a.hEditDNS,
		a.hLblMTU, a.hEditMTU,
		a.hLblAllowed, a.hEditAllowed,
		a.hLblKeepalive, a.hEditKeepalive,
		a.hLblDevType, a.hEditDevType,
		a.hLblLocale, a.hEditLocale,
		a.hLblProxy, a.hEditProxy,
		a.hBtnReset,
	}
}

func (a *App) onCreate(hwnd uintptr) {
	a.hwnd = hwnd
	a.createFonts()
	s := i18n.Get(a.lang)
	def := warp.DefaultOptions()

	a.hProtoLabel = a.createCtrl(0, "STATIC", s.Protocol, SS_LEFT|SS_CENTERIMAGE, idProtoLabel, a.uiFont)
	a.hRadioWG = a.createCtrl(0, "BUTTON", s.ProtoWG, BS_AUTORADIOBUTTON|WS_GROUP|WS_TABSTOP, idRadioWG, a.uiFont)
	a.hRadioMasq = a.createCtrl(0, "BUTTON", s.ProtoMasque, BS_AUTORADIOBUTTON|WS_TABSTOP, idRadioMasq, a.uiFont)
	procSendMessageW.Call(a.hRadioWG, BM_SETCHECK, BST_CHECKED, 0)

	a.hBtnGen = a.createCtrl(0, "BUTTON", s.Generate, BS_DEFPUSHBUTTON|WS_TABSTOP, idBtnGen, a.uiFont)
	a.hBtnAdv = a.createCtrl(0, "BUTTON", s.AdvClosed, BS_PUSHBUTTON|WS_TABSTOP, idBtnAdv, a.uiFont)
	a.hBtnLang = a.createCtrl(0, "BUTTON", s.LangToggle, BS_PUSHBUTTON|WS_TABSTOP, idBtnLang, a.uiFont)

	// Dynamic MASQUE options row (hidden while WireGuard is selected).
	a.hLblMasqueEP = a.createCtrl(0, "STATIC", s.MasqueEndpoint, SS_LEFT|SS_CENTERIMAGE, idLblMasqueEP, a.uiFont)
	a.hComboMasqueEP = a.createCtrl(0, "COMBOBOX", "", CBS_DROPDOWN|CBS_AUTOHSCROLL|WS_VSCROLL|WS_TABSTOP, idComboMasqueEP, a.uiFont)
	a.hLblMasqueHost = a.createCtrl(0, "STATIC", s.MasqueHost, SS_LEFT|SS_CENTERIMAGE, idLblMasqueHost, a.uiFont)
	a.hEditMasqueHost = a.createCtrl(WS_EX_CLIENTEDGE, "EDIT", "2", ES_AUTOHSCROLL|WS_TABSTOP, idEditMasqueHost, a.uiFont)
	a.hLblMasquePort = a.createCtrl(0, "STATIC", s.MasquePort, SS_LEFT|SS_CENTERIMAGE, idLblMasquePort, a.uiFont)
	a.hComboMasquePort = a.createCtrl(0, "COMBOBOX", "", CBS_DROPDOWN|CBS_AUTOHSCROLL|WS_VSCROLL|WS_TABSTOP, idComboMasquePort, a.uiFont)
	a.hLblMasqueNet = a.createCtrl(0, "STATIC", s.MasqueNet, SS_LEFT|SS_CENTERIMAGE, idLblMasqueNet, a.uiFont)
	a.hComboMasqueNet = a.createCtrl(0, "COMBOBOX", "", CBS_DROPDOWNLIST|WS_VSCROLL|WS_TABSTOP, idComboMasqueNet, a.uiFont)

	a.populateMasqueNetCombo(0)
	a.populateMasquePortCombo()
	a.populateMasqueEndpointCombo(false, false)
	a.updateMasqueControlsVisibility(false)

	// Collapsible advanced options (hidden by default for minimalist layout).
	a.hLblDNS = a.createCtrl(0, "STATIC", s.OptDNS, SS_LEFT|SS_CENTERIMAGE, idLblDNS, a.uiFont)
	a.hEditDNS = a.createCtrl(WS_EX_CLIENTEDGE, "EDIT", def.DNS, ES_AUTOHSCROLL|WS_TABSTOP, idEditDNS, a.uiFont)
	a.hLblMTU = a.createCtrl(0, "STATIC", s.OptMTU, SS_LEFT|SS_CENTERIMAGE, idLblMTU, a.uiFont)
	a.hEditMTU = a.createCtrl(WS_EX_CLIENTEDGE, "EDIT", strconv.Itoa(def.MTU), ES_NUMBER|ES_AUTOHSCROLL|WS_TABSTOP, idEditMTU, a.uiFont)

	a.hLblAllowed = a.createCtrl(0, "STATIC", s.OptAllowedIPs, SS_LEFT|SS_CENTERIMAGE, idLblAllowed, a.uiFont)
	a.hEditAllowed = a.createCtrl(WS_EX_CLIENTEDGE, "EDIT", def.AllowedIPs, ES_AUTOHSCROLL|WS_TABSTOP, idEditAllowed, a.uiFont)
	a.hLblKeepalive = a.createCtrl(0, "STATIC", s.OptKeepalive, SS_LEFT|SS_CENTERIMAGE, idLblKeepalive, a.uiFont)
	a.hEditKeepalive = a.createCtrl(WS_EX_CLIENTEDGE, "EDIT", strconv.Itoa(def.Keepalive), ES_NUMBER|ES_AUTOHSCROLL|WS_TABSTOP, idEditKeepalive, a.uiFont)

	a.hLblDevType = a.createCtrl(0, "STATIC", s.OptDeviceType, SS_LEFT|SS_CENTERIMAGE, idLblDevType, a.uiFont)
	a.hEditDevType = a.createCtrl(WS_EX_CLIENTEDGE, "EDIT", "", ES_AUTOHSCROLL|WS_TABSTOP, idEditDevType, a.uiFont)
	a.hLblLocale = a.createCtrl(0, "STATIC", s.OptLocale, SS_LEFT|SS_CENTERIMAGE, idLblLocale, a.uiFont)
	a.hEditLocale = a.createCtrl(WS_EX_CLIENTEDGE, "EDIT", "", ES_AUTOHSCROLL|WS_TABSTOP, idEditLocale, a.uiFont)

	a.hLblProxy = a.createCtrl(0, "STATIC", s.OptProxy, SS_LEFT|SS_CENTERIMAGE, idLblProxy, a.uiFont)
	a.hEditProxy = a.createCtrl(WS_EX_CLIENTEDGE, "EDIT", "", ES_AUTOHSCROLL|WS_TABSTOP, idEditProxy, a.uiFont)
	a.hBtnReset = a.createCtrl(0, "BUTTON", s.Reset, BS_PUSHBUTTON|WS_TABSTOP, idBtnReset, a.uiFont)

	for _, h := range a.advControls() {
		procShowWindow.Call(h, SW_HIDE)
	}

	a.hHistLabel = a.createCtrl(0, "STATIC", s.History, SS_LEFT|SS_CENTERIMAGE, idHistLabel, a.uiFont)
	a.hListHist = a.createCtrl(
		WS_EX_CLIENTEDGE, "SysListView32", "",
		LVS_REPORT|LVS_SINGLESEL|LVS_SHOWSELALWAYS|WS_TABSTOP,
		idListHist, a.uiFont,
	)
	procSendMessageW.Call(a.hListHist, LVM_SETEXTENDEDLISTVIEWSTY, 0, LVS_EX_FULLROWSELECT|LVS_EX_GRIDLINES)
	a.initHistoryColumns()

	a.hFmtLabel = a.createCtrl(0, "STATIC", s.Format, SS_LEFT|SS_CENTERIMAGE, idFmtLabel, a.uiFont)
	a.hComboFmt = a.createCtrl(0, "COMBOBOX", "", CBS_DROPDOWNLIST|WS_VSCROLL|WS_TABSTOP, idComboFmt, a.uiFont)
	a.hBtnCopy = a.createCtrl(0, "BUTTON", s.Copy, BS_PUSHBUTTON|WS_TABSTOP, idBtnCopy, a.uiFont)
	a.hBtnExport = a.createCtrl(0, "BUTTON", s.Export, BS_PUSHBUTTON|WS_TABSTOP, idBtnExport, a.uiFont)

	a.hEditCfg = a.createCtrl(
		WS_EX_CLIENTEDGE, "EDIT", "",
		ES_MULTILINE|ES_READONLY|ES_AUTOVSCROLL|ES_AUTOHSCROLL|WS_VSCROLL|WS_HSCROLL|WS_TABSTOP,
		idEditCfg, a.monoFont,
	)
	editProcCB = syscall.NewCallback(editSubProc)
	a.origEditProc, _, _ = procSetWindowLongPtrW.Call(a.hEditCfg, GWLP_WNDPROC, editProcCB)

	a.hQRView = a.createCtrl(WS_EX_CLIENTEDGE, qrViewClassName, "", 0, idQRView, 0)
	a.hStatusBar = a.createCtrl(0, "msctls_statusbar32", "", SBARS_SIZEGRIP, idStatusBar, a.uiFont)

	a.populateFormatCombo(warp.ProtocolWireGuard, false)
	procEnableWindow.Call(a.hBtnCopy, 0)
	procEnableWindow.Call(a.hBtnExport, 0)
	a.lastStatusKey = "ready"
	a.updateStatusBar()
	a.layout()
}

func (a *App) populateMasqueNetCombo(selIdx int) {
	s := i18n.Get(a.lang)
	procSendMessageW.Call(a.hComboMasqueNet, CB_RESETCONTENT, 0, 0)
	procSendMessageW.Call(a.hComboMasqueNet, CB_ADDSTRING, 0, uintptr(unsafe.Pointer(utf16Ptr(s.MasqueNetH3))))
	procSendMessageW.Call(a.hComboMasqueNet, CB_ADDSTRING, 0, uintptr(unsafe.Pointer(utf16Ptr(s.MasqueNetH2))))
	if selIdx != 1 {
		selIdx = 0
	}
	procSendMessageW.Call(a.hComboMasqueNet, CB_SETCURSEL, uintptr(selIdx), 0)
}

func (a *App) populateMasquePortCombo() {
	procSendMessageW.Call(a.hComboMasquePort, CB_RESETCONTENT, 0, 0)
	for _, p := range warp.MasquePorts {
		procSendMessageW.Call(a.hComboMasquePort, CB_ADDSTRING, 0, uintptr(unsafe.Pointer(utf16Ptr(strconv.Itoa(p)))))
	}
	procSendMessageW.Call(a.hComboMasquePort, CB_SETCURSEL, 0, 0)
}

func (a *App) selectedMasqueNetwork() string {
	cur, _, _ := procSendMessageW.Call(a.hComboMasqueNet, CB_GETCURSEL, 0, 0)
	if int32(cur) == 1 {
		return warp.MasqueNetworkH2
	}
	return warp.MasqueNetworkH3
}

func (a *App) populateMasqueEndpointCombo(isH2 bool, preserve bool) {
	var (
		prevSel    int = -1
		prevText   string
		wasAuto    bool
		customText string
	)
	if preserve && len(a.masqueEPItems) > 0 {
		cur, _, _ := procSendMessageW.Call(a.hComboMasqueEP, CB_GETCURSEL, 0, 0)
		prevSel = int(int32(cur))
		if prevSel == 0 {
			wasAuto = true
		} else if prevSel > 0 && prevSel < len(a.masqueEPItems) {
			prevText = a.masqueEPItems[prevSel]
		} else {
			customText = getWindowText(a.hComboMasqueEP)
		}
	}

	s := i18n.Get(a.lang)
	items := make([]string, 0, 1+len(warp.MasqueFixedPresets)+len(warp.MasqueSubnetPresets))
	if isH2 {
		items = append(items, s.MasqueAutoH2)
		for _, p := range warp.MasqueSubnetPresets {
			items = append(items, p.Label)
		}
		for _, p := range warp.MasqueFixedPresets {
			items = append(items, p.Label)
		}
	} else {
		items = append(items, s.MasqueAutoH3)
		for _, p := range warp.MasqueFixedPresets {
			items = append(items, p.Label)
		}
	}
	a.masqueEPItems = items

	procSendMessageW.Call(a.hComboMasqueEP, CB_RESETCONTENT, 0, 0)
	for _, label := range items {
		procSendMessageW.Call(a.hComboMasqueEP, CB_ADDSTRING, 0, uintptr(unsafe.Pointer(utf16Ptr(label))))
	}

	if !preserve || wasAuto || (prevText == "" && customText == "") {
		procSendMessageW.Call(a.hComboMasqueEP, CB_SETCURSEL, 0, 0)
		return
	}
	if prevText != "" {
		for i, label := range items {
			if label == prevText {
				procSendMessageW.Call(a.hComboMasqueEP, CB_SETCURSEL, uintptr(i), 0)
				return
			}
		}
		procSendMessageW.Call(a.hComboMasqueEP, CB_SETCURSEL, 0, 0)
		return
	}
	procSetWindowTextW.Call(a.hComboMasqueEP, uintptr(unsafe.Pointer(utf16Ptr(customText))))
}

func (a *App) currentMasqueEndpointText(fromSelChange bool) string {
	if fromSelChange {
		cur, _, _ := procSendMessageW.Call(a.hComboMasqueEP, CB_GETCURSEL, 0, 0)
		idx := int(int32(cur))
		if idx >= 0 && idx < len(a.masqueEPItems) {
			return a.masqueEPItems[idx]
		}
	}
	return getWindowText(a.hComboMasqueEP)
}

func (a *App) isMasqueSubnetSelected(fromSelChange bool) bool {
	if a.selectedMasqueNetwork() != warp.MasqueNetworkH2 {
		return false
	}
	_, ok := warp.IsMasqueSubnetChoice(a.currentMasqueEndpointText(fromSelChange))
	return ok
}

func (a *App) updateMasqueControlsVisibility(fromSelChange bool) {
	isMasque := a.selectedProtocol() == warp.ProtocolMasque
	cmd := uintptr(SW_HIDE)
	if isMasque {
		cmd = uintptr(SW_SHOW)
	}
	for _, h := range []uintptr{
		a.hLblMasqueEP, a.hComboMasqueEP,
		a.hLblMasquePort, a.hComboMasquePort,
		a.hLblMasqueNet, a.hComboMasqueNet,
	} {
		procShowWindow.Call(h, cmd)
	}

	a.masqueShowHost = isMasque && a.isMasqueSubnetSelected(fromSelChange)
	hostCmd := uintptr(SW_HIDE)
	if a.masqueShowHost {
		hostCmd = uintptr(SW_SHOW)
	}
	procShowWindow.Call(a.hLblMasqueHost, hostCmd)
	procShowWindow.Call(a.hEditMasqueHost, hostCmd)
}

func (a *App) readOptions(proto warp.Protocol) (warp.Options, error) {
	mtu, err := strconv.Atoi(strings.TrimSpace(getWindowText(a.hEditMTU)))
	if err != nil {
		mtu = warp.DefaultMTU
	}
	ka, err := strconv.Atoi(strings.TrimSpace(getWindowText(a.hEditKeepalive)))
	if err != nil {
		ka = 0
	}
	opts := warp.Options{
		DNS:           getWindowText(a.hEditDNS),
		MTU:           mtu,
		AllowedIPs:    getWindowText(a.hEditAllowed),
		Keepalive:     ka,
		DeviceType:    getWindowText(a.hEditDevType),
		Locale:        getWindowText(a.hEditLocale),
		Proxy:         getWindowText(a.hEditProxy),
		MasquePort:    warp.DefaultMasquePort,
		MasqueNetwork: warp.MasqueNetworkH3,
	}
	if proto == warp.ProtocolMasque {
		netMode := a.selectedMasqueNetwork()
		epText := a.currentMasqueEndpointText(false)
		hostSuffix := ""
		if netMode == warp.MasqueNetworkH2 {
			hostSuffix = getWindowText(a.hEditMasqueHost)
		} else if _, isSub := warp.IsMasqueSubnetChoice(epText); isSub {
			return opts, errors.New("subnet endpoint requires H2 mode")
		}
		ep, err := warp.ParseMasqueEndpointInput(epText, hostSuffix)
		if err != nil {
			return opts, err
		}
		port, err := warp.ParseMasquePort(getWindowText(a.hComboMasquePort))
		if err != nil {
			return opts, err
		}
		opts.MasqueEndpoint = ep
		opts.MasquePort = port
		opts.MasqueNetwork = netMode
	}
	return opts.Normalize(), nil
}

func (a *App) resetOptions() {
	def := warp.DefaultOptions()
	procSetWindowTextW.Call(a.hEditDNS, uintptr(unsafe.Pointer(utf16Ptr(def.DNS))))
	procSetWindowTextW.Call(a.hEditMTU, uintptr(unsafe.Pointer(utf16Ptr(strconv.Itoa(def.MTU)))))
	procSetWindowTextW.Call(a.hEditAllowed, uintptr(unsafe.Pointer(utf16Ptr(def.AllowedIPs))))
	procSetWindowTextW.Call(a.hEditKeepalive, uintptr(unsafe.Pointer(utf16Ptr(strconv.Itoa(def.Keepalive)))))
	procSetWindowTextW.Call(a.hEditDevType, uintptr(unsafe.Pointer(utf16Ptr(""))))
	procSetWindowTextW.Call(a.hEditLocale, uintptr(unsafe.Pointer(utf16Ptr(""))))
	procSetWindowTextW.Call(a.hEditProxy, uintptr(unsafe.Pointer(utf16Ptr(""))))
}

func (a *App) onProtocolChange() {
	proto := a.selectedProtocol()
	a.updateMasqueControlsVisibility(false)
	a.populateFormatCombo(proto, false)

	// If the currently displayed history entry belongs to the other protocol,
	// clear selection/preview so it is never shown alongside mismatched formats.
	if a.selectedIdx >= 0 && a.selectedIdx < len(a.history) && a.history[a.selectedIdx].Protocol != proto {
		prev := a.selectedIdx
		a.suppressSelect = true
		state := LVITEMW{
			State:     0,
			StateMask: LVIS_SELECTED | LVIS_FOCUSED,
		}
		procSendMessageW.Call(a.hListHist, LVM_SETITEMSTATE, uintptr(prev), uintptr(unsafe.Pointer(&state)))
		a.suppressSelect = false
		a.selectedIdx = -1
		procSetWindowTextW.Call(a.hEditCfg, uintptr(unsafe.Pointer(utf16Ptr(""))))
		SetQRMatrix(a.hQRView, nil)
		procEnableWindow.Call(a.hBtnCopy, 0)
		procEnableWindow.Call(a.hBtnExport, 0)
	}
	a.layout()
}

func (a *App) onToggleAdv() {
	a.advOpen = !a.advOpen
	cmd := uintptr(SW_HIDE)
	s := i18n.Get(a.lang)
	btnText := s.AdvClosed
	if a.advOpen {
		cmd = uintptr(SW_SHOW)
		btnText = s.AdvOpen
	}
	for _, h := range a.advControls() {
		procShowWindow.Call(h, cmd)
	}
	procSetWindowTextW.Call(a.hBtnAdv, uintptr(unsafe.Pointer(utf16Ptr(btnText))))
	a.layout()
}

func (a *App) initHistoryColumns() {
	s := i18n.Get(a.lang)
	cols := []struct {
		text  string
		width int32
	}{
		{s.ColIndex, 34},
		{s.ColName, 178},
		{s.ColProto, 58},
		{s.ColExpires, 80},
	}
	for i, c := range cols {
		col := LVCOLUMNW{
			Mask:     LVCF_FMT | LVCF_WIDTH | LVCF_TEXT | LVCF_SUBITEM,
			Fmt:      LVCFMT_LEFT,
			Cx:       c.width,
			PszText:  utf16Ptr(c.text),
			ISubItem: int32(i),
		}
		procSendMessageW.Call(a.hListHist, LVM_INSERTCOLUMNW, uintptr(i), uintptr(unsafe.Pointer(&col)))
	}
}

func (a *App) updateHistoryColumnHeaders() {
	s := i18n.Get(a.lang)
	headers := []string{s.ColIndex, s.ColName, s.ColProto, s.ColExpires}
	for i, h := range headers {
		col := LVCOLUMNW{
			Mask:    LVCF_TEXT,
			PszText: utf16Ptr(h),
		}
		procSendMessageW.Call(a.hListHist, LVM_SETCOLUMNW, uintptr(i), uintptr(unsafe.Pointer(&col)))
	}
}

func (a *App) formatLabel(mode warp.FormatMode) string {
	s := i18n.Get(a.lang)
	switch mode {
	case warp.FormatWGConf:
		return s.FmtWGConf
	case warp.FormatWGShadowrocket:
		return s.FmtWGShadowrocket
	case warp.FormatMasqueShadowrocket:
		return s.FmtMasqueShadowrocket
	case warp.FormatMasqueMihomo:
		return s.FmtMasqueMihomo
	case warp.FormatMasqueUsque:
		return s.FmtMasqueUsque
	default:
		return s.FmtWGConf
	}
}

func (a *App) populateFormatCombo(proto warp.Protocol, keepIndex bool) {
	if !keepIndex && a.hasComboProto && a.comboProto == proto {
		return
	}
	prevIdx := 0
	if keepIndex {
		cur, _, _ := procSendMessageW.Call(a.hComboFmt, CB_GETCURSEL, 0, 0)
		if int32(cur) >= 0 {
			prevIdx = int(cur)
		}
	}

	a.activeFormats = warp.FormatsFor(proto)
	a.comboProto = proto
	a.hasComboProto = true

	procSendMessageW.Call(a.hComboFmt, CB_RESETCONTENT, 0, 0)
	for _, fm := range a.activeFormats {
		procSendMessageW.Call(a.hComboFmt, CB_ADDSTRING, 0, uintptr(unsafe.Pointer(utf16Ptr(a.formatLabel(fm)))))
	}
	if prevIdx >= len(a.activeFormats) {
		prevIdx = 0
	}
	procSendMessageW.Call(a.hComboFmt, CB_SETCURSEL, uintptr(prevIdx), 0)
	a.currentFormat = a.activeFormats[prevIdx]
}

func (a *App) layout() {
	var rc RECT
	procGetClientRect.Call(a.hwnd, uintptr(unsafe.Pointer(&rc)))
	cw := int(rc.Right - rc.Left)
	ch := int(rc.Bottom - rc.Top)
	if cw <= 0 || ch <= 0 {
		return
	}

	procSendMessageW.Call(a.hStatusBar, WM_SIZE, 0, 0)
	var sbRC RECT
	procGetClientRect.Call(a.hStatusBar, uintptr(unsafe.Pointer(&sbRC)))
	sbH := int(sbRC.Bottom - sbRC.Top)
	if sbH < 20 {
		sbH = 22
	}

	partRight := int32(cw - 110)
	partMid := int32(cw - 245)
	if partMid < 140 {
		partMid = int32(cw / 2)
	}
	if partRight < partMid+40 {
		partRight = partMid + 40
	}
	parts := [3]int32{partMid, partRight, -1}
	procSendMessageW.Call(a.hStatusBar, SB_SETPARTS, 3, uintptr(unsafe.Pointer(&parts[0])))

	const pad = 10
	const gap = 8
	topY := pad
	rowH := 24

	// Top bar.
	x := pad
	procMoveWindow.Call(a.hProtoLabel, uintptr(x), uintptr(topY), 54, uintptr(rowH), 1)
	x += 56
	procMoveWindow.Call(a.hRadioWG, uintptr(x), uintptr(topY), 90, uintptr(rowH), 1)
	x += 94
	procMoveWindow.Call(a.hRadioMasq, uintptr(x), uintptr(topY), 78, uintptr(rowH), 1)
	x += 86
	procMoveWindow.Call(a.hBtnGen, uintptr(x), uintptr(topY), 96, uintptr(rowH), 1)
	x += 104
	procMoveWindow.Call(a.hBtnAdv, uintptr(x), uintptr(topY), 84, uintptr(rowH), 1)

	langW := 60
	procMoveWindow.Call(a.hBtnLang, uintptr(cw-pad-langW), uintptr(topY), uintptr(langW), uintptr(rowH), 1)

	nextY := topY + rowH + gap
	if a.selectedProtocol() == warp.ProtocolMasque {
		mY := nextY
		fullW := cw - pad*2
		epLblW := 42
		portLblW := 38
		portComboW := 66
		netLblW := 38
		netComboW := 118
		hostLblW := 36
		hostEditW := 56

		showHost := a.masqueShowHost
		reservedRight := gap + portLblW + portComboW + gap + netLblW + netComboW
		if showHost {
			reservedRight += 6 + hostLblW + hostEditW
		}
		epComboW := fullW - epLblW - reservedRight
		if epComboW < 150 {
			epComboW = 150
		}
		if epComboW > 260 {
			epComboW = 260
		}

		mx := pad
		procMoveWindow.Call(a.hLblMasqueEP, uintptr(mx), uintptr(mY), uintptr(epLblW), uintptr(rowH), 1)
		mx += epLblW
		procMoveWindow.Call(a.hComboMasqueEP, uintptr(mx), uintptr(mY), uintptr(epComboW), 240, 1)
		mx += epComboW

		if showHost {
			mx += 6
			procMoveWindow.Call(a.hLblMasqueHost, uintptr(mx), uintptr(mY), uintptr(hostLblW), uintptr(rowH), 1)
			mx += hostLblW
			procMoveWindow.Call(a.hEditMasqueHost, uintptr(mx), uintptr(mY+1), uintptr(hostEditW), 22, 1)
			mx += hostEditW
		}

		mx += gap
		procMoveWindow.Call(a.hLblMasquePort, uintptr(mx), uintptr(mY), uintptr(portLblW), uintptr(rowH), 1)
		mx += portLblW
		procMoveWindow.Call(a.hComboMasquePort, uintptr(mx), uintptr(mY), uintptr(portComboW), 180, 1)
		mx += portComboW + gap

		procMoveWindow.Call(a.hLblMasqueNet, uintptr(mx), uintptr(mY), uintptr(netLblW), uintptr(rowH), 1)
		mx += netLblW
		procMoveWindow.Call(a.hComboMasqueNet, uintptr(mx), uintptr(mY), uintptr(netComboW), 120, 1)

		nextY = mY + rowH + gap
	}

	bodyY := nextY + 2
	if a.advOpen {
		advY := nextY
		advRowH := 22
		advVGap := 4
		fullW := cw - pad*2
		lblW := 78
		rightLblW := 70
		rightEditW := 78

		// Row 1: DNS | MTU
		y := advY
		dnsEditW := fullW - lblW - gap - rightLblW - rightEditW
		if dnsEditW < 120 {
			dnsEditW = 120
		}
		procMoveWindow.Call(a.hLblDNS, pad, uintptr(y), uintptr(lblW), uintptr(advRowH), 1)
		procMoveWindow.Call(a.hEditDNS, uintptr(pad+lblW), uintptr(y), uintptr(dnsEditW), uintptr(advRowH), 1)
		rx := pad + lblW + dnsEditW + gap
		procMoveWindow.Call(a.hLblMTU, uintptr(rx), uintptr(y), uintptr(rightLblW), uintptr(advRowH), 1)
		procMoveWindow.Call(a.hEditMTU, uintptr(rx+rightLblW), uintptr(y), uintptr(rightEditW), uintptr(advRowH), 1)

		// Row 2: Allowed IPs | Keepalive
		y += advRowH + advVGap
		procMoveWindow.Call(a.hLblAllowed, pad, uintptr(y), uintptr(lblW), uintptr(advRowH), 1)
		procMoveWindow.Call(a.hEditAllowed, uintptr(pad+lblW), uintptr(y), uintptr(dnsEditW), uintptr(advRowH), 1)
		procMoveWindow.Call(a.hLblKeepalive, uintptr(rx), uintptr(y), uintptr(rightLblW), uintptr(advRowH), 1)
		procMoveWindow.Call(a.hEditKeepalive, uintptr(rx+rightLblW), uintptr(y), uintptr(rightEditW), uintptr(advRowH), 1)

		// Row 3: Device Type | Locale
		y += advRowH + advVGap
		halfEditW := (fullW - lblW - gap - 56) / 2
		if halfEditW < 90 {
			halfEditW = 90
		}
		procMoveWindow.Call(a.hLblDevType, pad, uintptr(y), uintptr(lblW), uintptr(advRowH), 1)
		procMoveWindow.Call(a.hEditDevType, uintptr(pad+lblW), uintptr(y), uintptr(halfEditW), uintptr(advRowH), 1)
		lx := pad + lblW + halfEditW + gap
		locEditW := cw - pad - lx - 56
		if locEditW < 80 {
			locEditW = 80
		}
		procMoveWindow.Call(a.hLblLocale, uintptr(lx), uintptr(y), 56, uintptr(advRowH), 1)
		procMoveWindow.Call(a.hEditLocale, uintptr(lx+56), uintptr(y), uintptr(locEditW), uintptr(advRowH), 1)

		// Row 4: Proxy | Reset
		y += advRowH + advVGap
		resetW := 78
		proxyEditW := fullW - lblW - gap - resetW
		if proxyEditW < 120 {
			proxyEditW = 120
		}
		procMoveWindow.Call(a.hLblProxy, pad, uintptr(y), uintptr(lblW), uintptr(advRowH), 1)
		procMoveWindow.Call(a.hEditProxy, uintptr(pad+lblW), uintptr(y), uintptr(proxyEditW), uintptr(advRowH), 1)
		procMoveWindow.Call(a.hBtnReset, uintptr(cw-pad-resetW), uintptr(y), uintptr(resetW), uintptr(advRowH), 1)

		bodyY = y + advRowH + pad
	}

	// Main split area.
	bodyH := ch - bodyY - sbH - pad
	if bodyH < 120 {
		bodyH = 120
	}

	leftW := (cw - pad*2 - gap) * 40 / 100
	if leftW < 270 {
		leftW = 270
	}
	if leftW > 380 {
		leftW = 380
	}
	rightX := pad + leftW + gap
	rightW := cw - pad - rightX
	if rightW < 260 {
		rightW = 260
	}

	// Left pane: History label + ListView.
	procMoveWindow.Call(a.hHistLabel, pad, uintptr(bodyY), uintptr(leftW), 20, 1)
	procMoveWindow.Call(a.hListHist, pad, uintptr(bodyY+22), uintptr(leftW), uintptr(bodyH-22), 1)

	// Right pane header: Format label + ComboBox + Copy + Export.
	fmtLabelW := 46
	exportW := 76
	copyW := 66
	comboX := rightX + fmtLabelW
	comboW := rightW - fmtLabelW - gap - copyW - gap - exportW
	if comboW < 120 {
		comboW = 120
	}
	procMoveWindow.Call(a.hFmtLabel, uintptr(rightX), uintptr(bodyY), uintptr(fmtLabelW), uintptr(rowH), 1)
	procMoveWindow.Call(a.hComboFmt, uintptr(comboX), uintptr(bodyY), uintptr(comboW), 200, 1)
	procMoveWindow.Call(a.hBtnCopy, uintptr(comboX+comboW+gap), uintptr(bodyY), uintptr(copyW), uintptr(rowH), 1)
	procMoveWindow.Call(a.hBtnExport, uintptr(comboX+comboW+gap+copyW+gap), uintptr(bodyY), uintptr(exportW), uintptr(rowH), 1)

	// Right pane body: Config Edit on top, QR canvas on bottom.
	contentY := bodyY + rowH + gap
	contentH := ch - contentY - sbH - pad
	qrSize := contentH - 165
	if qrSize < 170 {
		qrSize = 170
	}
	if qrSize > 280 {
		qrSize = 280
	}
	if qrSize > rightW {
		qrSize = rightW
	}
	editH := contentH - qrSize - gap
	if editH < 85 {
		editH = 85
		qrSize = contentH - editH - gap
		if qrSize < 110 {
			qrSize = 110
		}
	}

	procMoveWindow.Call(a.hEditCfg, uintptr(rightX), uintptr(contentY), uintptr(rightW), uintptr(editH), 1)

	qrY := contentY + editH + gap
	qrX := rightX + (rightW-qrSize)/2
	procMoveWindow.Call(a.hQRView, uintptr(qrX), uintptr(qrY), uintptr(qrSize), uintptr(qrSize), 1)
}

func (a *App) selectedProtocol() warp.Protocol {
	chk, _, _ := procSendMessageW.Call(a.hRadioMasq, BM_GETCHECK, 0, 0)
	if chk == BST_CHECKED {
		return warp.ProtocolMasque
	}
	return warp.ProtocolWireGuard
}

func (a *App) setStatusPart(part int, text string) {
	procSendMessageW.Call(a.hStatusBar, SB_SETTEXTW, uintptr(part), uintptr(unsafe.Pointer(utf16Ptr(text))))
}

func (a *App) updateStatusBar() {
	s := i18n.Get(a.lang)
	var msg string
	switch a.lastStatusKey {
	case "generating":
		msg = s.StatusGenerating
	case "generated":
		msg = s.StatusGenerated
	case "copied":
		msg = s.StatusCopied
	case "exported":
		msg = s.StatusExported
	case "ratewait":
		msg = fmt.Sprintf(s.StatusRateWaitFmt, a.waitSeconds)
	case "canceling":
		msg = s.StatusCanceling
	case "canceled":
		msg = s.StatusCanceled
	case "error":
		msg = fmt.Sprintf(s.StatusErrorFmt, a.lastStatusErr)
	default:
		msg = s.StatusReady
	}
	a.setStatusPart(0, msg)

	fpID, fpUse := a.client.Rotator.Stats()
	if fpID == 0 {
		fpID = 1
	}
	a.setStatusPart(1, fmt.Sprintf(s.StatusFPFmt, fpID, fpUse))
	a.setStatusPart(2, fmt.Sprintf("ComCtl %d.%d", a.ccMaj, a.ccMin))
}

func (a *App) onGenerate() {
	if a.generating {
		if a.genCancel != nil {
			a.genCancel()
			procEnableWindow.Call(a.hBtnGen, 0)
			a.lastStatusKey = "canceling"
			a.updateStatusBar()
		}
		return
	}

	proto := a.selectedProtocol()
	opts, optErr := a.readOptions(proto)
	if optErr != nil {
		a.lastStatusKey = "error"
		a.lastStatusErr = optErr.Error()
		a.updateStatusBar()
		procMessageBeep.Call(MB_ICONHAND)
		return
	}

	a.generating = true
	seq := a.nextSeq
	s := i18n.Get(a.lang)

	ctx, cancel := context.WithCancel(context.Background())
	a.genCancel = cancel

	// Keep button enabled as Cancel so rate-limit cooldown waits are immediately abortable.
	procSetWindowTextW.Call(a.hBtnGen, uintptr(unsafe.Pointer(utf16Ptr(s.Cancel))))
	a.lastStatusKey = "generating"
	a.updateStatusBar()

	go func() {
		cfg, err := a.client.GenerateWithOptions(ctx, proto, seq, opts, func(remainSec int) {
			procPostMessageW.Call(a.hwnd, WM_APP_GEN_PROGRESS, uintptr(remainSec), 0)
		})
		a.resMu.Lock()
		a.pending = &genResult{cfg: cfg, err: err}
		a.resMu.Unlock()
		procPostMessageW.Call(a.hwnd, WM_APP_GEN_DONE, 0, 0)
	}()
}

func (a *App) onGenProgress(remainSec int) {
	if !a.generating {
		return
	}
	a.waitSeconds = remainSec
	a.lastStatusKey = "ratewait"
	a.updateStatusBar()
}

func (a *App) onGenDone() {
	a.resMu.Lock()
	res := a.pending
	a.pending = nil
	a.resMu.Unlock()

	if a.genCancel != nil {
		a.genCancel()
		a.genCancel = nil
	}
	a.generating = false
	s := i18n.Get(a.lang)
	procEnableWindow.Call(a.hBtnGen, 1)
	procSetWindowTextW.Call(a.hBtnGen, uintptr(unsafe.Pointer(utf16Ptr(s.Generate))))

	if res == nil {
		return
	}
	if res.err != nil {
		if errors.Is(res.err, context.Canceled) {
			a.lastStatusKey = "canceled"
			a.updateStatusBar()
			return
		}
		a.lastStatusKey = "error"
		a.lastStatusErr = res.err.Error()
		a.updateStatusBar()
		procMessageBeep.Call(MB_ICONHAND)
		return
	}

	cfg := res.cfg
	a.nextSeq++
	idx := len(a.history)
	a.history = append(a.history, cfg)
	a.insertHistoryRow(idx, cfg)

	a.suppressSelect = true
	state := LVITEMW{
		State:     LVIS_SELECTED | LVIS_FOCUSED,
		StateMask: LVIS_SELECTED | LVIS_FOCUSED,
	}
	procSendMessageW.Call(a.hListHist, LVM_SETITEMSTATE, uintptr(idx), uintptr(unsafe.Pointer(&state)))
	procSendMessageW.Call(a.hListHist, LVM_ENSUREVISIBLE, uintptr(idx), 0)
	a.suppressSelect = false

	a.displayConfig(idx)
	a.lastStatusKey = "generated"
	a.updateStatusBar()
}

func (a *App) insertHistoryRow(idx int, cfg *warp.GeneratedConfig) {
	item := LVITEMW{
		Mask:    LVIF_TEXT,
		IItem:   int32(idx),
		PszText: utf16Ptr(fmt.Sprintf("%d", cfg.Seq)),
	}
	procSendMessageW.Call(a.hListHist, LVM_INSERTITEMW, 0, uintptr(unsafe.Pointer(&item)))

	subTexts := []struct {
		col  int32
		text string
	}{
		{1, cfg.Name},
		{2, cfg.Protocol.ShortName()},
		{3, cfg.Expires},
	}
	for _, st := range subTexts {
		sub := LVITEMW{
			Mask:     LVIF_TEXT,
			IItem:    int32(idx),
			ISubItem: st.col,
			PszText:  utf16Ptr(st.text),
		}
		procSendMessageW.Call(a.hListHist, LVM_SETITEMTEXTW, uintptr(idx), uintptr(unsafe.Pointer(&sub)))
	}
}

func (a *App) displayConfig(idx int) {
	if idx < 0 || idx >= len(a.history) {
		return
	}
	a.selectedIdx = idx
	cfg := a.history[idx]
	a.populateFormatCombo(cfg.Protocol, false)
	procEnableWindow.Call(a.hBtnCopy, 1)
	procEnableWindow.Call(a.hBtnExport, 1)
	a.renderCurrentConfig()
}

func (a *App) renderCurrentConfig() {
	if a.selectedIdx < 0 || a.selectedIdx >= len(a.history) {
		return
	}
	cfg := a.history[a.selectedIdx]
	text := warp.FormatConfig(cfg, a.currentFormat)
	displayText := strings.ReplaceAll(text, "\n", "\r\n")
	procSetWindowTextW.Call(a.hEditCfg, uintptr(unsafe.Pointer(utf16Ptr(displayText))))

	qrPayload := warp.QRPayload(cfg, a.currentFormat)
	mat, err := qr.Encode(qrPayload)
	if err != nil {
		SetQRMatrix(a.hQRView, nil)
		a.lastStatusKey = "error"
		a.lastStatusErr = err.Error()
		a.updateStatusBar()
		return
	}
	SetQRMatrix(a.hQRView, mat)
}

func (a *App) onFormatChange() {
	cur, _, _ := procSendMessageW.Call(a.hComboFmt, CB_GETCURSEL, 0, 0)
	idx := int(int32(cur))
	if idx < 0 || idx >= len(a.activeFormats) {
		return
	}
	a.currentFormat = a.activeFormats[idx]
	a.renderCurrentConfig()
}

func (a *App) onCopy() {
	if a.selectedIdx < 0 || a.selectedIdx >= len(a.history) {
		return
	}
	cfg := a.history[a.selectedIdx]
	text := warp.FormatConfig(cfg, a.currentFormat)
	if err := SetClipboardText(a.hwnd, text); err != nil {
		a.lastStatusKey = "error"
		a.lastStatusErr = err.Error()
		a.updateStatusBar()
		return
	}
	a.lastStatusKey = "copied"
	a.updateStatusBar()
}

func (a *App) onExport() {
	if a.selectedIdx < 0 || a.selectedIdx >= len(a.history) {
		return
	}
	cfg := a.history[a.selectedIdx]
	s := i18n.Get(a.lang)
	defaultName, defExt := warp.ExportFilename(cfg, a.currentFormat)

	filter := s.FilterTxt
	switch defExt {
	case "conf":
		filter = s.FilterConf
	case "yaml":
		filter = s.FilterYAML
	case "json":
		filter = s.FilterJSON
	}

	path, ok, err := SaveFileDialog(a.hwnd, defaultName, filter, defExt)
	if err != nil {
		a.lastStatusKey = "error"
		a.lastStatusErr = err.Error()
		a.updateStatusBar()
		return
	}
	if !ok {
		return
	}
	text := warp.FormatConfig(cfg, a.currentFormat)
	if err := os.WriteFile(path, []byte(text+"\n"), 0600); err != nil {
		a.lastStatusKey = "error"
		a.lastStatusErr = err.Error()
		a.updateStatusBar()
		return
	}
	a.lastStatusKey = "exported"
	a.updateStatusBar()
}

func (a *App) onToggleLang() {
	if a.lang == i18n.LangZH {
		a.lang = i18n.LangEN
	} else {
		a.lang = i18n.LangZH
	}
	s := i18n.Get(a.lang)
	procSetWindowTextW.Call(a.hwnd, uintptr(unsafe.Pointer(utf16Ptr(s.WindowTitle))))
	procSetWindowTextW.Call(a.hProtoLabel, uintptr(unsafe.Pointer(utf16Ptr(s.Protocol))))
	procSetWindowTextW.Call(a.hRadioWG, uintptr(unsafe.Pointer(utf16Ptr(s.ProtoWG))))
	procSetWindowTextW.Call(a.hRadioMasq, uintptr(unsafe.Pointer(utf16Ptr(s.ProtoMasque))))
	if a.generating {
		procSetWindowTextW.Call(a.hBtnGen, uintptr(unsafe.Pointer(utf16Ptr(s.Cancel))))
	} else {
		procSetWindowTextW.Call(a.hBtnGen, uintptr(unsafe.Pointer(utf16Ptr(s.Generate))))
	}
	advTxt := s.AdvClosed
	if a.advOpen {
		advTxt = s.AdvOpen
	}
	procSetWindowTextW.Call(a.hBtnAdv, uintptr(unsafe.Pointer(utf16Ptr(advTxt))))
	procSetWindowTextW.Call(a.hBtnLang, uintptr(unsafe.Pointer(utf16Ptr(s.LangToggle))))

	procSetWindowTextW.Call(a.hLblMasqueEP, uintptr(unsafe.Pointer(utf16Ptr(s.MasqueEndpoint))))
	procSetWindowTextW.Call(a.hLblMasqueHost, uintptr(unsafe.Pointer(utf16Ptr(s.MasqueHost))))
	procSetWindowTextW.Call(a.hLblMasquePort, uintptr(unsafe.Pointer(utf16Ptr(s.MasquePort))))
	procSetWindowTextW.Call(a.hLblMasqueNet, uintptr(unsafe.Pointer(utf16Ptr(s.MasqueNet))))
	netCur, _, _ := procSendMessageW.Call(a.hComboMasqueNet, CB_GETCURSEL, 0, 0)
	netIdx := int(int32(netCur))
	if netIdx < 0 {
		netIdx = 0
	}
	a.populateMasqueNetCombo(netIdx)
	a.populateMasqueEndpointCombo(netIdx == 1, true)

	procSetWindowTextW.Call(a.hLblDNS, uintptr(unsafe.Pointer(utf16Ptr(s.OptDNS))))
	procSetWindowTextW.Call(a.hLblMTU, uintptr(unsafe.Pointer(utf16Ptr(s.OptMTU))))
	procSetWindowTextW.Call(a.hLblAllowed, uintptr(unsafe.Pointer(utf16Ptr(s.OptAllowedIPs))))
	procSetWindowTextW.Call(a.hLblKeepalive, uintptr(unsafe.Pointer(utf16Ptr(s.OptKeepalive))))
	procSetWindowTextW.Call(a.hLblDevType, uintptr(unsafe.Pointer(utf16Ptr(s.OptDeviceType))))
	procSetWindowTextW.Call(a.hLblLocale, uintptr(unsafe.Pointer(utf16Ptr(s.OptLocale))))
	procSetWindowTextW.Call(a.hLblProxy, uintptr(unsafe.Pointer(utf16Ptr(s.OptProxy))))
	procSetWindowTextW.Call(a.hBtnReset, uintptr(unsafe.Pointer(utf16Ptr(s.Reset))))

	procSetWindowTextW.Call(a.hHistLabel, uintptr(unsafe.Pointer(utf16Ptr(s.History))))
	procSetWindowTextW.Call(a.hFmtLabel, uintptr(unsafe.Pointer(utf16Ptr(s.Format))))
	procSetWindowTextW.Call(a.hBtnCopy, uintptr(unsafe.Pointer(utf16Ptr(s.Copy))))
	procSetWindowTextW.Call(a.hBtnExport, uintptr(unsafe.Pointer(utf16Ptr(s.Export))))
	a.updateHistoryColumnHeaders()
	a.populateFormatCombo(a.comboProto, true)
	a.updateStatusBar()
}

func (a *App) onDestroy() {
	if a.genCancel != nil {
		a.genCancel()
		a.genCancel = nil
	}
	if a.uiFont != 0 {
		defaultGUI, _, _ := procGetStockObject.Call(DEFAULT_GUI_FONT)
		if a.uiFont != defaultGUI {
			procDeleteObject.Call(a.uiFont)
		}
		a.uiFont = 0
	}
	if a.monoFont != 0 {
		procDeleteObject.Call(a.monoFont)
		a.monoFont = 0
	}
	procPostQuitMessage.Call(0)
}

func editSubProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	if msg == WM_KEYDOWN && wParam == 'A' {
		ctrl, _, _ := procGetKeyState.Call(VK_CONTROL)
		if int16(ctrl) < 0 {
			procSendMessageW.Call(hwnd, EM_SETSEL, 0, ^uintptr(0))
			return 0
		}
	}
	if activeApp != nil && activeApp.origEditProc != 0 {
		r, _, _ := procCallWindowProcW.Call(activeApp.origEditProc, hwnd, uintptr(msg), wParam, lParam)
		return r
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
}

func mainWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	a := activeApp
	if a == nil {
		r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
		return r
	}

	switch msg {
	case WM_CREATE:
		a.onCreate(hwnd)
		return 0

	case WM_SIZE:
		a.layout()
		return 0

	case WM_GETMINMAXINFO:
		mmi := (*MINMAXINFO)(unsafe.Pointer(lParam))
		mmi.PtMinTrackSize.X = 720
		mmi.PtMinTrackSize.Y = 500
		return 0

	case WM_COMMAND:
		id := loword(wParam)
		code := hiword(wParam)
		switch {
		case id == idBtnGen && code == BN_CLICKED:
			a.onGenerate()
			return 0
		case (id == idRadioWG || id == idRadioMasq) && code == BN_CLICKED:
			a.onProtocolChange()
			return 0
		case id == idComboMasqueNet && code == CBN_SELCHANGE:
			a.populateMasqueEndpointCombo(a.selectedMasqueNetwork() == warp.MasqueNetworkH2, true)
			a.updateMasqueControlsVisibility(true)
			a.layout()
			return 0
		case id == idComboMasqueEP && code == CBN_SELCHANGE:
			a.updateMasqueControlsVisibility(true)
			a.layout()
			return 0
		case id == idComboMasqueEP && code == CBN_EDITCHANGE:
			a.updateMasqueControlsVisibility(false)
			a.layout()
			return 0
		case id == idBtnAdv && code == BN_CLICKED:
			a.onToggleAdv()
			return 0
		case id == idBtnReset && code == BN_CLICKED:
			a.resetOptions()
			return 0
		case id == idBtnLang && code == BN_CLICKED:
			a.onToggleLang()
			return 0
		case id == idBtnCopy && code == BN_CLICKED:
			a.onCopy()
			return 0
		case id == idBtnExport && code == BN_CLICKED:
			a.onExport()
			return 0
		case id == idComboFmt && code == CBN_SELCHANGE:
			a.onFormatChange()
			return 0
		}

	case WM_NOTIFY:
		hdr := (*NMHDR)(unsafe.Pointer(lParam))
		if hdr.IdFrom == idListHist && hdr.Code == LVN_ITEMCHANGED && !a.suppressSelect {
			nmlv := (*NMLISTVIEW)(unsafe.Pointer(lParam))
			if (nmlv.UOldState&LVIS_SELECTED) == 0 && (nmlv.UNewState&LVIS_SELECTED) != 0 {
				a.displayConfig(int(nmlv.IItem))
			}
			return 0
		}

	case WM_APP_GEN_PROGRESS:
		a.onGenProgress(int(wParam))
		return 0

	case WM_APP_GEN_DONE:
		a.onGenDone()
		return 0

	case WM_DESTROY:
		a.onDestroy()
		return 0
	}

	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
}
