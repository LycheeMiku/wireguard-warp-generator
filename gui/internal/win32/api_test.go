package win32

import (
	"testing"
	"unsafe"
)

func TestStructLayouts(t *testing.T) {
	checks := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"INITCOMMONCONTROLSEX", unsafe.Sizeof(INITCOMMONCONTROLSEX{}), 8},
		{"DLLVERSIONINFO", unsafe.Sizeof(DLLVERSIONINFO{}), 20},
		{"POINT", unsafe.Sizeof(POINT{}), 8},
		{"RECT", unsafe.Sizeof(RECT{}), 16},
		{"MINMAXINFO", unsafe.Sizeof(MINMAXINFO{}), 40},
		{"MSG", unsafe.Sizeof(MSG{}), 48},
		{"PAINTSTRUCT", unsafe.Sizeof(PAINTSTRUCT{}), 72},
		{"WNDCLASSEXW", unsafe.Sizeof(WNDCLASSEXW{}), 80},
		{"LOGFONTW", unsafe.Sizeof(LOGFONTW{}), 92},
		{"NONCLIENTMETRICSW", unsafe.Sizeof(NONCLIENTMETRICSW{}), 504},
		{"NMHDR", unsafe.Sizeof(NMHDR{}), 24},
		{"NMLISTVIEW", unsafe.Sizeof(NMLISTVIEW{}), 64},
		{"LVCOLUMNW", unsafe.Sizeof(LVCOLUMNW{}), 56},
		{"LVITEMW", unsafe.Sizeof(LVITEMW{}), 88},
		{"OPENFILENAMEW", unsafe.Sizeof(OPENFILENAMEW{}), 152},
		{"LVITEMW.PszText offset", unsafe.Offsetof(LVITEMW{}.PszText), 24},
		{"LVCOLUMNW.PszText offset", unsafe.Offsetof(LVCOLUMNW{}.PszText), 16},
		{"NMLISTVIEW.IItem offset", unsafe.Offsetof(NMLISTVIEW{}.IItem), 24},
		{"NMLISTVIEW.UNewState offset", unsafe.Offsetof(NMLISTVIEW{}.UNewState), 32},
		{"OPENFILENAMEW.LpstrFile offset", unsafe.Offsetof(OPENFILENAMEW{}.LpstrFile), 48},
		{"OPENFILENAMEW.Flags offset", unsafe.Offsetof(OPENFILENAMEW{}.Flags), 96},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %d, want %d", c.name, c.got, c.want)
		}
	}
}

func TestInitComCtlV5(t *testing.T) {
	major, minor, err := InitComCtlV5()
	if err != nil {
		t.Fatalf("InitComCtlV5 failed: %v", err)
	}
	t.Logf("Loaded comctl32.dll version: %d.%d", major, minor)
	if major != 5 || minor != 82 {
		t.Fatalf("expected Common Controls v5.82, got %d.%d", major, minor)
	}
}
