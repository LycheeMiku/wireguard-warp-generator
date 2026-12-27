package win32

import (
	"syscall"
	"unsafe"
)

const qrViewClassName = "WarpQRView"

var (
	qrClassRegistered bool
	qrMatrices        = make(map[uintptr][][]bool)
	qrWndProcCB       uintptr
)

func registerQRViewClass(hInst uintptr) error {
	if qrClassRegistered {
		return nil
	}
	qrWndProcCB = syscall.NewCallback(qrViewWndProc)
	cursor, _, _ := procLoadCursorW.Call(0, IDC_ARROW)
	whiteBrush, _, _ := procGetStockObject.Call(WHITE_BRUSH)

	wc := WNDCLASSEXW{
		CbSize:        uint32(unsafe.Sizeof(WNDCLASSEXW{})),
		Style:         CS_HREDRAW | CS_VREDRAW,
		LpfnWndProc:   qrWndProcCB,
		HInstance:     hInst,
		HCursor:       cursor,
		HbrBackground: whiteBrush,
		LpszClassName: utf16Ptr(qrViewClassName),
	}
	r, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	if r == 0 {
		return err
	}
	qrClassRegistered = true
	return nil
}

// SetQRMatrix updates the QR matrix drawn by the WarpQRView control and repaints synchronously.
func SetQRMatrix(hwnd uintptr, matrix [][]bool) {
	qrMatrices[hwnd] = matrix
	procInvalidateRect.Call(hwnd, 0, 1)
	procUpdateWindow.Call(hwnd)
}

func qrViewWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	switch msg {
	case WM_PAINT:
		var ps PAINTSTRUCT
		hdc, _, _ := procBeginPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		if hdc != 0 {
			var rc RECT
			procGetClientRect.Call(hwnd, uintptr(unsafe.Pointer(&rc)))
			whiteBrush, _, _ := procGetStockObject.Call(WHITE_BRUSH)
			procFillRect.Call(hdc, uintptr(unsafe.Pointer(&rc)), whiteBrush)

			mat := qrMatrices[hwnd]
			n := len(mat)
			w := int(rc.Right - rc.Left)
			h := int(rc.Bottom - rc.Top)
			if n > 0 && w > 0 && h > 0 {
				minDim := w
				if h < minDim {
					minDim = h
				}
				scale := minDim / n
				if scale < 1 {
					scale = 1
				}
				drawSize := n * scale
				offX := int(rc.Left) + (w-drawSize)/2
				offY := int(rc.Top) + (h-drawSize)/2
				blackBrush, _, _ := procGetStockObject.Call(BLACK_BRUSH)

				var cell RECT
				for r := 0; r < n; r++ {
					row := mat[r]
					y := int32(offY + r*scale)
					for c := 0; c < len(row); c++ {
						if !row[c] {
							continue
						}
						x := int32(offX + c*scale)
						cell.Left = x
						cell.Top = y
						cell.Right = x + int32(scale)
						cell.Bottom = y + int32(scale)
						procFillRect.Call(hdc, uintptr(unsafe.Pointer(&cell)), blackBrush)
					}
				}
			}
			procEndPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		}
		return 0

	case WM_DESTROY:
		delete(qrMatrices, hwnd)
		return 0
	}

	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
}
