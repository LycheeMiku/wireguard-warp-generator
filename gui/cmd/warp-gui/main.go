package main

import (
	"os"
	"runtime"

	"wireguard-warp-generator/gui/internal/i18n"
	"wireguard-warp-generator/gui/internal/warp"
	"wireguard-warp-generator/gui/internal/win32"
)

func main() {
	runtime.LockOSThread()

	ccMaj, ccMin, err := win32.InitComCtlV5()
	if err != nil {
		os.Exit(1)
	}
	lang := i18n.DetectSystemLang(win32.GetUserDefaultUILanguage())
	client := warp.NewClient()
	app := win32.NewApp(client, lang, ccMaj, ccMin)
	if err := app.Run(); err != nil {
		os.Exit(1)
	}
}
