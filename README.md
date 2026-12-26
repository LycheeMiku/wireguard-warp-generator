# WARP Config Generator

Generate WireGuard and MASQUE configurations for Cloudflare WARP.

## Windows GUI

Standalone single-file Windows executable (`warp-gui.exe`). Download from [Releases](https://github.com/LycheeMiku/wireguard-warp-generator/releases).

Features:
- WireGuard and MASQUE protocol support
- Export formats: WireGuard (`.conf`), Shadowrocket (`wg://`, `masque://`), Clash/Mihomo (`.yaml`), and usque (`.json`)
- QR code generation for mobile import (WireGuard and Shadowrocket)
- One-click copy, file export, and session history
- Config names with expiration dates
- Chinese and English UI
- Optional advanced settings (DNS, MTU, Allowed IPs, Keepalive, Device Type, Locale, Proxy)
- Automatic rate-limit handling

Build from source:
```bash
cd gui
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-H=windowsgui -s -w" -o ../warp-gui.exe ./cmd/warp-gui
```

## Web App

[https://lanrat.github.io/wireguard-warp-generator/](https://lanrat.github.io/wireguard-warp-generator/)

Browser-based WireGuard config generator with QR code export and customizable options.

## Shell Script

Command-line tool for generating WARP WireGuard configs. See [scripts/README.md](scripts/README.md).

```bash
./scripts/warp-register.sh > warp.conf
./scripts/warp-register.sh --qr --info > warp.conf
```
