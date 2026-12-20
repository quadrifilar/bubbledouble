# BubbleDouble

**Fail-closed Windows network isolation** built on **Go + Wails v2 + sing-box (Wintun) + Windows Filtering Platform (WFP)**.

BubbleDouble forces Windows traffic through an isolated TUN tunnel with a static, boot-time WFP default-deny kill-switch so target applications (such as Antigravity) can never leak the home IP—even across process crashes, helper/child processes, DNS spoofing, or OS reboots.

## Highlights

- **Zero-leak WFP Kill-Switch (`fwpuclnt.dll`)** — dedicated high-priority WFP Sublayer with both `BOOTTIME` and `PERSISTENT` default-deny filters; does not damage built-in Windows Firewall rules and rolls back atomically.
- **System-wide TUN via `sing-box` + `wintun.dll`** — catches all helper processes, sub-shells (`git`, `node`, `python`, `language_server`), and MSIX/Electron updates automatically.
- **Built-in Retrying SOCKS5 Relay** — runs inside `bubbled-svc.exe` (no `gost`, no Python, no `.vbs`/`.cmd` wrappers), handles transient `Connection refused` bursts with backoff, fails fast on bad credentials, and keeps SSE streams alive without idle timeouts.
- **Watchdog & Gatekeeper** — performs full SOCKS5 auth + `CONNECT` + TUN/WFP health probes every 2s, terminates the entire Antigravity process tree on failure, and blocks launching Antigravity when unhealthy.
- **Encrypted Secrets (Windows DPAPI)** — proxy credentials and VPN subscription tokens are encrypted with `CryptProtectData` (`CRYPTPROTECT_LOCAL_MACHINE`) and locked down via DACL (`SYSTEM` + `Administrators`).
- **VLESS / PaperVPN & Telegram Routing** — imports PaperVPN/Happ subscriptions or `vless://` URIs, routes Telegram strictly through VLESS (native `sing-box` or optional `xray.exe` fallback for `xhttp`), and supports `all_proxy` / `split_vless` modes + optional proxy `detour`.
- **Wails v2 Desktop UI + Native Windows Tray** — dark-mode WebView2 client running as a standard user over Named Pipe IPC (`\\.\pipe\bubbledouble`), with one-line pre-validated proxy updates, `doctor` diagnostics, live Clash API routing table, and log viewer.

## Architecture & Docs

- [Architecture.md](Architecture.md) — full technical specification and threat model
- [docs/TESTING-VM.md](docs/TESTING-VM.md) — clean Windows 11 / Server 2025 VM verification checklist
- [docs/DEPLOY-AGENT-PROMPT.md](docs/DEPLOY-AGENT-PROMPT.md) — step-by-step deployment & verification runbook

## Repository Structure

```text
bubbledouble/
├── cmd/
│   ├── bubbled-svc/      # Windows Service (LocalSystem): WFP, relay, sing-box/xray, Watchdog, IPC
│   └── bubbled-ctl/      # CLI & Gatekeeper (set-proxy, import-vless, doctor, launch-antigravity, emergency-reset)
├── internal/
│   ├── bridge/           # Built-in loopback SOCKS5 + diagnostic HTTP relay with retries
│   ├── config/           # Non-secret config persistence & security invariant validation
│   ├── doctor/           # Multi-layer diagnostics (SOCKS5, TUN, WFP, DNS spoofing, Clash API audit)
│   ├── ipc/              # Named Pipe JSON-RPC server/client
│   ├── logging/          # Rotating UTF-8 (no BOM) logger with automatic secret redaction
│   ├── secrets/          # Windows DPAPI encryption + restrictive DACL
│   ├── service/          # Service orchestrator + VPS RDP test-mode detector
│   ├── singbox/          # sing-box 1.14+ config generator, Windows Job Object runner, Clash API, xray fallback
│   ├── subscription/     # PaperVPN / Happ / VLESS subscription fetcher & parser
│   ├── watchdog/         # Health probe loop & Windows process-tree terminator
│   └── wfp/              # Pure-Go (no CGO) Win64 WFP bindings
├── pkg/
│   ├── api/              # Shared DTOs & proxy parser
│   └── ipcclient/        # Reusable IPC client for UI/tools
├── ui/                   # Wails v2 Desktop UI + native Win32 system tray
├── installer/            # Inno Setup 6 installer script
└── docs/                 # VM acceptance & deploy runbooks
```

## Building from Source (Linux or Windows, Zero CGO)

Requirements: **Go 1.24+**, **Node.js 22+**.

```bash
# Run unit tests
make test

# Cross-compile Windows service & CLI (dist/bubbled-svc.exe, dist/bubbled-ctl.exe)
make build-windows

# Build frontend & Wails v2 Windows GUI (dist/bubbled-ui.exe)
make build-ui
```

### Runtime Core Dependencies (Not Committed to Git)

Place these official Windows `amd64` binaries in `C:\Program Files\BubbleDouble\core\` (or `dist\core\` before building the installer):
1. `sing-box.exe` (`v1.12+` / `v1.14+` from [SagerNet/sing-box](https://github.com/SagerNet/sing-box/releases))
2. `wintun.dll` (`amd64` from [wintun.net](https://www.wintun.net/))
3. *(Optional, only for `xhttp` VLESS transports)* `xray.exe` from [XTLS/Xray-core](https://github.com/XTLS/Xray-core/releases)

## Quick Start on Windows (Administrator)

```powershell
# 1. Install and start service (use --test-allow-rdp ONLY on remote VPS test benches)
.\bubbled-svc.exe install
sc.exe start BubbleDoubleSvc

# 2. Verify & atomically apply your SOCKS5 proxy
.\bubbled-ctl.exe set-proxy "user:pass@<PROXY_IP>:<PROXY_PORT>"

# 3. Run layered diagnostics
.\bubbled-ctl.exe doctor

# 4. Launch Antigravity through Gatekeeper
.\bubbled-ctl.exe launch-antigravity

# Optional: import PaperVPN / VLESS subscription for Telegram
.\bubbled-ctl.exe import-vless "<SUBSCRIPTION_URL_OR_VLESS_URI>"
.\bubbled-ctl.exe select-vless vless-1

# Emergency rollback (strips WFP sublayer even if service is dead)
.\bubbled-ctl.exe emergency-reset
```

## License

[MIT](LICENSE). External core binaries (`sing-box`, `wintun`, `xray`) remain under their respective licenses.
