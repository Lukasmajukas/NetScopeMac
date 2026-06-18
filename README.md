# NetScope for macOS

The desktop counterpart to **NetScope for iPhone** (`../NetScopeiOS/`). A local-network &
Wi-Fi scanner that runs a small web dashboard and shows it inside a native app window.

## Pieces
- **`netscope.py`** — the scanner + dashboard. Runs a local web server
  (http://127.0.0.1:8765) showing your Wi-Fi connection (band, channel, generation, signal,
  security), nearby networks grouped by band, discovered LAN devices (via `arp` / `ping` /
  `nmap` / `system_profiler`), vendor + "possibly iPhone" guesses, and an internet speed test.
- **`main.swift`** — a native AppKit app that launches `netscope.py` and hosts the dashboard
  in a `WKWebView` (its own Dock icon, menu bar and window — no Terminal, no browser).
- **`icongen.swift`** — generates the app icon.
- **`build_app.sh`** — compiles `main.swift` with `swiftc` (no Xcode needed), bundles
  `netscope.py`, builds the icon, **self-signs with a stable identity** (so the macOS
  "Local Network" grant survives rebuilds), packages `NetScope.dmg`, and installs to
  `/Applications`.
- **`Launch NetScope.command`** — double-click launcher that runs the scanner under Terminal,
  which (unlike the self-signed app) *can* hold the Local Network permission needed to read
  MAC addresses (and thus vendors + device guesses).

## Build / run
```bash
bash build_app.sh            # builds + installs /Applications/NetScope.app and NetScope.dmg
# or, for full features (MAC addresses) without building the app:
./"Launch NetScope.command"
```
Requires macOS + system Python 3 (`/usr/bin/python3`). On first run, allow the
"find devices on your local network" prompt.

## Why two NetScopes?
iOS forbids the shell tools, ARP/ping sweeps, MAC visibility and Wi-Fi scanning this app
uses, so the iPhone version (`../NetScopeiOS/`) implements only what iOS allows. Same name
and palette, different capabilities, **no shared code**.

> All paths in `build_app.sh` and `Launch NetScope.command` are resolved relative to the
> script's own location, so this whole folder can be moved as a unit.
