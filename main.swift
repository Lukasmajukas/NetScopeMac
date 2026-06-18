// NetScope.app — native window that hosts the NetScope dashboard.
//
// It launches the bundled Python scanner (netscope.py) as a local web server
// on a private port, then shows that dashboard inside a WKWebView. The app has
// its own Dock icon, menu bar and window — no Terminal, no browser.

import Cocoa
import WebKit
import Network

final class AppDelegate: NSObject, NSApplicationDelegate, WKNavigationDelegate {
    var window: NSWindow!
    var webView: WKWebView!
    var server: Process?
    var portFile = ""
    var arpFile = ""
    var arpTimer: Timer?
    var browser: NWBrowser?
    let bg = NSColor(red: 0.039, green: 0.055, blue: 0.086, alpha: 1) // #0a0e16

    func applicationDidFinishLaunching(_ note: Notification) {
        buildMenu()
        buildWindow()
        triggerLocalNetworkPrompt()
        startArpFeeder()
        startServer()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ s: NSApplication) -> Bool { true }
    func applicationWillTerminate(_ note: Notification) {
        server?.terminate()
        arpTimer?.invalidate()
        try? FileManager.default.removeItem(atPath: arpFile)
    }

    // MARK: - Local Network permission plumbing
    //
    // macOS 26+ redacts MAC addresses from the ARP table for processes without
    // the Local Network permission — and the grant doesn't reliably reach our
    // python child. So (a) browsing Bonjour briefly at launch makes macOS bind
    // the permission prompt/grant to THIS binary, and (b) the app itself reads
    // `arp -a -n` every few seconds into a temp file that the scanner merges in.
    func triggerLocalNetworkPrompt() {
        let b = NWBrowser(for: .bonjour(type: "_services._dns-sd._udp", domain: nil),
                          using: NWParameters())
        b.start(queue: .main)
        browser = b
        DispatchQueue.main.asyncAfter(deadline: .now() + 10) { [weak self] in
            self?.browser?.cancel()
            self?.browser = nil
        }
    }

    func startArpFeeder() {
        arpFile = NSTemporaryDirectory() + "netscope-arp-\(getpid()).txt"
        let dump = { [arpFile] in
            DispatchQueue.global(qos: .utility).async {
                let p = Process()
                p.executableURL = URL(fileURLWithPath: "/usr/sbin/arp")
                p.arguments = ["-a", "-n"]
                let out = Pipe()
                p.standardOutput = out
                p.standardError = Pipe()
                guard (try? p.run()) != nil else { return }
                let data = out.fileHandleForReading.readDataToEndOfFile()
                p.waitUntilExit()
                if !data.isEmpty {
                    try? data.write(to: URL(fileURLWithPath: arpFile))
                }
            }
        }
        dump()
        arpTimer = Timer.scheduledTimer(withTimeInterval: 3, repeats: true) { _ in dump() }
    }

    // MARK: - Window + web view
    func buildWindow() {
        let frame = NSRect(x: 0, y: 0, width: 1080, height: 760)
        window = NSWindow(contentRect: frame,
                          styleMask: [.titled, .closable, .miniaturizable, .resizable],
                          backing: .buffered, defer: false)
        window.title = "NetScope"
        window.minSize = NSSize(width: 840, height: 560)
        window.backgroundColor = bg
        window.setFrameAutosaveName("NetScopeMainWindow")
        window.center()

        webView = WKWebView(frame: frame, configuration: WKWebViewConfiguration())
        webView.navigationDelegate = self
        webView.autoresizingMask = [.width, .height]
        if #available(macOS 12.0, *) { webView.underPageBackgroundColor = bg }
        window.contentView = webView
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        showSplash("Starting NetScope…")
    }

    func showSplash(_ msg: String) {
        let html = """
        <html><head><meta name='viewport' content='width=device-width,initial-scale=1'>
        <style>html,body{height:100%;margin:0}
        body{background:#0a0e16;color:#8a96ad;display:flex;flex-direction:column;gap:16px;
        align-items:center;justify-content:center;text-align:center;
        font:14px -apple-system,BlinkMacSystemFont,sans-serif}
        .s{width:30px;height:30px;border:3px solid #232d44;border-top-color:#5b9dff;
        border-radius:50%;animation:spin .8s linear infinite}
        @keyframes spin{to{transform:rotate(360deg)}}
        .t{color:#e7ecf6;font-weight:600;font-size:17px}</style></head>
        <body><div class='s'></div><div class='t'>\(msg)</div>
        <div>Reading Wi-Fi and discovering devices…</div></body></html>
        """
        webView.loadHTMLString(html, baseURL: nil)
    }

    // MARK: - Python scanner subprocess
    func startServer() {
        let py = "/usr/bin/python3"
        guard let script = Bundle.main.path(forResource: "netscope", ofType: "py") else {
            showSplash("Could not find netscope.py in the app bundle."); return
        }
        guard FileManager.default.fileExists(atPath: py) else {
            showSplash("Python 3 is required.\n/usr/bin/python3 was not found."); return
        }
        portFile = NSTemporaryDirectory() + "netscope-\(getpid()).url"
        try? FileManager.default.removeItem(atPath: portFile)

        let p = Process()
        p.executableURL = URL(fileURLWithPath: py)
        p.arguments = [script, "--no-open", "--port", "8765",
                       "--port-file", portFile, "--arp-file", arpFile]
        var env = ProcessInfo.processInfo.environment
        env["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin:" + (env["PATH"] ?? "")
        p.environment = env
        do { try p.run() } catch {
            showSplash("Failed to start the scanner:\n\(error.localizedDescription)"); return
        }
        server = p

        // Wait for the scanner to report its URL, then load it.
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }
            for _ in 0..<150 {                    // up to ~15s
                if let s = try? String(contentsOfFile: self.portFile, encoding: .utf8),
                   s.contains("http"),
                   let url = URL(string: s.trimmingCharacters(in: .whitespacesAndNewlines)) {
                    // ignore any cached page from a previous app version (same URL)
                    let req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData)
                    DispatchQueue.main.async { self.webView.load(req) }
                    return
                }
                usleep(100_000)
            }
            DispatchQueue.main.async { self.showSplash("The scanner did not start in time.") }
        }
    }

    // MARK: - Menu
    func buildMenu() {
        let main = NSMenu()

        let appItem = NSMenuItem(); main.addItem(appItem)
        let appMenu = NSMenu(); appItem.submenu = appMenu
        appMenu.addItem(withTitle: "About NetScope",
                        action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "Hide NetScope", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        appMenu.addItem(withTitle: "Quit NetScope", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")

        let editItem = NSMenuItem(); main.addItem(editItem)
        let edit = NSMenu(title: "Edit"); editItem.submenu = edit
        edit.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        edit.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        edit.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")

        let viewItem = NSMenuItem(); main.addItem(viewItem)
        let view = NSMenu(title: "View"); viewItem.submenu = view
        view.addItem(withTitle: "Rescan", action: #selector(rescan), keyEquivalent: "r")

        NSApp.mainMenu = main
    }

    @objc func rescan() {
        // Trigger the dashboard's own rescan if loaded, else reload the page.
        webView.evaluateJavaScript("typeof rescan==='function' ? (rescan(),1) : 0") { r, _ in
            if (r as? Int) != 1 { self.webView.reload() }
        }
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.regular)
app.run()
