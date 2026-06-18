
#!/usr/bin/env python3
"""
NetScope — a friendly local network & Wi-Fi scanner for macOS.

Runs a small web dashboard on http://127.0.0.1:8765 that shows:
  • Your current Wi-Fi connection (band, channel, Wi-Fi generation, signal, security)
  • Nearby Wi-Fi networks grouped by band
  • Every device on your local network (IP, MAC, vendor, hostname, type)

No installation needed — uses only the Python standard library and built-in
macOS tools (system_profiler, ifconfig, arp, ping). Optionally uses `nmap`
if you run it with sudo, for a faster/more complete device sweep.

Usage:
    python3 netscope.py

Then your browser opens automatically. Press Ctrl+C in the terminal to stop.
"""

import concurrent.futures
import csv
import http.client
import io
import ipaddress
import json
import os
import re
import socket
import ssl
import statistics
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 8765
PING_WORKERS = 1024
PING_WAIT_MS = "500"          # per-host reply wait (macOS ping -W is milliseconds)
MAX_HOSTS = 8192              # safety cap on subnet size to sweep

# ---------------------------------------------------------------------------
# OUI (MAC prefix) -> vendor.  Best-effort, offline. Covers common consumer,
# IoT and networking brands.  Many modern phones/laptops use *randomised*
# private MACs (detected separately), so a blank vendor is normal.
# ---------------------------------------------------------------------------
OUI = {
    # Apple (a small sample of its many ranges)
    "00:03:93": "Apple", "00:0A:27": "Apple", "00:17:F2": "Apple",
    "00:1B:63": "Apple", "00:1E:C2": "Apple", "00:25:00": "Apple",
    "00:26:BB": "Apple", "3C:07:54": "Apple", "60:3E:5F": "Apple",
    "A4:83:E7": "Apple", "AC:BC:32": "Apple", "F0:18:98": "Apple",
    "F4:0F:24": "Apple", "DC:A9:04": "Apple", "8C:85:90": "Apple",
    "B8:E6:0C": "Apple", "C8:69:CD": "Apple",
    # Samsung
    "00:12:FB": "Samsung", "00:1A:8A": "Samsung", "5C:0A:5B": "Samsung",
    "78:1F:DB": "Samsung", "8C:77:12": "Samsung", "E8:50:8B": "Samsung",
    # Google / Nest
    "00:1A:11": "Google", "3C:5A:B4": "Google", "DA:A1:19": "Google",
    "F4:F5:D8": "Google", "F4:F5:E8": "Google",
    # Amazon (Echo / Fire / Ring)
    "00:FC:8B": "Amazon", "44:65:0D": "Amazon", "68:37:E9": "Amazon",
    "FC:65:DE": "Amazon", "F0:27:2D": "Amazon",
    # Microsoft (Surface / Xbox)
    "00:12:5A": "Microsoft", "28:18:78": "Microsoft", "7C:1E:52": "Microsoft",
    # Espressif (ESP8266/ESP32 — DIY IoT)
    "24:0A:C4": "Espressif IoT", "30:AE:A4": "Espressif IoT",
    "84:CC:A8": "Espressif IoT", "A4:CF:12": "Espressif IoT",
    "C8:2B:96": "Espressif IoT", "EC:FA:BC": "Espressif IoT",
    # Raspberry Pi
    "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi", "28:CD:C1": "Raspberry Pi",
    # Networking gear
    "00:18:0A": "Cisco Meraki", "00:0C:29": "VMware", "00:50:56": "VMware",
    "18:E8:29": "Ubiquiti", "24:5A:4C": "Ubiquiti", "74:AC:B9": "Ubiquiti",
    "FC:EC:DA": "Ubiquiti", "B4:FB:E4": "Ubiquiti",
    "00:14:BF": "Cisco/Linksys", "C0:56:27": "Belkin",
    "50:C7:BF": "TP-Link", "C0:25:E9": "TP-Link", "EC:08:6B": "TP-Link",
    "A0:63:91": "Netgear", "C4:04:15": "Netgear", "20:E5:2A": "Netgear",
    "00:1D:73": "Aruba", "94:B4:0F": "Aruba", "D8:C7:C8": "Aruba",
    # Printers
    "00:1B:78": "HP", "3C:D9:2B": "HP", "9C:B6:54": "HP", "B0:5A:DA": "HP",
    "00:00:48": "Epson", "00:26:AB": "Epson",
    "00:1E:8F": "Canon", "00:BB:C1": "Canon",
    "00:1B:A9": "Brother", "30:05:5C": "Brother",
    # Media / smart home
    "00:0E:58": "Sonos", "5C:AA:FD": "Sonos", "B8:E9:37": "Sonos",
    "B0:A7:37": "Roku", "CC:6D:A0": "Roku", "DC:3A:5E": "Roku",
    "00:17:88": "Philips Hue", "00:04:20": "Sonos",
    "18:B4:30": "Nest", "64:16:66": "Nest",
    # PC makers
    "00:21:9B": "Dell", "18:03:73": "Dell", "B8:CA:3A": "Dell",
    "00:1E:68": "Intel", "3C:A9:F4": "Intel", "A0:88:69": "Intel",
    "B4:B6:86": "HP Inc", "00:16:CE": "Lenovo", "54:EE:75": "Lenovo",
    "00:1C:62": "LG", "00:E0:91": "LG", "10:68:3F": "LG",
    "00:13:A9": "Sony", "00:24:BE": "Sony", "FC:F1:52": "Sony",
}


def run(cmd, timeout=20):
    """Run a command, return stdout (str) or '' on failure."""
    try:
        return subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout).stdout
    except Exception:
        return ""


# ---------------------------------------------------------------------------
# Interface / subnet discovery
# ---------------------------------------------------------------------------
def wifi_interface():
    """Return the Wi-Fi device name (e.g. 'en0'), or None."""
    out = run(["networksetup", "-listallhardwareports"])
    dev = None
    is_wifi = False
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("Hardware Port:"):
            is_wifi = "Wi-Fi" in line or "AirPort" in line
        elif line.startswith("Device:") and is_wifi:
            return line.split(":", 1)[1].strip()
    return dev


def iface_ipv4(iface):
    """Return (ip, prefix_len) for an interface, or (None, None)."""
    out = run(["ifconfig", iface])
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+) netmask (0x[0-9a-fA-F]+)", out)
    if not m:
        return None, None
    ip = m.group(1)
    mask = int(m.group(2), 16)
    prefix = bin(mask).count("1")
    return ip, prefix


def gateway_for(iface):
    out = run(["route", "-n", "get", "-ifscope", iface, "default"]) or run(
        ["netstat", "-rn", "-f", "inet"])
    m = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", out)
    if m:
        return m.group(1)
    # fall back: parse ipconfig summary
    summ = run(["ipconfig", "getsummary", iface])
    m = re.search(r"Router : (\d+\.\d+\.\d+\.\d+)", summ)
    return m.group(1) if m else None


def pick_interface():
    """Prefer Wi-Fi; fall back to any active private-IP interface."""
    wifi = wifi_interface()
    if wifi:
        ip, prefix = iface_ipv4(wifi)
        if ip:
            return wifi, ip, prefix
    # fall back: scan en0..en9 for a private address
    for n in range(0, 10):
        iface = f"en{n}"
        ip, prefix = iface_ipv4(iface)
        if ip and ipaddress.ip_address(ip).is_private:
            return iface, ip, prefix
    return None, None, None


# ---------------------------------------------------------------------------
# Device discovery
# ---------------------------------------------------------------------------
def ping(ip):
    r = subprocess.run(["ping", "-c", "1", "-W", PING_WAIT_MS, ip],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return ip, r.returncode == 0


# Set via --arp-file: a snapshot of `arp -a -n` maintained by the NetScope app
# binary, which holds the macOS Local Network permission. On macOS 26+ that
# permission doesn't reliably reach this python child, and without it the OS
# redacts every MAC address from the ARP table — so we merge both views.
ARP_FILE = None


def arp_text(after=None):
    """Raw ARP output: our own `arp -a -n` plus the app-fed snapshot.

    If `after` is given, wait (briefly) until the snapshot is newer than that
    timestamp, so a full sweep reads ARP entries created by its own pings.
    """
    out = run(["arp", "-a", "-n"])
    if ARP_FILE:
        if after and os.path.exists(ARP_FILE):
            deadline = time.time() + 6
            while time.time() < deadline:
                try:
                    if os.path.getmtime(ARP_FILE) >= after:
                        break
                except OSError:
                    pass
                time.sleep(0.3)
        try:
            with open(ARP_FILE, encoding="utf-8", errors="replace") as f:
                out += "\n" + f.read()
        except OSError:
            pass
    return out


def read_arp(network, after=None):
    """Map of ip -> normalised MAC for entries inside `network`."""
    out = arp_text(after)
    macs = {}
    for ip, mac in re.findall(r"\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-fA-F:]+)", out):
        try:
            addr = ipaddress.ip_address(ip)
            # skip the subnet broadcast pseudo-entry (ff:ff:ff:ff:ff:ff)
            if addr in network and addr != network.broadcast_address \
                    and normalise_mac(mac) != "ff:ff:ff:ff:ff:ff":
                macs[ip] = normalise_mac(mac)
        except ValueError:
            pass
    return macs


def normalise_mac(mac):
    parts = mac.lower().split(":")
    if len(parts) != 6:
        return mac.lower()
    return ":".join(p.zfill(2) for p in parts)


def is_random_mac(mac):
    """True if the locally-administered bit is set (private/randomised)."""
    try:
        first = int(mac.split(":")[0], 16)
        return bool(first & 0x02)
    except (ValueError, IndexError):
        return False


# Full OUI database loaded lazily from nmap's bundled file (~52k vendors), if
# present.  Gives near-complete offline vendor coverage; falls back to the small
# curated OUI dict above.
_OUI_DB = None
NMAP_OUI_PATHS = [
    "/opt/homebrew/share/nmap/nmap-mac-prefixes",
    "/usr/local/share/nmap/nmap-mac-prefixes",
    "/usr/share/nmap/nmap-mac-prefixes",
]


def load_oui_db():
    global _OUI_DB
    if _OUI_DB is not None:
        return _OUI_DB
    db = {}
    for path in NMAP_OUI_PATHS:
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    prefix, _, vendor = line.partition(" ")
                    if len(prefix) >= 6 and vendor:
                        db[prefix[:6].upper()] = vendor.strip()
            break  # first file found wins
        except OSError:
            continue
    _OUI_DB = db
    return db


def vendor_for(mac):
    if not mac or len(mac.split(":")) != 6:
        return ""
    parts = mac.split(":")[:3]
    pretty = ":".join(parts).upper()           # 'BC:0F:F3'
    if pretty in OUI:                          # curated short names win
        return OUI[pretty]
    return load_oui_db().get("".join(parts).upper(), "")


def reverse_dns(ip):
    try:
        name = socket.gethostbyaddr(ip)[0]
        # trim trailing domain noise, keep it short and friendly
        return name.rstrip(".")
    except Exception:
        return ""


def resolve_names(ips, budget=3.0):
    """Reverse-DNS a list of IPs, but never block longer than `budget` seconds.

    macOS's gethostbyaddr ignores socket timeouts and can hang for seconds on
    addresses with no PTR record, so we collect whatever resolves within the
    deadline and abandon stragglers (their threads finish on their own).
    """
    names = {ip: "" for ip in ips}
    if not ips:
        return names
    socket.setdefaulttimeout(0.5)
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=128)
    futs = {ex.submit(reverse_dns, ip): ip for ip in ips}
    try:
        for fut in concurrent.futures.as_completed(futs, timeout=budget):
            try:
                names[futs[fut]] = fut.result()
            except Exception:
                pass
    except concurrent.futures.TimeoutError:
        pass
    ex.shutdown(wait=False)  # don't wait on slow-failing lookups
    return names


def classify(vendor, hostname, is_gateway, is_self):
    """Return (type_key, label). type_key selects the UI icon."""
    v = (vendor or "").lower()
    h = (hostname or "").lower()
    if is_gateway:
        return "router", "Router / Gateway"
    if is_self:
        return "self", "This Mac"
    text = v + " " + h
    if any(k in text for k in ("iphone", "ipad", "android", "pixel", "galaxy", "phone")):
        return "phone", "Phone / Tablet"
    if any(k in v for k in ("hp", "epson", "canon", "brother")) or "print" in h or "laserjet" in h:
        return "printer", "Printer"
    if any(k in v for k in ("ubiquiti", "aruba", "cisco", "meraki", "netgear",
                            "tp-link", "linksys", "belkin")):
        return "network", "Network gear"
    if any(k in v for k in ("sonos", "roku", "philips hue", "samsung", "lg", "sony", "vizio")) \
            or any(k in h for k in ("tv", "roku", "sonos", "appletv", "chromecast")):
        return "media", "Media / TV"
    if any(k in v for k in ("espressif", "raspberry", "nest", "ring", "amazon", "google")) \
            or any(k in h for k in ("esp", "nest", "ring", "echo")):
        return "iot", "Smart home / IoT"
    if any(k in v for k in ("apple", "dell", "intel", "lenovo", "microsoft", "vmware")) \
            or any(k in h for k in ("macbook", "imac", "mac", "pc", "desktop", "laptop")):
        return "computer", "Computer"
    return "unknown", "Unknown device"


def guess_device(vendor, hostname, rnd, kind):
    """Best-effort guess at what a device actually is.

    Returns (guess, confidence, why).  Hostname patterns are the strongest
    signal ("likely"); vendor hints and the randomised-MAC trend are weaker
    ("possibly") and only shown for otherwise-unknown devices.  A private
    (randomised) MAC alone still suggests a modern phone/tablet/laptop, since
    iOS 14+, Android 10+ and recent macOS/Windows randomise by default.
    """
    h = (hostname or "").lower()
    v = (vendor or "").lower()

    host_patterns = [
        ("iphone", "iPhone"), ("ipad", "iPad"), ("ipod", "iPod"),
        ("macbook", "MacBook"), ("imac", "iMac"),
        ("mac-mini", "Mac mini"), ("macmini", "Mac mini"),
        ("mac-studio", "Mac Studio"),
        ("apple-tv", "Apple TV"), ("appletv", "Apple TV"),
        ("homepod", "HomePod"), ("watch", "Apple Watch"),
        ("pixel", "Google Pixel phone"), ("galaxy", "Samsung Galaxy phone"),
        ("oneplus", "OnePlus phone"), ("xiaomi", "Xiaomi phone"),
        ("android", "Android device"),
        ("thinkpad", "Lenovo ThinkPad laptop"), ("surface", "Microsoft Surface"),
        ("playstation", "PlayStation"), ("ps5", "PlayStation 5"),
        ("ps4", "PlayStation 4"), ("xbox", "Xbox"),
        ("nintendo", "Nintendo Switch"), ("switch", "Nintendo Switch"),
        ("chromecast", "Chromecast"), ("firetv", "Fire TV"), ("fire-tv", "Fire TV"),
        ("shield", "NVIDIA Shield"), ("kindle", "Kindle"), ("echo", "Amazon Echo"),
        ("sonos", "Sonos speaker"), ("roku", "Roku"), ("bravia", "Sony TV"),
        ("smarttv", "Smart TV"),
        ("nest", "Nest device"), ("ring", "Ring camera / doorbell"),
        ("hue", "Philips Hue bridge"), ("roomba", "Robot vacuum"),
        ("synology", "Synology NAS"), ("qnap", "QNAP NAS"),
        ("eero", "eero mesh router"), ("tesla", "Tesla"),
        ("laserjet", "HP LaserJet printer"), ("printer", "Printer"),
        ("raspberry", "Raspberry Pi"),
        ("esp32", "ESP32 smart device"), ("esp8266", "ESP8266 smart device"),
    ]
    for pat, label in host_patterns:
        if pat in h:
            return label, "likely", f"its network name contains “{pat}”"
    if h.startswith("desktop-") or h.startswith("laptop-"):
        return ("Windows PC", "likely",
                "Windows auto-names computers DESKTOP-… / LAPTOP-…")

    # Weaker signals: only for devices we couldn't classify at all.
    if kind != "Unknown device":
        return "", "", ""

    toks = set(re.split(r"[^a-z0-9]+", v))
    vendor_hints = [
        ("apple", "Apple device (iPhone, iPad or Mac)"),
        ("samsung", "Samsung phone, tablet or TV"),
        ("google", "Google / Nest device"),
        ("amazon", "Amazon Echo or Fire device"),
        ("espressif", "DIY smart-home gadget (ESP chip)"),
        ("raspberry", "Raspberry Pi"),
        ("sonos", "Sonos speaker"), ("roku", "Roku streamer or TV"),
        ("lg", "LG TV or appliance"), ("vizio", "Smart TV"),
        ("tcl", "Smart TV"), ("hisense", "Smart TV"),
        ("sony", "Sony TV or PlayStation"),
        ("nintendo", "Nintendo Switch"), ("microsoft", "Windows PC or Xbox"),
        ("intel", "PC / laptop"), ("dell", "Dell PC"), ("lenovo", "Lenovo PC"),
        ("hp", "HP printer or PC"), ("hewlett", "HP printer or PC"),
        ("epson", "Epson printer"), ("canon", "Canon printer"),
        ("brother", "Brother printer"),
    ]
    for pat, label in vendor_hints:
        if pat in toks:
            return label, "possibly", f"the MAC address is registered to {vendor}"
    if rnd:
        return ("phone, tablet or laptop", "possibly",
                "it uses a private (randomised) Wi-Fi address — a privacy "
                "feature of modern phones, tablets and laptops")
    return "", "", ""


def scan_devices(quick=False):
    """Discover devices on the local subnet. Returns dict with meta + list.

    quick=True skips the ping sweep and just reports what the OS already knows
    (the ARP table) — near-instant, used for the first paint. The full sweep
    then fills in anything not yet in ARP.
    """
    t0 = time.time()
    iface, my_ip, prefix = pick_interface()
    if not my_ip:
        return {"error": "Could not find an active network interface.",
                "devices": [], "meta": {}}

    network = ipaddress.ip_network(f"{my_ip}/{prefix}", strict=False)
    gateway = gateway_for(iface)
    hosts = [str(h) for h in network.hosts()]
    if len(hosts) > MAX_HOSTS:
        hosts = hosts[:MAX_HOSTS]

    # 1) ping sweep (also populates the ARP table with MAC addresses)
    alive = set()
    sweep_end = None
    if not quick:
        with concurrent.futures.ThreadPoolExecutor(max_workers=PING_WORKERS) as ex:
            for ip, ok in ex.map(ping, hosts):
                if ok:
                    alive.add(ip)
        sweep_end = time.time()
    alive.add(my_ip)

    # 2) read ARP — catches devices that ignore ping but are known to the OS
    arp = read_arp(network, after=sweep_end)
    found_ips = sorted(alive | set(arp), key=lambda x: int(ipaddress.ip_address(x)))

    # 3) reverse DNS (bounded). Skipped in quick mode for an instant first paint;
    #    names then fill in on the full sweep.
    names = {} if quick else resolve_names(found_ips, budget=3.0)

    devices = []
    for ip in found_ips:
        mac = arp.get(ip, "")
        is_gw = (ip == gateway)
        is_self = (ip == my_ip)
        rnd = is_random_mac(mac)
        vendor = vendor_for(mac)
        host = names.get(ip, "")
        dtype, kind = classify(vendor, host, is_gw, is_self)
        guess, conf, why = ("", "", "") if is_self else \
            guess_device(vendor, host, rnd, kind)
        if guess and guess.lower() == kind.lower():
            guess = ""
        devices.append({
            "ip": ip,
            "mac": mac.upper() if mac else "",
            "vendor": vendor,
            "hostname": host,
            "type": dtype,
            "kind": kind,
            "guess": guess,
            "guess_conf": conf,
            "guess_why": why,
            "random_mac": rnd,
            "is_gateway": is_gw,
            "is_self": is_self,
            "responded": ip in alive,
        })

    return {
        "devices": devices,
        "meta": {
            "interface": iface,
            "my_ip": my_ip,
            "gateway": gateway,
            "cidr": str(network),
            "host_count": len(devices),
            "scanned": 0 if quick else len(hosts),
            "duration": round(time.time() - t0, 1),
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "mode": "quick" if quick else "full",
        },
    }


# ---------------------------------------------------------------------------
# Wi-Fi info
# ---------------------------------------------------------------------------
def clean_security(s):
    s = (s or "").lower()
    if "none" in s:
        return "Open (no password)"
    if "transition" in s or ("wpa3" in s and "wpa2" in s):
        return "WPA2/WPA3"
    if "wpa3" in s:
        return "WPA3"
    if "wpa2" in s:
        return "WPA2"
    if "enterprise" in s:
        return "Enterprise (802.1X)"
    if "wpa" in s:
        return "WPA"
    if "wep" in s:
        return "WEP (insecure)"
    return s.replace("spairport_security_mode_", "").replace("pairport_security_mode_", "").upper() or "Unknown"


def parse_channel(ch):
    """'161 (5GHz, 40MHz)' -> (channel:int, band:'5 GHz', width:'40 MHz')."""
    m = re.match(r"\s*(\d+)\s*\(([\dA-Za-z]+),\s*([\dA-Za-z]+)\)", ch or "")
    if not m:
        m2 = re.match(r"\s*(\d+)", ch or "")
        return (int(m2.group(1)) if m2 else None), "", ""
    chan = int(m.group(1))
    band = m.group(2).replace("GHz", " GHz")
    width = m.group(3).replace("MHz", " MHz")
    return chan, band, width


def wifi_generation(phy, band):
    p = (phy or "").lower()
    if "be" in p:
        return "Wi-Fi 7", "802.11be"
    if "ax" in p:
        return ("Wi-Fi 6E" if band.startswith("6") else "Wi-Fi 6"), "802.11ax"
    if "ac" in p:
        return "Wi-Fi 5", "802.11ac"
    if re.search(r"\bn\b", p) or p.endswith("n"):
        return "Wi-Fi 4", "802.11n"
    return "Legacy", phy or "—"


def signal_quality(rssi):
    """RSSI dBm -> (percent 0-100, bars 0-4, label)."""
    if rssi is None:
        return None, 0, "Unknown"
    pct = max(0, min(100, int(2 * (rssi + 100))))
    if rssi >= -55:
        return pct, 4, "Excellent"
    if rssi >= -67:
        return pct, 3, "Good"
    if rssi >= -75:
        return pct, 2, "Fair"
    if rssi >= -85:
        return pct, 1, "Weak"
    return pct, 0, "Very weak"


def parse_signal(sig):
    """'-54 dBm / -88 dBm' -> (rssi:int|None, noise:int|None)."""
    nums = re.findall(r"(-?\d+)\s*dBm", sig or "")
    rssi = int(nums[0]) if len(nums) >= 1 else None
    noise = int(nums[1]) if len(nums) >= 2 else None
    return rssi, noise


def get_wifi():
    raw = run(["system_profiler", "-json", "SPAirPortDataType"], timeout=25)
    try:
        data = json.loads(raw)
    except Exception:
        return {"error": "Could not read Wi-Fi info (system_profiler failed)."}

    ifaces = []
    try:
        ifaces = data["SPAirPortDataType"][0]["spairport_airport_interfaces"]
    except Exception:
        return {"error": "No Wi-Fi interface reported."}

    wifi_iface = wifi_interface() or "en0"
    blk = next((i for i in ifaces if i.get("_name") == wifi_iface), ifaces[0])

    result = {"interface": blk.get("_name", ""), "connected": False,
              "current": None, "nearby": []}

    cur = blk.get("spairport_current_network_information")
    if cur:
        chan, band, width = parse_channel(cur.get("spairport_network_channel", ""))
        gen, std = wifi_generation(cur.get("spairport_network_phymode", ""), band)
        rssi, noise = parse_signal(cur.get("spairport_signal_noise", ""))
        pct, bars, qual = signal_quality(rssi)
        result["connected"] = True
        result["current"] = {
            "ssid": cur.get("_name", "(hidden)"),
            "channel": chan, "band": band, "width": width,
            "generation": gen, "standard": std,
            "phy": cur.get("spairport_network_phymode", ""),
            "security": clean_security(cur.get("spairport_security_mode", "")),
            "rssi": rssi, "noise": noise,
            "signal_pct": pct, "bars": bars, "quality": qual,
            "rate": cur.get("spairport_network_rate"),
            "country": cur.get("spairport_network_country_code", ""),
        }

    for net in blk.get("spairport_airport_other_local_wireless_networks", []) or []:
        chan, band, width = parse_channel(net.get("spairport_network_channel", ""))
        gen, std = wifi_generation(net.get("spairport_network_phymode", ""), band)
        rssi, _ = parse_signal(net.get("spairport_signal_noise", ""))
        pct, bars, qual = signal_quality(rssi)
        result["nearby"].append({
            "ssid": net.get("_name", "(hidden)"),
            "channel": chan, "band": band, "width": width,
            "generation": gen,
            "security": clean_security(net.get("spairport_security_mode", "")),
            "rssi": rssi, "signal_pct": pct, "bars": bars, "quality": qual,
        })

    # sort nearby: strongest signal first, unknown signal last
    result["nearby"].sort(key=lambda n: (n["rssi"] is None, -(n["rssi"] or -999)))
    return result


# ---------------------------------------------------------------------------
# Internet speed test + ISP info (Cloudflare speed.cloudflare.com)
#
# /meta tells us the user's public IP, ISP (AS organisation) and which
# Cloudflare data centre ("colo") serves the test; /__down and /__up move
# bulk bytes for the throughput measurement. All standard library.
# ---------------------------------------------------------------------------
CF_HOST = "speed.cloudflare.com"
# Cloudflare's speed endpoints 403 requests that don't look like a browser
# (it checks User-Agent, Accept and Referer together), so send a full set.
SPEED_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                  "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
    "Accept": "*/*",
    "Accept-Language": "en-US,en;q=0.9",
    "Referer": "https://speed.cloudflare.com/",
    "Origin": "https://speed.cloudflare.com",
}
DOWN_SECONDS = 8
UP_SECONDS = 7
SPEED_STREAMS = 4
SPEED_LOCK = threading.Lock()     # one speed test at a time
_SSL_CTX = None
_META_CACHE = {"t": 0.0, "data": None}


def ssl_ctx():
    """Default verified TLS context; falls back to unverified if the
    CommandLineTools python can't find root certificates."""
    global _SSL_CTX
    if _SSL_CTX is None:
        ctx = ssl.create_default_context()
        try:
            c = http.client.HTTPSConnection(CF_HOST, timeout=8, context=ctx)
            c.request("GET", "/__down?bytes=0", headers=SPEED_HEADERS)
            c.getresponse().read()
            c.close()
        except ssl.SSLError:
            ctx = ssl._create_unverified_context()
        _SSL_CTX = ctx
    return _SSL_CTX


def _http_get(host, path, https=True, timeout=10):
    if https:
        conn = http.client.HTTPSConnection(host, timeout=timeout, context=ssl_ctx())
    else:
        conn = http.client.HTTPConnection(host, timeout=timeout)
    conn.request("GET", path, headers=SPEED_HEADERS)
    data = conn.getresponse().read()
    conn.close()
    return data


def cf_trace():
    """speed.cloudflare.com/cdn-cgi/trace -> {'ip':…, 'colo':'EWR', 'loc':'US', …}."""
    txt = _http_get(CF_HOST, "/cdn-cgi/trace").decode("utf-8", "replace")
    return dict(line.split("=", 1) for line in txt.splitlines() if "=" in line)


# Common Cloudflare data centres (IATA code -> city) so "EWR" reads as a place.
COLO_CITY = {
    "EWR": "Newark, NJ", "JFK": "New York, NY", "LGA": "New York, NY",
    "BOS": "Boston, MA", "PHL": "Philadelphia, PA", "IAD": "Washington, DC",
    "ATL": "Atlanta, GA", "MIA": "Miami, FL", "ORD": "Chicago, IL",
    "DFW": "Dallas, TX", "IAH": "Houston, TX", "DEN": "Denver, CO",
    "PHX": "Phoenix, AZ", "LAX": "Los Angeles, CA", "SJC": "San Jose, CA",
    "SFO": "San Francisco, CA", "SEA": "Seattle, WA", "PDX": "Portland, OR",
    "MSP": "Minneapolis, MN", "DTW": "Detroit, MI", "MCI": "Kansas City, MO",
    "SLC": "Salt Lake City, UT", "LAS": "Las Vegas, NV", "BUF": "Buffalo, NY",
    "PIT": "Pittsburgh, PA", "CLT": "Charlotte, NC", "BNA": "Nashville, TN",
    "STL": "St. Louis, MO", "TPA": "Tampa, FL", "MFE": "McAllen, TX",
    "YYZ": "Toronto", "YUL": "Montréal", "YVR": "Vancouver",
    "LHR": "London", "MAN": "Manchester", "CDG": "Paris", "FRA": "Frankfurt",
    "AMS": "Amsterdam", "MAD": "Madrid", "MXP": "Milan", "ZRH": "Zürich",
    "ARN": "Stockholm", "CPH": "Copenhagen", "DUB": "Dublin", "WAW": "Warsaw",
    "NRT": "Tokyo", "KIX": "Osaka", "ICN": "Seoul", "HKG": "Hong Kong",
    "SIN": "Singapore", "SYD": "Sydney", "MEL": "Melbourne", "AKL": "Auckland",
    "GRU": "São Paulo", "EZE": "Buenos Aires", "BOG": "Bogotá", "MEX": "Mexico City",
}


def isp_lookup():
    """(isp_name, asn_number, city) for this connection, best-effort."""
    try:
        j = json.loads(_http_get("ipinfo.io", "/json"))
        org = j.get("org", "")                     # 'AS19323 Holyoke Gas & Electric'
        m = re.match(r"AS(\d+)\s+(.*)", org)
        if m:
            return m.group(2), m.group(1), j.get("city", "")
        if org or j.get("city"):
            return org, "", j.get("city", "")
    except Exception:
        pass
    try:
        j = json.loads(_http_get("ip-api.com", "/json/?fields=isp,as,city",
                                 https=False))
        m = re.match(r"AS(\d+)", j.get("as") or "")
        return j.get("isp", ""), (m.group(1) if m else ""), j.get("city", "")
    except Exception:
        return "", "", ""


def isp_info():
    """Who provides this connection and which server the tests run against."""
    now = time.time()
    if _META_CACHE["data"] and now - _META_CACHE["t"] < 600:
        return _META_CACHE["data"]
    try:
        tr = cf_trace()
    except Exception as e:
        return {"error": "Could not reach the speed-test service "
                         f"({e.__class__.__name__}). Are you online?"}
    isp, asn, city = isp_lookup()
    colo = tr.get("colo", "")
    place = COLO_CITY.get(colo, "")
    info = {
        "isp": isp,
        "asn": asn,
        "ip": tr.get("ip", ""),
        "city": city,
        "server": ("Cloudflare " + place).strip() if place else
                  (f"Cloudflare {colo}" if colo else "Cloudflare"),
        "colo": colo,
        "country": tr.get("loc", ""),
    }
    _META_CACHE.update(t=now, data=info)
    return info


def speed_ping(samples=8):
    """Latency to the test server over one warm TLS connection."""
    conn = http.client.HTTPSConnection(CF_HOST, timeout=8, context=ssl_ctx())
    times = []
    for i in range(samples + 1):
        t0 = time.time()
        conn.request("GET", "/__down?bytes=0", headers=SPEED_HEADERS)
        conn.getresponse().read()
        if i:                       # first request just warms the connection
            times.append((time.time() - t0) * 1000)
    conn.close()
    return {"ping_ms": round(min(times), 1),
            "jitter_ms": round(statistics.pstdev(times), 1)}


def _down_worker(stop_at, out, idx):
    # out[idx] is updated *live* (not just at the end) so the streaming monitor
    # can report real-time throughput while the phase is running.
    try:
        conn = http.client.HTTPSConnection(CF_HOST, timeout=12, context=ssl_ctx())
        while time.time() < stop_at:
            # 100 MB per request (Cloudflare 403s very large sizes); the loop
            # just asks again until the time budget is spent.
            conn.request("GET", "/__down?bytes=100000000",
                         headers=SPEED_HEADERS)
            r = conn.getresponse()
            exhausted = False
            while time.time() < stop_at:
                chunk = r.read(1 << 18)
                if not chunk:
                    exhausted = True
                    break
                out[idx] += len(chunk)
            if not exhausted:       # stopped mid-stream: connection is dirty
                break
        conn.close()
    except Exception:
        pass


def _up_worker(stop_at, out, idx):
    body = os.urandom(1 << 20)      # start with 1 MB posts
    try:
        conn = http.client.HTTPSConnection(CF_HOST, timeout=25, context=ssl_ctx())
        while time.time() < stop_at:
            t0 = time.time()
            conn.request("POST", "/__up", body=body,
                         headers={**SPEED_HEADERS, "Content-Type": "application/octet-stream"})
            conn.getresponse().read()
            out[idx] += len(body)   # live update
            # fast link: grow the body so per-request overhead stops dominating
            if time.time() - t0 < 0.3 and len(body) < (8 << 20):
                body = body * 4
        conn.close()
    except Exception:
        pass


def _speed_phase(worker, seconds):
    out = [0] * SPEED_STREAMS
    t0 = time.time()
    stop_at = t0 + seconds
    threads = [threading.Thread(target=worker, args=(stop_at, out, i), daemon=True)
               for i in range(SPEED_STREAMS)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(seconds + 15)
    elapsed = time.time() - t0
    total = sum(out)
    if total < 500_000:
        return {"error": "The test moved almost no data — check your connection."}
    return {"mbps": round(total * 8 / elapsed / 1e6, 1),
            "bytes": total, "seconds": round(elapsed, 1)}


def speed_down():
    return _speed_phase(_down_worker, DOWN_SECONDS)


def speed_up():
    return _speed_phase(_up_worker, UP_SECONDS)


# ---------------------------------------------------------------------------
# Live (streaming) speed test + saved history
#
# speed_stream() emits newline-delimited JSON as it runs so the dashboard can
# animate live: an 'info' record, periodic 'download'/'upload' progress records
# (instantaneous + running-average Mbps), then a final 'done' record which is
# also appended to the history file. History is append-only and never trimmed.
# ---------------------------------------------------------------------------
HISTORY_FILE = os.path.expanduser("~/.netscope/speedtest-history.jsonl")


def save_history(rec):
    try:
        os.makedirs(os.path.dirname(HISTORY_FILE), exist_ok=True)
        with open(HISTORY_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
    except OSError:
        pass


def load_history():
    """Every saved run, newest first. No cap — the file grows without limit."""
    try:
        with open(HISTORY_FILE, encoding="utf-8") as f:
            rows = [json.loads(line) for line in f if line.strip()]
        rows.reverse()
        return rows
    except OSError:
        return []


def _stream_phase(emit, name, worker, seconds):
    out = [0] * SPEED_STREAMS
    t0 = time.time()
    stop_at = t0 + seconds
    threads = [threading.Thread(target=worker, args=(stop_at, out, i), daemon=True)
               for i in range(SPEED_STREAMS)]
    for t in threads:
        t.start()
    last_t, last_b = t0, 0
    while time.time() < stop_at:
        time.sleep(0.3)
        now = time.time()
        tot = sum(out)                      # int reads are atomic under the GIL
        inst = (tot - last_b) * 8 / max(1e-6, now - last_t) / 1e6
        avg = tot * 8 / max(1e-6, now - t0) / 1e6
        emit({"phase": name, "mbps": round(inst, 1), "avg": round(avg, 1),
              "progress": min(1.0, (now - t0) / seconds)})
        last_t, last_b = now, tot
    for t in threads:
        t.join(3)
    elapsed = time.time() - t0
    tot = sum(out)
    final = round(tot * 8 / elapsed / 1e6, 1) if tot > 500_000 else 0.0
    emit({"phase": name, "done": True, "mbps": final,
          "bytes": tot, "seconds": round(elapsed, 1)})
    return final


def speed_stream(emit):
    info = isp_info()
    if "error" in info:
        emit({"phase": "error", "error": info["error"]})
        return
    emit({"phase": "info", **info})
    # grab the current Wi-Fi band/SSID in parallel (system_profiler is slow);
    # joined after the throughput phases so it never delays the test
    wifi_box = {}

    def _grab_wifi():
        try:
            c = (get_wifi() or {}).get("current") or {}
            wifi_box.update(band=c.get("band", ""), ssid=c.get("ssid", ""),
                            gen=c.get("generation", ""))
        except Exception:
            pass

    wt = threading.Thread(target=_grab_wifi, daemon=True)
    wt.start()
    try:
        p = speed_ping()
    except Exception:
        p = {"ping_ms": None, "jitter_ms": None}
    emit({"phase": "ping", **p})
    down = _stream_phase(emit, "download", _down_worker, DOWN_SECONDS)
    up = _stream_phase(emit, "upload", _up_worker, UP_SECONDS)
    wt.join(6)
    result = {
        "phase": "done",
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        "download_mbps": down, "upload_mbps": up,
        "ping_ms": p.get("ping_ms"), "jitter_ms": p.get("jitter_ms"),
        "band": wifi_box.get("band", ""), "ssid": wifi_box.get("ssid", ""),
        "wifi_gen": wifi_box.get("gen", ""),
        "isp": info.get("isp", ""), "ip": info.get("ip", ""),
        "server": info.get("server", ""), "colo": info.get("colo", ""),
    }
    if down or up:
        save_history(result)
    emit(result)


def history_csv():
    """All saved runs as CSV (newest first), for the Export button."""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["timestamp", "download_mbps", "upload_mbps", "ping_ms",
                "jitter_ms", "wifi_band", "wifi_ssid", "wifi_generation",
                "isp", "public_ip", "server", "colo"])
    for r in load_history():
        w.writerow([r.get("ts", ""), r.get("download_mbps", ""),
                    r.get("upload_mbps", ""), r.get("ping_ms", ""),
                    r.get("jitter_ms", ""), r.get("band", ""),
                    r.get("ssid", ""), r.get("wifi_gen", ""),
                    r.get("isp", ""), r.get("ip", ""),
                    r.get("server", ""), r.get("colo", "")])
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Web UI
# ---------------------------------------------------------------------------
PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NetScope</title>
<style>
  :root{
    --bg:#0a0e16; --surface:#121826; --surface2:#1a2233; --line:#232d44;
    --txt:#e7ecf6; --muted:#8a96ad; --faint:#5b6680; --accent:#5b9dff;
    --b24:#f5a623; --b5:#4f9dff; --b6:#a06bff; --ok:#37d67a; --warn:#ff6b6b;
  }
  *{box-sizing:border-box}
  html,body{margin:0}
  body{background:var(--bg); color:var(--txt);
    font:14.5px/1.55 -apple-system,BlinkMacSystemFont,"SF Pro Text","Segoe UI",Helvetica,Arial,sans-serif;
    -webkit-font-smoothing:antialiased;}
  .topbar{position:sticky;top:0;z-index:30;display:flex;align-items:center;gap:14px;
    padding:0 22px;height:56px;background:rgba(10,14,22,.82);
    backdrop-filter:saturate(1.4) blur(14px);-webkit-backdrop-filter:saturate(1.4) blur(14px);
    border-bottom:1px solid var(--line);}
  .brand{display:flex;align-items:center;gap:9px;font-weight:600;font-size:16px;letter-spacing:.2px}
  .brand svg{width:22px;height:22px;color:var(--accent)}
  .live{display:flex;align-items:center;gap:8px;color:var(--muted);font-size:13px;min-width:0;overflow:hidden;
    text-overflow:ellipsis;white-space:nowrap}
  .live .dot{width:8px;height:8px;border-radius:50%;background:var(--faint);flex:none;
    box-shadow:0 0 0 3px rgba(255,255,255,.04)}
  .spacer{margin-left:auto}
  .btn{display:inline-flex;align-items:center;gap:7px;background:var(--accent);color:#04122e;border:0;
    border-radius:9px;padding:8px 14px;font-weight:600;font-size:13.5px;cursor:pointer;
    text-transform:none;letter-spacing:normal}
  .btn svg{width:15px;height:15px}
  .ispline{color:var(--muted);font-size:13px;margin:-4px 0 16px;display:flex;align-items:center;gap:8px;
    flex-wrap:wrap;line-height:1.6}
  .ispline b{color:var(--txt);font-weight:600}
  /* speed gauge */
  .speedtop{display:flex;gap:28px;align-items:center;flex-wrap:wrap}
  .gauge{position:relative;width:200px;height:200px;flex:none;margin:0 auto}
  .gsvg{width:200px;height:200px;transform:rotate(135deg)}
  .gtrack,.gval{fill:none;stroke-width:13;stroke-linecap:round}
  .gtrack{stroke:var(--surface2)}
  .gval{stroke:var(--faint);color:var(--faint);stroke-dasharray:0 999;opacity:0;
    filter:drop-shadow(0 0 7px currentColor);
    transition:stroke-dasharray .35s cubic-bezier(.34,.1,.2,1),stroke .4s ease,color .4s ease,opacity .45s ease}
  .gprog{fill:none;stroke:var(--accent);stroke-width:3;stroke-linecap:round;opacity:0;
    stroke-dasharray:0 999;transition:stroke-dasharray .35s cubic-bezier(.34,.1,.2,1),stroke .4s ease,opacity .45s ease}
  #gticks line{stroke:var(--line);stroke-width:2;stroke-linecap:round}
  #gticks line.maj{stroke:var(--faint)}
  .gcenter{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center}
  .gnum{font-size:44px;font-weight:700;line-height:1;font-variant-numeric:tabular-nums;letter-spacing:-1px}
  .gunit{font-size:13px;color:var(--muted);margin-top:3px}
  .gphase{font-size:10.5px;text-transform:uppercase;letter-spacing:1.8px;color:var(--faint);margin-top:9px;
    transition:color .3s}
  .gphase.live{color:var(--accent);animation:fadepulse 1.3s ease-in-out infinite}
  @keyframes fadepulse{50%{opacity:.4}}
  @keyframes pop{0%{transform:scale(1)}40%{transform:scale(1.13)}100%{transform:scale(1)}}
  .gnum.pop,.mv.pop{animation:pop .5s cubic-bezier(.3,1.4,.5,1)}
  .speedmetrics{flex:1;min-width:230px;display:grid;gap:10px}
  .metric{background:var(--surface2);border-radius:12px;padding:11px 16px;border-left:3px solid var(--line);
    transition:box-shadow .3s,transform .15s}
  .metric.down{border-left-color:var(--ok)} .metric.up{border-left-color:var(--accent)}
  .metric.ping{border-left-color:var(--b6)}
  .metric.active{box-shadow:0 0 0 1px var(--accent) inset,0 4px 18px rgba(91,157,255,.12);transform:translateY(-1px)}
  .metric .ml{font-size:11px;text-transform:uppercase;letter-spacing:.8px;color:var(--muted)}
  .metric .mv{font-size:22px;font-weight:600;font-variant-numeric:tabular-nums;margin-top:2px}
  .metric .mv small{font-size:13px;color:var(--muted);font-weight:500}
  .metric .ms{font-size:12px;color:var(--faint);margin-top:1px;min-height:15px}
  .hist{margin-top:20px;border-top:1px solid var(--line);padding-top:15px}
  .hist h3{font-size:11.5px;text-transform:uppercase;letter-spacing:1px;color:var(--muted);margin:0 0 10px;
    font-weight:600;display:flex;align-items:center;gap:8px}
  .histrow{display:grid;grid-template-columns:150px minmax(95px,150px) 1fr 1fr 56px;gap:10px;align-items:center;
    padding:7px 2px;border-bottom:1px solid rgba(255,255,255,.045);font-size:13px;animation:fadeUp .35s ease both;
    transition:background .15s}
  .histrow:hover{background:var(--surface2)}
  .hb{display:inline-flex;align-items:center;gap:6px;color:var(--muted);font-size:12px;min-width:0;
    overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .hb i{width:8px;height:8px;border-radius:50%;flex:none}
  .hb em{font-style:normal;color:var(--faint);font-size:11px;overflow:hidden;text-overflow:ellipsis}
  .csvbtn{margin-left:auto;display:inline-flex;align-items:center;gap:5px;color:var(--accent);
    font-size:11.5px;font-weight:600;text-decoration:none;border:1px solid var(--line);padding:4px 10px;
    border-radius:7px;text-transform:none;letter-spacing:.2px;transition:border-color .2s,background .2s}
  .csvbtn:hover{border-color:var(--accent);background:rgba(91,157,255,.08)}
  .csvbtn svg{width:12px;height:12px}
  .histrow:last-child{border-bottom:0}
  .histrow .ht{color:var(--muted);font-size:12px;font-variant-numeric:tabular-nums}
  .histrow .hd{color:var(--ok);font-weight:600;font-variant-numeric:tabular-nums}
  .histrow .hu{color:var(--accent);font-weight:600;font-variant-numeric:tabular-nums}
  .histrow .hp{color:var(--faint);text-align:right;font-variant-numeric:tabular-nums}
  .histrow .hsrv{color:var(--faint);font-size:11px}
  .histempty{color:var(--faint);font-size:13px}
  .btn:hover{filter:brightness(1.07)} .btn:active{transform:translateY(1px)}
  .btn:disabled{opacity:.55;cursor:progress}
  .btn.spin svg{animation:spin .8s linear infinite}
  .wrap{max-width:1040px;margin:0 auto;padding:20px 22px 6px}
  .stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(174px,1fr));gap:13px;margin-bottom:18px}
  .stat{background:var(--surface2);border-radius:14px;padding:14px 16px}
  .stat .l{color:var(--muted);font-size:11.5px;text-transform:uppercase;letter-spacing:.8px}
  .stat .v{font-size:22px;font-weight:600;margin-top:5px;line-height:1.15}
  .stat .s{color:var(--faint);font-size:12.5px;margin-top:3px;min-height:16px}
  .card{background:var(--surface);border:1px solid var(--line);border-radius:18px;padding:20px 22px;margin-bottom:18px}
  .card>h2{margin:0 0 16px;font-size:12.5px;font-weight:600;text-transform:uppercase;letter-spacing:1.1px;
    color:var(--muted);display:flex;align-items:center;gap:8px}
  .card>h2 .count{color:var(--faint);font-weight:500}
  .hero{display:flex;flex-wrap:wrap;gap:22px;align-items:center}
  .badge-band{width:120px;height:120px;border-radius:24px;flex:none;display:flex;flex-direction:column;
    align-items:center;justify-content:center;color:#08101f;font-weight:700}
  .badge-band .n{font-size:34px;line-height:1} .badge-band .u{font-size:12px;font-weight:600;opacity:.78;margin-top:3px}
  .hero-main{flex:1;min-width:230px}
  .hero-main .ssid{font-size:25px;font-weight:700;letter-spacing:.2px;word-break:break-word}
  .hero-main .gen{color:var(--muted);margin-top:3px;font-size:13.5px}
  .pills{display:flex;flex-wrap:wrap;gap:7px;margin-top:13px}
  .pill{background:var(--surface2);border:1px solid var(--line);border-radius:999px;padding:5px 12px;font-size:12.5px}
  .pill b{color:var(--muted);font-weight:500;margin-right:5px}
  .sigbox{min-width:148px}
  .sigbox .lab{color:var(--muted);font-size:11.5px;text-transform:uppercase;letter-spacing:.8px;margin-bottom:7px}
  .bars{display:flex;gap:4px;align-items:flex-end;height:38px}
  .bars i{width:11px;background:var(--line);border-radius:3px;display:block}
  .bars i.on{background:var(--ok)}
  .bars i:nth-child(1){height:30%}.bars i:nth-child(2){height:53%}.bars i:nth-child(3){height:76%}.bars i:nth-child(4){height:100%}
  .bars.mini{height:17px;gap:3px}.bars.mini i{width:5px;border-radius:2px}
  .sigbox .q{margin-top:8px;font-size:13.5px}.sigbox .q b{font-weight:600}
  .grp{font-size:11.5px;color:var(--muted);text-transform:uppercase;letter-spacing:.9px;margin:16px 0 8px;
    display:flex;align-items:center;gap:8px}
  .grp:first-child{margin-top:0}
  .grp .bd{width:9px;height:9px;border-radius:50%}
  .nets{display:grid;grid-template-columns:repeat(auto-fill,minmax(290px,1fr));gap:8px}
  .net{display:flex;align-items:center;gap:10px;background:var(--surface2);border:1px solid var(--line);
    border-radius:11px;padding:9px 13px}
  .net .nm{font-weight:600;flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .net .ch{color:var(--faint);font-size:12px;white-space:nowrap}
  .net .lock{color:var(--faint);font-size:12px;display:inline-flex;align-items:center;gap:4px;white-space:nowrap}
  .net .lock.open{color:var(--warn)}
  .net .rssi{color:var(--muted);font-size:12px;width:52px;text-align:right;white-space:nowrap;
    font-variant-numeric:tabular-nums}
  .tools{display:flex;gap:11px;align-items:center;margin-bottom:14px;flex-wrap:wrap}
  .search{flex:1;min-width:200px;position:relative;display:flex;align-items:center}
  .search input{width:100%;background:var(--surface2);border:1px solid var(--line);color:var(--txt);
    padding:9px 13px 9px 34px;border-radius:10px;font-size:13.5px;outline:none}
  .search input:focus{border-color:var(--accent)}
  .search svg{position:absolute;left:11px;width:16px;height:16px;color:var(--faint);pointer-events:none}
  .cnt{color:var(--muted);font-size:13px;white-space:nowrap}
  table{width:100%;border-collapse:collapse}
  thead th{position:sticky;top:56px;background:var(--surface);text-align:left;color:var(--muted);
    font-size:11.5px;font-weight:600;text-transform:uppercase;letter-spacing:.6px;padding:8px 12px;
    border-bottom:1px solid var(--line);cursor:pointer;user-select:none;white-space:nowrap;z-index:1}
  thead th:hover{color:var(--txt)}
  thead th .ar{opacity:.5;font-size:10px}
  tbody td{padding:9px 12px;border-bottom:1px solid rgba(255,255,255,.05);font-size:13.5px;vertical-align:middle}
  tbody tr:last-child td{border-bottom:0}
  tbody tr:hover td{background:var(--surface2)}
  .ic{width:34px;height:34px;border-radius:10px;display:inline-flex;align-items:center;justify-content:center}
  .ic svg{width:19px;height:19px;fill:none;stroke:currentColor;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}
  .dip{font-variant-numeric:tabular-nums;white-space:nowrap;font-weight:500}
  .mac{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;color:var(--muted);white-space:nowrap}
  .dash{color:var(--faint)}
  .tag{font-size:10px;font-weight:700;letter-spacing:.4px;padding:2px 7px;border-radius:6px;margin-left:7px;
    vertical-align:middle;white-space:nowrap}
  .tag.you{background:rgba(55,214,122,.16);color:#7ef0a8}
  .tag.gw{background:rgba(91,157,255,.2);color:#a9ccff}
  .tag.rnd{background:rgba(160,107,255,.16);color:#d2b6ff}
  .kind{color:var(--muted)}
  .guess{color:#8fc1ff;font-size:11.5px;margin-top:2px;white-space:nowrap;cursor:default}
  .explain{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:10px;
    margin-top:18px;padding-top:16px;border-top:1px solid var(--line)}
  .ex{background:var(--surface2);border-radius:11px;padding:11px 14px}
  .ex .xt{font-size:11px;font-weight:600;letter-spacing:.8px;text-transform:uppercase;
    color:var(--accent);margin-bottom:5px}
  .ex .xd{font-size:12.5px;color:var(--muted);line-height:1.55}
  .ex .xd b{color:var(--txt);font-weight:600}
  .grp .note{color:var(--faint);text-transform:none;letter-spacing:.2px;font-weight:400}
  .statusbar{max-width:1040px;margin:0 auto;padding:4px 24px 26px;color:var(--faint);font-size:12px;
    display:flex;gap:16px;flex-wrap:wrap;align-items:center}
  .statusbar b{color:var(--muted);font-weight:600}
  .spinner{display:inline-block;width:15px;height:15px;border:2px solid var(--line);border-top-color:var(--accent);
    border-radius:50%;animation:spin .75s linear infinite;vertical-align:-3px;margin-right:9px;flex:none}
  @keyframes spin{to{transform:rotate(360deg)}}
  @keyframes fadeUp{from{opacity:0;transform:translateY(12px)}to{opacity:1;transform:none}}
  .stats,.card{animation:fadeUp .5s cubic-bezier(.2,.6,.2,1) both}
  .card:nth-of-type(1){animation-delay:.04s}.card:nth-of-type(2){animation-delay:.09s}
  .card:nth-of-type(3){animation-delay:.14s}.card:nth-of-type(4){animation-delay:.19s}
  .stat{transition:transform .15s ease}
  .stat:hover{transform:translateY(-2px)}
  .net{transition:transform .12s ease,border-color .2s}
  .net:hover{transform:translateY(-1px);border-color:var(--faint)}
  .notice{display:flex;gap:11px;align-items:flex-start;background:rgba(245,166,35,.09);
    border:1px solid rgba(245,166,35,.35);border-radius:11px;padding:12px 14px;margin-bottom:14px;
    font-size:13px;line-height:1.55;color:var(--txt)}
  .notice svg{width:17px;height:17px;flex:none;color:var(--b24);margin-top:2px}
  .notice b{font-weight:600}
  .loading{color:var(--muted);padding:8px 0;display:flex;align-items:center}
  .empty{color:var(--faint);padding:16px 0}
  .err{color:var(--warn);padding:8px 0}
</style>
</head>
<body>
<div class="topbar">
  <div class="brand">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12.5a10 10 0 0 1 14 0"/><path d="M8.5 16a5 5 0 0 1 7 0"/><path d="M12 19.5h.01"/></svg>
    NetScope
  </div>
  <div class="live" id="live"><span class="dot"></span><span id="liveText">Starting up…</span></div>
  <span class="spacer"></span>
  <button class="btn" id="rescan" onclick="rescan()">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 12a8 8 0 0 1 13.7-5.7L20 8"/><path d="M20 4v4h-4"/><path d="M20 12a8 8 0 0 1-13.7 5.7L4 16"/><path d="M4 20v-4h4"/></svg>
    <span id="rescanLabel">Rescan</span>
  </button>
</div>

<div class="wrap">
  <div class="stats">
    <div class="stat"><div class="l">Devices</div><div class="v" id="m-dev">—</div><div class="s" id="m-dev-s">scanning…</div></div>
    <div class="stat"><div class="l">Your band</div><div class="v" id="m-band">—</div><div class="s" id="m-band-s"></div></div>
    <div class="stat"><div class="l">Signal</div><div class="v" id="m-sig">—</div><div class="s" id="m-sig-s"></div></div>
    <div class="stat"><div class="l">Network</div><div class="v" id="m-net">—</div><div class="s" id="m-net-s"></div></div>
  </div>

  <div class="card">
    <h2>Your Wi-Fi connection</h2>
    <div id="wifi"><div class="loading"><span class="spinner"></span>Reading Wi-Fi…</div></div>
  </div>

  <div class="card">
    <h2>Internet speed
      <button class="btn" id="runspeed" onclick="runSpeed()" style="margin-left:auto">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 14l4.5-6"/><path d="M5 18.5a8.5 8.5 0 1 1 14 0"/></svg>
        <span id="speedLabel">Run speed test</span>
      </button>
    </h2>
    <div class="ispline" id="ispline"><span class="spinner" style="width:12px;height:12px"></span>Looking up your provider…</div>
    <div class="speedtop">
      <div class="gauge">
        <svg class="gsvg" viewBox="0 0 200 200">
          <g id="gticks"></g>
          <circle class="gtrack" cx="100" cy="100" r="84"/>
          <circle class="gval" id="gval" cx="100" cy="100" r="84"/>
          <circle class="gprog" id="gprog" cx="100" cy="100" r="94"/>
        </svg>
        <div class="gcenter">
          <div class="gnum" id="gnum">0</div>
          <div class="gunit">Mbps</div>
          <div class="gphase" id="gphase">ready</div>
        </div>
      </div>
      <div class="speedmetrics">
        <div class="metric down" id="m-down-box"><div class="ml">Download</div><div class="mv" id="s-down">—</div><div class="ms" id="s-down-s">not tested yet</div></div>
        <div class="metric up" id="m-up-box"><div class="ml">Upload</div><div class="mv" id="s-up">—</div><div class="ms" id="s-up-s"></div></div>
        <div class="metric ping"><div class="ml">Ping</div><div class="mv" id="s-ping">—</div><div class="ms" id="s-ping-s"></div></div>
      </div>
    </div>
    <div class="hist" id="hist"></div>
  </div>

  <div class="card">
    <h2>Nearby networks <span class="count" id="nearbyCount"></span></h2>
    <div id="nearby"><div class="loading"><span class="spinner"></span>Scanning the airwaves…</div></div>
  </div>

  <div class="card">
    <h2>Devices on your network <span class="count" id="devTitleCount"></span></h2>
    <div class="tools">
      <div class="search">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3"/></svg>
        <input id="search" placeholder="Filter by IP, name, vendor, type or MAC…" oninput="renderDevices()">
      </div>
      <span class="cnt" id="devcount"></span>
    </div>
    <div id="devices"><div class="loading"><span class="spinner"></span>Reading known devices…</div></div>
  </div>
</div>
<div class="statusbar" id="meta"></div>

<script>
let DEVICES=[], META={}, sortKey="ip", sortDir=1;

const BAND={"2":{c:"var(--b24)",hex:"#f5a623"},"5":{c:"var(--b5)",hex:"#4f9dff"},"6":{c:"var(--b6)",hex:"#a06bff"}};
function band(b){return (b&&BAND[b[0]])||{c:"var(--line)",hex:"#5b6680"};}
function esc(s){return (s==null?"":String(s)).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));}
function bars(n,mini){let h='<div class="bars'+(mini?' mini':'')+'">';for(let i=1;i<=4;i++)h+='<i class="'+(i<=n?'on':'')+'"></i>';return h+'</div>';}

// --- friendly explanations -------------------------------------------------
const BANDNOTE={"2 GHz":"longest range · slowest · most crowded","5 GHz":"fast · medium range","6 GHz":"fastest · short range · Wi-Fi 6E/7 only"};
function bandInfo(b){
  if(!b) return null;
  if(b[0]==="2") return {t:"About the 2.4 GHz band",d:"Travels the farthest and through walls best, but it’s the slowest band and the most crowded — Bluetooth, microwaves and most smart-home gadgets all share it. Real-world speeds are often under <b>100 Mbps</b>."};
  if(b[0]==="5") return {t:"About the 5 GHz band",d:"The sweet spot most modern devices use: several times faster than 2.4 GHz with solid range for a typical home. Slightly weaker through walls than 2.4 GHz."};
  if(b[0]==="6") return {t:"About the 6 GHz band",d:"The newest band, used only by Wi-Fi 6E and Wi-Fi 7 gear. The cleanest airwaves and the highest speeds, but the shortest range — it shines in the same room as the router."};
  return null;
}
function widthInfo(wd){
  const n=parseInt(wd||""); if(!n) return null;
  const lanes={20:"a single lane — the slowest but most reliable in crowded areas",
    40:"a double-width lane — about <b>2×</b> the speed of a basic 20 MHz channel",
    80:"a four-lane highway — about <b>4×</b> the speed of 20 MHz",
    160:"an eight-lane highway — about <b>8×</b> the speed of 20 MHz",
    320:"the widest channel Wi-Fi 7 offers — about <b>16×</b> the speed of 20 MHz"};
  return {t:"About "+n+" MHz channel width",d:"Channel width is how much of the airwaves your connection uses at once — like lanes on a road. Yours is "+(lanes[n]||"wider = faster, but more exposed to interference")+". Wider channels are faster but overlap more with neighbouring networks."};
}
function speedInfo(c){
  // Max PHY rate per spatial stream (Mbps, highest MCS, 0.8µs GI), by generation & width.
  const R={"Wi-Fi 4":{20:72,40:150},
           "Wi-Fi 5":{20:87,40:200,80:433,160:867},
           "Wi-Fi 6":{20:143,40:287,80:601,160:1201},
           "Wi-Fi 6E":{20:143,40:287,80:601,160:1201},
           "Wi-Fi 7":{20:172,40:344,80:721,160:1441,320:2882}};
  const n=parseInt(c.width||""); const per=(R[c.generation]||{})[n];
  if(!per) return null;
  const max2=per*2; // typical phone/laptop = 2 antennas (2 spatial streams)
  const fmt=m=>m>=1000?((m/1000).toFixed(1).replace(/\.0$/,""))+" Gbps":m+" Mbps";
  return {t:"What speed to expect",
    d:esc(c.generation)+" on a "+n+" MHz channel tops out around <b>"+fmt(max2)+"</b> for a typical 2-antenna device"+
      (c.rate?" — your link is currently negotiated at <b>"+esc(c.rate)+" Mbps</b>":"")+
      ". Expect real-world downloads of roughly half the link rate."};
}

const TC={computer:"#5b9dff",phone:"#34d3c0",printer:"#f5a623",router:"#5b9dff",network:"#a06bff",media:"#ff7eb6",iot:"#37d67a",self:"#ffcf5b",unknown:"#8a96ad"};
const ICONS={
 computer:'<rect x="3.5" y="5" width="17" height="11" rx="1.5"/><path d="M2 19.5h20"/>',
 phone:'<rect x="8" y="3" width="8" height="18" rx="2.2"/><path d="M11 18.5h2"/>',
 printer:'<path d="M7 8.5V4h10v4.5"/><rect x="3.5" y="8.5" width="17" height="7.5" rx="1.5"/><path d="M7 14h10v6H7z"/>',
 router:'<rect x="3" y="12.5" width="18" height="7" rx="1.6"/><path d="M7 16h.01"/><path d="M10.5 16H17"/><path d="M8 12.5V9M16 12.5V9"/>',
 network:'<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17"/><path d="M12 3.5c2.6 2.4 2.6 14.6 0 17M12 3.5c-2.6 2.4-2.6 14.6 0 17"/>',
 media:'<rect x="3" y="4.5" width="18" height="12.5" rx="1.6"/><path d="M8.5 20.5h7M12 17v3.5"/>',
 iot:'<rect x="7" y="7" width="10" height="10" rx="1.6"/><path d="M10 7V4M14 7V4M10 20v-3M14 20v-3M7 10H4M7 14H4M20 10h-3M20 14h-3"/>',
 self:'<path d="M12 3.5l2.5 5 5.5.8-4 3.9.95 5.5L12 16.9 7.1 18.7l.95-5.5-4-3.9 5.5-.8z"/>',
 unknown:'<circle cx="12" cy="12" r="8.5"/><path d="M9.6 9.2a2.5 2.5 0 1 1 3.5 2.3c-.8.4-1.1.9-1.1 1.8M12 16.8h.01"/>'
};
function iconCell(t){const c=TC[t]||TC.unknown;return '<span class="ic" style="color:'+c+';background:'+c+'22"><svg viewBox="0 0 24 24">'+(ICONS[t]||ICONS.unknown)+'</svg></span>';}
function setStat(id,v,s){document.getElementById(id).innerHTML=v;if(s!=null)document.getElementById(id+'-s').innerHTML=s;}

async function loadWifi(){
  try{const w=await (await fetch("/api/wifi")).json();renderWifi(w);renderNearby(w);}
  catch(e){document.getElementById("wifi").innerHTML='<div class="err">Failed to read Wi-Fi.</div>';}
}

// --- internet speed test (live streaming + animated gauge) -------------------
function renderIsp(i){
  const el=document.getElementById("ispline");
  if(!i||i.error){el.innerHTML='<span class="err" style="padding:0">'+esc((i&&i.error)||"Could not reach the internet.")+'</span>';return;}
  el.innerHTML='<span>Provider: <b>'+esc(i.isp||"unknown")+'</b>'+(i.asn?' <span style="color:var(--faint)">(AS'+esc(i.asn)+')</span>':'')+'</span>'+
    '<span style="color:var(--faint)">·</span><span>Public IP: <b>'+esc(i.ip||"?")+'</b></span>'+
    '<span style="color:var(--faint)">·</span><span>Server: <b>'+esc(i.server)+'</b>'+(i.colo?' <span style="color:var(--faint)">('+esc(i.colo)+')</span>':'')+'</span>';
}
async function loadIsp(){ try{ renderIsp(await (await fetch("/api/isp")).json()); }
  catch(e){ renderIsp({error:"Could not reach the internet."}); } }

const GC=2*Math.PI*84, GARC=0.75*GC;          // 270° gauge arc length
const PC=2*Math.PI*94, PARC=0.75*PC;          // outer progress ring
let gScale=100;
// speedometer tick marks around the 270° arc (major tick every 90°)
(function(){
  const NS="http://www.w3.org/2000/svg", g=document.getElementById("gticks");
  for(let i=0;i<=27;i++){
    const a=i*10*Math.PI/180, maj=i%9===0, r1=70, r2=maj?59:64;
    const l=document.createElementNS(NS,"line");
    l.setAttribute("x1",(100+r1*Math.cos(a)).toFixed(1)); l.setAttribute("y1",(100+r1*Math.sin(a)).toFixed(1));
    l.setAttribute("x2",(100+r2*Math.cos(a)).toFixed(1)); l.setAttribute("y2",(100+r2*Math.sin(a)).toFixed(1));
    if(maj) l.setAttribute("class","maj");
    g.appendChild(l);
  }
})();
function setProg(f,color){
  const p=document.getElementById("gprog");
  f=Math.max(0,Math.min(1,f));
  p.style.strokeDasharray=(f*PARC).toFixed(1)+" "+PC.toFixed(1);
  p.style.opacity=f>0.004?0.5:0;  // hide the round-cap dot at rest
  if(color) p.style.stroke=color;
}
function popEl(el){ el.classList.remove("pop"); void el.offsetWidth; el.classList.add("pop"); }
function phaseLabel(txt,live){
  const el=document.getElementById("gphase");
  el.textContent=txt; el.classList.toggle("live",!!live);
}
function niceMax(v){ for(const s of [25,50,100,150,250,500,750,1000,1500,2500,5000,10000]) if(v<=s*0.92) return s; return Math.ceil(v/1000)*1000; }
function setGauge(mbps,color,phase){
  if(mbps>gScale) gScale=niceMax(mbps);
  const f=Math.max(0,Math.min(1,mbps/gScale));
  const g=document.getElementById("gval");
  g.style.strokeDasharray=(f*GARC).toFixed(1)+" "+GC.toFixed(1);
  g.style.stroke=color;
  g.style.color=color;            // feeds the currentColor glow
  g.style.opacity=f>0.004?1:0;    // hide the round-cap dot at rest
  if(phase) document.getElementById("gphase").textContent=phase;
  tween(document.getElementById("gnum"),mbps);
}
function tween(el,to){
  to=+to||0; const from=+el._cur||0; el._cur=to;
  cancelAnimationFrame(el._raf); const t0=performance.now(), dur=360;
  const step=now=>{ let k=Math.min(1,(now-t0)/dur); k=1-Math.pow(1-k,3);
    const v=from+(to-from)*k; el.textContent=(v>=100?Math.round(v):v.toFixed(1));
    if(k<1) el._raf=requestAnimationFrame(step); };
  el._raf=requestAnimationFrame(step);
}
function uval(v,u){ return (v>=100?Math.round(v):v.toFixed(1))+'<small> '+u+'</small>'; }
function setM(id,v,s){ document.getElementById(id).innerHTML=v; if(s!=null) document.getElementById(id+"-s").innerHTML=s; }

function handleSpeed(o,lbl){
  const ph=o.phase;
  if(ph==="error"){ phaseLabel("offline",false); renderIsp({error:o.error}); return; }
  if(ph==="info"){ renderIsp(o); return; }
  if(ph==="ping"){ phaseLabel("latency",true);
    if(o.ping_ms!=null){ setM("s-ping",uval(o.ping_ms,"ms"),"jitter "+o.jitter_ms+" ms");
      popEl(document.querySelector(".metric.ping .mv")); } return; }
  if(ph==="download"||ph==="upload"){
    const isD=ph==="download", col=isD?"#37d67a":"#5b9dff", box="m-"+(isD?"down":"up")+"-box", mid=isD?"s-down":"s-up";
    lbl.textContent=isD?"Download…":"Upload…";
    document.getElementById(box).classList.add("active");
    if(o.done){
      setGauge(o.mbps,col,isD?"download":"upload");
      setProg(1,col);
      setM(mid,uval(o.mbps,"Mbps"),(isD?"received ":"sent ")+(o.bytes/1e6).toFixed(0)+" MB in "+o.seconds+" s");
      popEl(document.getElementById("gnum"));
      popEl(document.getElementById(mid));
      document.getElementById(box).classList.remove("active");
      phaseLabel(isD?"download":"upload",false);
    } else {
      // drive the gauge by the running average (smooth) — the instantaneous
      // value is too spiky and a single burst would blow out the auto-scale.
      setGauge(o.avg,col,"");
      setProg(o.progress,col);
      phaseLabel(isD?"downloading":"uploading",true);
      setM(mid,uval(o.avg,"Mbps"),"measuring…");
    }
  }
}

let SPEEDING=false;
async function runSpeed(){
  if(SPEEDING) return; SPEEDING=true;
  const btn=document.getElementById("runspeed"), lbl=document.getElementById("speedLabel");
  btn.disabled=true; btn.classList.add("spin"); lbl.textContent="Starting…";
  gScale=100; setGauge(0,"var(--faint)","measuring"); setProg(0); phaseLabel("measuring",true);
  setM("s-down","…","");setM("s-up","…","");setM("s-ping","…","");
  try{
    const resp=await fetch("/api/speedtest/stream");
    if(!resp.ok||!resp.body) throw new Error("stream unavailable");
    const reader=resp.body.getReader(), dec=new TextDecoder(); let buf="";
    for(;;){
      const {value,done}=await reader.read(); if(done) break;
      buf+=dec.decode(value,{stream:true}); let nl;
      while((nl=buf.indexOf("\n"))>=0){
        const line=buf.slice(0,nl).trim(); buf=buf.slice(nl+1);
        if(line) handleSpeed(JSON.parse(line),lbl);
      }
    }
    phaseLabel("done",false);
    // hold the final reading for a beat, then sweep the needle back to rest
    await new Promise(r=>setTimeout(r,900));
    setGauge(0,"var(--faint)","done"); setProg(0,"var(--faint)");
  }catch(e){ phaseLabel("failed",false);
    ["s-down","s-up","s-ping"].forEach(id=>{ if(document.getElementById(id).textContent.trim()==="…") setM(id,"—",""); }); }
  document.querySelectorAll(".metric.active").forEach(m=>m.classList.remove("active"));
  btn.disabled=false; btn.classList.remove("spin"); lbl.textContent="Run speed test";
  SPEEDING=false; loadHistory();
}

function fmtSpeed(v){ return v>=100?Math.round(v):(+v).toFixed(1); }
const CSVBTN='<a class="csvbtn" href="/api/history.csv" download="netscope-speedtests.csv">'+
  '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 4v11"/><path d="M7 11l5 5 5-5"/><path d="M4 20h16"/></svg>Export CSV</a>';
function bandChip(r){
  if(!r.band) return '<span class="hb"><i style="background:var(--line)"></i><em>—</em></span>';
  const bk=band(r.band);
  return '<span class="hb"><i style="background:'+bk.hex+'"></i>'+esc(r.band)+
    (r.ssid?' <em>'+esc(r.ssid)+'</em>':'')+'</span>';
}
async function loadHistory(){
  const el=document.getElementById("hist");
  try{
    const h=await (await fetch("/api/history")).json();
    if(!h.length){ el.innerHTML='<h3>History</h3><div class="histempty">No tests saved yet — run one above and it’s kept here forever.</div>'; return; }
    const rows=h.map((r,i)=>'<div class="histrow" style="animation-delay:'+Math.min(i*40,400)+'ms">'+
      '<span class="ht">'+esc(r.ts)+'</span>'+bandChip(r)+
      '<span class="hd">▼ '+fmtSpeed(r.download_mbps)+' Mbps</span>'+
      '<span class="hu">▲ '+fmtSpeed(r.upload_mbps)+' Mbps</span>'+
      '<span class="hp">'+(r.ping_ms!=null?Math.round(r.ping_ms)+' ms':'—')+'</span></div>').join("");
    el.innerHTML='<h3>History <span style="color:var(--faint);font-weight:500">('+h.length+' saved)</span>'+CSVBTN+'</h3>'+rows;
  }catch(e){ el.innerHTML=''; }
}

function renderWifi(w){
  const el=document.getElementById("wifi"), live=document.getElementById("live");
  if(w.error){el.innerHTML='<div class="err">'+esc(w.error)+'</div>';return;}
  if(!w.connected||!w.current){
    el.innerHTML='<div class="empty">Not connected to Wi-Fi.</div>';
    document.getElementById("liveText").textContent="Not connected to Wi-Fi";
    setStat("m-band","—",""); setStat("m-sig","—","");
    return;
  }
  const c=w.current, bk=band(c.band);
  document.getElementById("liveText").innerHTML='Connected to <b style="color:var(--txt);font-weight:600">'+esc(c.ssid)+'</b> · '+esc(c.band);
  live.querySelector(".dot").style.background=bk.c;
  setStat("m-band",'<span style="color:'+bk.hex+'">'+esc(c.band||"—")+'</span>','channel '+esc(c.channel)+' · '+esc(c.width||""));
  if(c.rssi!=null) setStat("m-sig",esc(c.quality),c.rssi+' dBm · '+c.signal_pct+'%'); else setStat("m-sig","—","");
  const sig=c.rssi==null?"":'<div class="sigbox"><div class="lab">Signal</div>'+bars(c.bars)+'<div class="q"><b>'+esc(c.quality)+'</b> · '+c.rssi+' dBm · '+c.signal_pct+'%</div></div>';
  const tiles=[bandInfo(c.band),widthInfo(c.width),speedInfo(c)].filter(Boolean);
  const explain=tiles.length?'<div class="explain">'+tiles.map(t=>'<div class="ex"><div class="xt">'+t.t+'</div><div class="xd">'+t.d+'</div></div>').join("")+'</div>':"";
  el.innerHTML='<div class="hero">'+
    '<div class="badge-band" style="background:'+bk.hex+'"><span class="n">'+esc((c.band||"?").replace(" GHz",""))+'</span><span class="u">'+(c.band?"GHz":"")+'</span></div>'+
    '<div class="hero-main"><div class="ssid">'+esc(c.ssid)+'</div>'+
      '<div class="gen">'+esc(c.generation)+' · '+esc(c.standard)+'</div>'+
      '<div class="pills">'+
        '<span class="pill"><b>Channel</b>'+esc(c.channel)+'</span>'+
        '<span class="pill"><b>Width</b>'+esc(c.width||"—")+'</span>'+
        '<span class="pill"><b>Security</b>'+esc(c.security)+'</span>'+
        (c.rate?'<span class="pill"><b>Link rate</b>'+esc(c.rate)+' Mbps</span>':"")+
        (c.country?'<span class="pill"><b>Region</b>'+esc(c.country)+'</span>':"")+
      '</div></div>'+sig+'</div>'+explain;
}

function lockIcon(open){return open
  ?'<svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V7a4 4 0 0 1 7-2.6"/></svg>'
  :'<svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>';}

function renderNearby(w){
  const el=document.getElementById("nearby"), list=w.nearby||[];
  document.getElementById("nearbyCount").textContent=list.length?'('+list.length+')':'';
  if(!list.length){el.innerHTML='<div class="empty">No other networks detected.</div>';return;}
  const byBand={}; list.forEach(n=>{const b=n.band||"Other";(byBand[b]=byBand[b]||[]).push(n);});
  let html="";
  ["2 GHz","5 GHz","6 GHz","Other"].forEach(b=>{
    if(!byBand[b])return; const bk=band(b), g=byBand[b];
    const note=BANDNOTE[b]?' <span class="note">— '+BANDNOTE[b]+'</span>':"";
    html+='<div class="grp"><span class="bd" style="background:'+bk.c+'"></span>'+esc(b)+' · '+g.length+' network'+(g.length>1?"s":"")+note+'</div><div class="nets">';
    g.forEach(n=>{
      const open=/open/i.test(n.security);
      const r=n.rssi==null?'<span class="rssi">—</span>':bars(Math.max(1,n.bars),true)+'<span class="rssi">'+n.rssi+' dBm</span>';
      html+='<div class="net"><span class="nm">'+esc(n.ssid)+'</span><span class="ch">ch '+esc(n.channel)+'</span><span class="lock'+(open?" open":"")+'">'+lockIcon(open)+esc(n.security.replace(" (no password)",""))+'</span>'+r+'</div>';
    });
    html+="</div>";
  });
  el.innerHTML=html;
}

async function loadDevices(quick){
  const host=document.getElementById("devices");
  if(!DEVICES.length) host.innerHTML='<div class="loading"><span class="spinner"></span>'+(quick?"Reading known devices…":"Sweeping the network…")+'</div>';
  try{
    const d=await (await fetch("/api/devices"+(quick?"?quick=1":""))).json();
    if(d.error){if(!DEVICES.length) host.innerHTML='<div class="err">'+esc(d.error)+'</div>';return;}
    DEVICES=d.devices; META=d.meta; updateMeta(); renderDevices();
  }catch(e){if(!DEVICES.length) host.innerHTML='<div class="err">Device scan failed.</div>';}
}

function updateMeta(){
  const m=META;
  setStat("m-dev",m.host_count,m.mode==="quick"?'<span class="spinner" style="width:11px;height:11px;margin:0 6px 0 0"></span>full sweep running…':"on this network");
  setStat("m-net",esc(m.cidr||"—"),m.gateway?'gateway '+esc(m.gateway):"");
  const parts=[
    'interface <b>'+esc(m.interface||"?")+'</b>',
    'this Mac <b>'+esc(m.my_ip||"?")+'</b>',
    'subnet <b>'+esc(m.cidr||"?")+'</b>',
    m.mode==="full"?'scanned <b>'+m.scanned+'</b> addresses in '+m.duration+'s':'quick view',
    m.timestamp?'updated '+esc(m.timestamp):''
  ].filter(Boolean);
  document.getElementById("meta").innerHTML=parts.map(p=>'<span>'+p+'</span>').join("");
}

function arrow(k){return sortKey===k?'<span class="ar">'+(sortDir>0?"▲":"▼")+'</span>':'';}
function sortBy(k){if(sortKey===k)sortDir*=-1;else{sortKey=k;sortDir=1;}renderDevices();}
function ipNum(ip){return ip.split(".").reduce((a,o)=>a*256+(+o),0);}

function renderDevices(){
  const q=(document.getElementById("search").value||"").toLowerCase();
  let rows=DEVICES.filter(d=>!q||[d.ip,d.hostname,d.vendor,d.mac,d.kind,d.guess].some(x=>(x||"").toLowerCase().includes(q)));
  rows.sort((a,b)=>{let x,y;if(sortKey==="ip"){x=ipNum(a.ip);y=ipNum(b.ip);}else{x=(a[sortKey]||"").toLowerCase();y=(b[sortKey]||"").toLowerCase();}return (x>y?1:x<y?-1:0)*sortDir;});
  document.getElementById("devcount").textContent=rows.length+" shown";
  document.getElementById("devTitleCount").textContent=DEVICES.length?'('+DEVICES.length+')':'';
  const host=document.getElementById("devices");
  if(!rows.length){host.innerHTML='<div class="empty">No devices match your filter.</div>';return;}
  // macOS hides MAC addresses from apps without the Local Network permission —
  // without them there are no vendors and no device guesses. Tell the user how to fix it.
  const noMacs=DEVICES.length>=4&&DEVICES.every(d=>!d.mac);
  let html=noMacs?'<div class="notice"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 9v4M12 17h.01"/><path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/></svg><div><b>macOS is hiding device details from NetScope</b> — MAC addresses are redacted, so vendors and “possibly iPhone”-style guesses can’t be shown.<br>Fix: open <b>System Settings → Privacy &amp; Security → Local Network</b>, switch <b>NetScope</b> on, then quit and reopen the app.</div></div>':'';
  html+='<table><thead><tr><th style="width:46px"></th>'+
    '<th onclick="sortBy(\'ip\')">IP address '+arrow("ip")+'</th>'+
    '<th onclick="sortBy(\'hostname\')">Name '+arrow("hostname")+'</th>'+
    '<th onclick="sortBy(\'vendor\')">Vendor '+arrow("vendor")+'</th>'+
    '<th onclick="sortBy(\'kind\')">Type '+arrow("kind")+'</th>'+
    '<th onclick="sortBy(\'mac\')">MAC address '+arrow("mac")+'</th></tr></thead><tbody>';
  rows.forEach(d=>{
    let tags="";
    if(d.is_self) tags+='<span class="tag you">THIS MAC</span>';
    if(d.is_gateway) tags+='<span class="tag gw">ROUTER</span>';
    if(d.random_mac) tags+='<span class="tag rnd" title="Randomised / private MAC — vendor not identifiable">PRIVATE</span>';
    html+='<tr><td>'+iconCell(d.type)+'</td>'+
      '<td><span class="dip">'+esc(d.ip)+'</span>'+tags+'</td>'+
      '<td>'+(d.hostname?esc(d.hostname):'<span class="dash">—</span>')+'</td>'+
      '<td>'+(d.vendor?esc(d.vendor):'<span class="dash">—</span>')+'</td>'+
      '<td class="kind">'+esc(d.kind)+(d.guess?'<div class="guess" title="'+esc(d.guess_why?"Guessed because "+d.guess_why:"")+'">≈ '+esc(d.guess_conf)+' '+esc(d.guess)+'</div>':'')+'</td>'+
      '<td class="mac">'+(d.mac?esc(d.mac):'<span class="dash">—</span>')+'</td></tr>';
  });
  host.innerHTML=html+"</tbody></table>";
}

async function rescan(){
  const btn=document.getElementById("rescan");
  btn.disabled=true; btn.classList.add("spin");
  document.getElementById("rescanLabel").textContent="Scanning…";
  await Promise.all([loadWifi(), loadDevices(false)]);
  btn.disabled=false; btn.classList.remove("spin");
  document.getElementById("rescanLabel").textContent="Rescan";
}

loadWifi();
loadIsp();
loadHistory();
(async()=>{ await loadDevices(true); await loadDevices(false); })();
</script>
</body>
</html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass  # quiet

    def _send(self, body, ctype="application/json", extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        # never cache: the page changes between app versions but keeps one URL
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _stream_speedtest(self):
        if not SPEED_LOCK.acquire(blocking=False):
            self._send(json.dumps({"error": "A speed test is already running."}))
            return
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()

            def emit(obj):
                self.wfile.write((json.dumps(obj) + "\n").encode("utf-8"))
                self.wfile.flush()

            speed_stream(emit)
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            SPEED_LOCK.release()

    def do_GET(self):
        try:
            if self.path == "/" or self.path.startswith("/index"):
                self._send(PAGE, "text/html; charset=utf-8")
            elif self.path == "/api/wifi":
                self._send(json.dumps(get_wifi()))
            elif self.path.startswith("/api/devices"):
                quick = "quick=1" in self.path
                self._send(json.dumps(scan_devices(quick=quick)))
            elif self.path == "/api/isp":
                self._send(json.dumps(isp_info()))
            elif self.path == "/api/history":
                self._send(json.dumps(load_history()))
            elif self.path == "/api/history.csv":
                self._send(history_csv(), "text/csv; charset=utf-8",
                           {"Content-Disposition":
                            'attachment; filename="netscope-speedtests.csv"'})
            elif self.path == "/api/speedtest/stream":
                self._stream_speedtest()
            elif self.path.startswith("/api/speedtest/"):
                phase = self.path.rsplit("/", 1)[1]
                fn = {"ping": speed_ping, "down": speed_down,
                      "up": speed_up}.get(phase)
                if not fn:
                    self._send(json.dumps({"error": "Unknown test phase."}))
                elif not SPEED_LOCK.acquire(blocking=False):
                    self._send(json.dumps({"error": "A speed test is already running."}))
                else:
                    try:
                        result = fn()
                    except Exception as e:
                        result = {"error": "Speed test failed "
                                           f"({e.__class__.__name__})."}
                    finally:
                        SPEED_LOCK.release()
                    self._send(json.dumps(result))
            else:
                self.send_error(404)
        except BrokenPipeError:
            pass
        except Exception as e:
            try:
                self._send(json.dumps({"error": str(e)}))
            except Exception:
                pass


def main():
    global PORT
    args = sys.argv
    no_open = "--no-open" in args
    port_file = None
    if "--port" in args:
        try:
            PORT = int(args[args.index("--port") + 1])
        except (ValueError, IndexError):
            pass
    if "--port-file" in args:
        try:
            port_file = args[args.index("--port-file") + 1]
        except IndexError:
            pass
    if "--arp-file" in args:
        try:
            global ARP_FILE
            ARP_FILE = args[args.index("--arp-file") + 1]
        except IndexError:
            pass
    httpd = None
    for port in range(PORT, PORT + 50):
        try:
            httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
            PORT = port
            break
        except OSError:
            continue
    if not httpd:
        print("Could not bind a local port.", file=sys.stderr)
        sys.exit(1)

    url = f"http://127.0.0.1:{PORT}/"
    # The native app passes --port-file; we write the chosen URL there so the
    # WKWebView knows which port we actually bound.
    if port_file:
        try:
            with open(port_file, "w") as f:
                f.write(url)
        except OSError:
            pass
    print("\n  NetScope is running")
    print(f"      Open:  {url}")
    print("      Stop:  press Ctrl+C\n")
    if not no_open:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n  Bye!\n")
        httpd.shutdown()


if __name__ == "__main__":
    main()
