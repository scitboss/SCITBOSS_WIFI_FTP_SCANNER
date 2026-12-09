#!/usr/bin/env python3
"""
SC-IT BOSS WiFi & FTP Network Scanner  (FIXED BUILD)
- Shows ALL FTP scan results (Open/Closed/Filtered/Verified)
- Auto-detects your network range and ARP devices
- Better FTP banner/protocol detection

DEVELOPED BY SC-IT BOSS
Website: https://www.scitboss.com
SoftKey Bazar: https://www.softkeybazar.com
GitHub: https://github.com/scitboss
"""

import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import socket
import ftplib
import ssl
import subprocess
import threading
import queue
import ipaddress
import platform
import os
import sys
import time
import datetime
import csv
import re
import webbrowser
import concurrent.futures
from collections import OrderedDict

# ============================================================================
# CONSTANTS
# ============================================================================
APP_NAME = "SC-IT BOSS WiFi & FTP Network Scanner"
APP_VERSION = "1.1.0"
DEVELOPER = "SC-IT BOSS"
WEBSITE = "https://www.scitboss.com"
SOFTKEY_BAZAR = "https://www.softkeybazar.com"
GITHUB = "https://github.com/scitboss"

COLORS = {
    "bg_dark": "#1a1a2e", "bg_medium": "#16213e", "bg_light": "#0f3460",
    "bg_panel": "#1e2a4a", "bg_input": "#253553",
    "accent": "#e94560", "accent_hover": "#ff6b6b",
    "accent_orange": "#ff9f43", "accent_orange_hover": "#ffb86b",
    "text_primary": "#ffffff", "text_secondary": "#b8c1ec",
    "text_muted": "#6c7a9c",
    "success": "#2ecc71", "warning": "#f39c12",
    "danger": "#e74c3c", "info": "#3498db",
    "border": "#2d3f6b",
}

DEFAULT_FTP_PORT = 21
DEFAULT_TIMEOUT = 2.5
DEFAULT_WORKERS = 80

# ============================================================================
# UTILITIES
# ============================================================================
def get_timestamp():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def validate_ip(ip_str):
    try:
        ipaddress.ip_address(ip_str)
        return True
    except ValueError:
        return False


def run_command(cmd, timeout=15):
    try:
        flags = subprocess.CREATE_NO_WINDOW if platform.system() == "Windows" else 0
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout, creationflags=flags)
        return r.stdout, r.stderr, r.returncode
    except Exception as e:
        return "", str(e), -1


def resolve_hostname(hostname):
    try:
        return socket.gethostbyname(hostname), None
    except socket.gaierror as e:
        return None, f"DNS failed: {e}"
    except Exception as e:
        return None, f"Resolve error: {e}"


def sanitize_for_csv(v):
    if v is None:
        return ""
    return str(v).replace("\r", " ").replace("\n", " ").strip()


# ============================================================================
# NETWORK INFO — auto-detect range
# ============================================================================
class NetworkInfo:

    @staticmethod
    def get_local_ip():
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.connect(("8.8.8.8", 80))
                return s.getsockname()[0]
            finally:
                s.close()
        except Exception:
            try:
                return socket.gethostbyname(socket.gethostname())
            except Exception:
                return "127.0.0.1"

    @staticmethod
    def get_hostname():
        try:
            return socket.gethostname()
        except Exception:
            return "Unknown"

    @staticmethod
    def get_interface_cidr():
        """Return (ip, prefix) of primary active interface. Uses ipconfig or route."""
        system = platform.system()
        if system == "Windows":
            stdout, _, rc = run_command(["ipconfig"])
            if rc == 0:
                lines = stdout.splitlines()
                cur_ip, cur_mask = None, None
                for line in lines:
                    m = re.search(r"IPv4 Address[^:]*:\s*(\d+\.\d+\.\d+\.\d+)", line)
                    if m:
                        cur_ip = m.group(1)
                    m = re.search(r"Subnet Mask[^:]*:\s*(\d+\.\d+\.\d+\.\d+)", line)
                    if m:
                        cur_mask = m.group(1)
                    if cur_ip and cur_mask and not cur_ip.startswith("127.") and not cur_ip.startswith("169.254."):
                        try:
                            iface = ipaddress.IPv4Interface(f"{cur_ip}/{cur_mask}")
                            return str(iface.ip), iface.network.prefixlen
                        except Exception:
                            pass
                        cur_ip, cur_mask = None, None
        # Fallback
        try:
            local = NetworkInfo.get_local_ip()
            if local and not local.startswith("127."):
                return local, 24
        except Exception:
            pass
        return "127.0.0.1", 24

    @staticmethod
    def get_local_network_range():
        """Return list of host IPs on the local subnet."""
        ip, prefix = NetworkInfo.get_interface_cidr()
        try:
            net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
            hosts = list(net.hosts())
            # cap at /22 (1022 hosts) to avoid huge scans
            if len(hosts) > 1022:
                hosts = hosts[:1022]
            return [str(h) for h in hosts], str(net)
        except Exception:
            # common fallback
            base = ".".join(ip.split(".")[:3])
            return [f"{base}.{i}" for i in range(1, 255)], f"{base}.0/24"

    @staticmethod
    def get_gateway():
        if platform.system() == "Windows":
            stdout, _, _ = run_command(["ipconfig"])
            for line in stdout.splitlines():
                if "Default Gateway" in line:
                    m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                    if m and m.group(1) != "0.0.0.0":
                        return m.group(1)
        return None

    @staticmethod
    def get_dns_servers():
        dns = []
        if platform.system() == "Windows":
            stdout, _, _ = run_command(["ipconfig", "/all"])
            capture = False
            for line in stdout.splitlines():
                if "DNS Servers" in line:
                    capture = True
                    m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                    if m:
                        dns.append(m.group(1))
                elif capture:
                    m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                    if m and line.startswith(" "):
                        dns.append(m.group(1))
                    else:
                        capture = False
        return list(OrderedDict.fromkeys(dns))

    @staticmethod
    def get_arp_table():
        """Return dict {ip: mac} from ARP table."""
        devices = {}
        if platform.system() == "Windows":
            stdout, _, _ = run_command(["arp", "-a"])
            for line in stdout.splitlines():
                m = re.match(r"\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})\s+\w+", line)
                if m:
                    devices[m.group(1)] = m.group(2)
        else:
            stdout, _, _ = run_command(["arp", "-n"])
            for line in stdout.splitlines():
                m = re.match(r"\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:]{17})\s+\S+", line)
                if m:
                    devices[m.group(1)] = m.group(2)
        return devices

    @staticmethod
    def ping_sweep(ip_list, timeout=0.5, max_workers=100):
        """Quick reachability check via TCP port 80/443 connect (no ICMP privileges needed)."""
        reachable = []
        lock = threading.Lock()

        def probe(ip):
            for port in (80, 443, 21, 22, 23, 139, 445):
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(timeout)
                    if s.connect_ex((ip, port)) == 0:
                        with lock:
                            reachable.append(ip)
                        s.close()
                        return
                    s.close()
                except Exception:
                    pass

        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
            list(ex.map(probe, ip_list))
        return reachable


# ============================================================================
# WIFI SCANNER
# ============================================================================
class WiFiScanner:
    @staticmethod
    def scan_wifi_networks():
        nets = []
        if platform.system() != "Windows":
            return nets
        stdout, _, rc = run_command(["netsh", "wlan", "show", "networks", "mode=bssid"], 15)
        if rc != 0:
            return nets
        current = None
        for line in stdout.splitlines():
            s = line.strip()
            if s.startswith("SSID ") and "BSSID" not in s and ":" in s:
                if current and "ssid" in current:
                    nets.append(current)
                current = {"ssid": s.split(":", 1)[1].strip(), "bssid": "",
                           "signal": "", "security": "", "auth": ""}
            elif s.startswith("BSSID") and ":" in s and current:
                current["bssid"] = s.split(":", 1)[1].strip()
            elif s.startswith("Signal") and ":" in s and current:
                current["signal"] = s.split(":", 1)[1].strip()
            elif s.startswith("Authentication") and ":" in s and current:
                current["auth"] = s.split(":", 1)[1].strip()
            elif s.startswith("Encryption") and ":" in s and current:
                current["security"] = s.split(":", 1)[1].strip()
        if current and "ssid" in current:
            nets.append(current)
        return nets

    @staticmethod
    def get_connected_wifi():
        info = {}
        if platform.system() != "Windows":
            return info
        stdout, _, _ = run_command(["netsh", "wlan", "show", "interfaces"], 10)
        for line in stdout.splitlines():
            s = line.strip()
            if s.startswith("SSID") and "BSSID" not in s and ":" in s:
                info["ssid"] = s.split(":", 1)[1].strip()
            elif s.startswith("BSSID") and ":" in s:
                info["bssid"] = s.split(":", 1)[1].strip()
            elif s.startswith("Signal") and ":" in s:
                info["signal"] = s.split(":", 1)[1].strip()
            elif s.startswith("Authentication") and ":" in s:
                info["auth"] = s.split(":", 1)[1].strip()
        return info


# ============================================================================
# FTP SCANNER  (fixed — shows EVERY result)
# ============================================================================
class FTPScanResult:
    def __init__(self, host, port):
        self.host = host
        self.port = port
        self.ip = ""
        self.status = "Unknown"
        self.banner = ""
        self.response = ""
        self.protocol = "FTP"
        self.ftps_supported = False
        self.last_checked = ""
        self.details = ""
        self.link = ""

    def to_dict(self):
        return self.__dict__.copy()


class FTPScanner:

    @staticmethod
    def _grab_banner(sock, timeout):
        """Read FTP banner; tolerate split packets."""
        banner_parts = []
        sock.settimeout(timeout)
        deadline = time.time() + timeout
        try:
            while time.time() < deadline:
                try:
                    data = sock.recv(1024)
                    if not data:
                        break
                    banner_parts.append(data.decode("utf-8", errors="replace"))
                    if "\n" in banner_parts[-1]:
                        break
                except socket.timeout:
                    break
        except Exception:
            pass
        return "".join(banner_parts).strip()

    @staticmethod
    def scan_one(host, port, timeout=DEFAULT_TIMEOUT):
        """Scan a single host:port. Returns FTPScanResult with FULL state info."""
        r = FTPScanResult(host, port)
        r.last_checked = get_timestamp()

        # Resolve if not IP
        if validate_ip(host):
            r.ip = host
        else:
            ip, err = resolve_hostname(host)
            if err:
                r.status = "DNS Failure"
                r.details = err
                return r
            r.ip = ip

        # TCP connect
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        start = time.time()
        try:
            code = sock.connect_ex((r.ip, port))
        except Exception as e:
            sock.close()
            r.status = "Error"
            r.details = str(e)
            return r
        elapsed_ms = int((time.time() - start) * 1000)

        if code != 0:
            sock.close()
            if code in (10060,):
                r.status = "Filtered"
                r.details = f"Timeout ({elapsed_ms} ms)"
            elif code in (10061, 111):
                r.status = "Closed"
                r.details = f"Connection refused ({elapsed_ms} ms)"
            else:
                r.status = "Closed"
                r.details = f"errno={code} ({elapsed_ms} ms)"
            return r

        # Port OPEN
        r.status = "Open"
        r.details = f"TCP open ({elapsed_ms} ms)"

        # Try to grab banner
        banner = FTPScanner._grab_banner(sock, timeout)
        r.banner = banner
        r.response = banner

        try:
            sock.close()
        except Exception:
            pass

        # Try FTP protocol handshake
        try:
            ftp = ftplib.FTP()
            ftp.connect(r.ip, port, timeout=timeout)
            try:
                welcome = ftp.getwelcome()
            except Exception:
                welcome = banner
            r.banner = welcome or banner
            r.response = r.banner
            r.status = "FTP Verified"
            r.protocol = "FTP"
            try:
                ftp.quit()
            except Exception:
                try: ftp.close()
                except Exception: pass

            # Try FTPS on 21
            if port == 21:
                try:
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    ftps = ftplib.FTP_TLS(context=ctx)
                    ftps.connect(r.ip, port, timeout=timeout)
                    ftps.auth()
                    r.ftps_supported = True
                    r.protocol = "FTPS"
                    try: ftps.quit()
                    except Exception: pass
                except Exception:
                    r.ftps_supported = False

            scheme = "ftps" if r.ftps_supported else "ftp"
            r.link = f"{scheme}://{host}:{port}" if port != 21 else f"{scheme}://{host}"
        except ftplib.error_perm as e:
            # Server responded but rejected command — still an FTP service
            r.status = "FTP Verified"
            r.protocol = "FTP"
            r.details += f" | protocol: {e}"
            r.link = f"ftp://{host}:{port}" if port != 21 else f"ftp://{host}"
        except ftplib.all_errors as e:
            # Port open, banner may or may not be FTP
            if banner and ("220" in banner or "FTP" in banner.upper()):
                r.status = "FTP-Like Response"
                r.details += f" | handshake: {e}"
                r.link = f"ftp://{host}:{port}" if port != 21 else f"ftp://{host}"
            else:
                r.status = "Open (Non-FTP)"
                r.details += f" | {e}"
        except Exception as e:
            r.status = "Open (Error)"
            r.details += f" | {e}"
        return r

    @staticmethod
    def scan_host_ports(host, ports, timeout=DEFAULT_TIMEOUT):
        return [FTPScanner.scan_one(host, p, timeout) for p in ports]


# ============================================================================
# ONLINE FTP CHECKER
# ============================================================================
class OnlineFTPChecker:
    @staticmethod
    def check(host, port=21, timeout=DEFAULT_TIMEOUT):
        host = host.strip()
        for prefix in ("ftp://", "ftps://", "http://", "https://"):
            if host.lower().startswith(prefix):
                if prefix in ("http://", "https://"):
                    r = FTPScanResult(host, port)
                    r.status = "Invalid Target"
                    r.details = "This is an HTTP URL. Enter a hostname or IP only."
                    r.last_checked = get_timestamp()
                    return r
                host = host[len(prefix):]
        if "/" in host:
            host = host.split("/")[0]
        if ":" in host and host.count(":") == 1:
            parts = host.split(":")
            host = parts[0]
            try: port = int(parts[1])
            except Exception: pass
        return FTPScanner.scan_one(host, port, timeout)


# ============================================================================
# HISTORY
# ============================================================================
class ScanHistory:
    def __init__(self):
        self.entries = []
        self.lock = threading.Lock()

    def add(self, cat, summary, details=""):
        with self.lock:
            self.entries.append({
                "timestamp": get_timestamp(), "category": cat,
                "summary": summary, "details": details})

    def get_all(self):
        with self.lock:
            return list(self.entries)

    def clear(self):
        with self.lock:
            self.entries = []


# ============================================================================
# MAIN APP
# ============================================================================
class SCITBOSSApp(tk.Tk):

    def __init__(self):
        super().__init__()
        self.title(APP_NAME)
        self.geometry("1400x860")
        self.minsize(1200, 700)
        self.configure(bg=COLORS["bg_dark"])

        self.history = ScanHistory()
        self.stop_event = threading.Event()
        self.ui_queue = queue.Queue()
        self.scan_running = False
        self.ftp_results = []
        self.ftp_link_results = []
        self.wifi_results = []
        self.arp_devices = {}
        self.network_range_label = ""

        self._build_styles()
        self._build_layout()
        self._build_pages()
        self._show_page("overview")
        self._process_queue()
        self._update_clock()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ---------------- styles ----------------
    def _build_styles(self):
        style = ttk.Style(self)
        try: style.theme_use("clam")
        except Exception: pass
        style.configure("TFrame", background=COLORS["bg_dark"])
        style.configure("TLabel", background=COLORS["bg_dark"], foreground=COLORS["text_primary"])
        style.configure("Heading.TLabel", background=COLORS["bg_dark"],
                        foreground=COLORS["accent_orange"], font=("Segoe UI", 18, "bold"))
        style.configure("Accent.TButton", background=COLORS["accent"], foreground="#fff",
                        font=("Segoe UI", 10, "bold"), padding=(14, 8), borderwidth=0)
        style.map("Accent.TButton", background=[("active", COLORS["accent_hover"])])
        style.configure("Orange.TButton", background=COLORS["accent_orange"],
                        foreground="#1a1a2e", font=("Segoe UI", 10, "bold"),
                        padding=(14, 8), borderwidth=0)
        style.map("Orange.TButton", background=[("active", COLORS["accent_orange_hover"])])
        style.configure("Secondary.TButton", background=COLORS["bg_light"],
                        foreground=COLORS["text_primary"], font=("Segoe UI", 10),
                        padding=(12, 7), borderwidth=0)
        style.map("Secondary.TButton", background=[("active", COLORS["bg_panel"])])
        style.configure("Danger.TButton", background=COLORS["danger"], foreground="#fff",
                        font=("Segoe UI", 10, "bold"), padding=(12, 7), borderwidth=0)
        style.map("Danger.TButton", background=[("active", "#ff5e5e")])
        style.configure("Treeview", background=COLORS["bg_panel"],
                        fieldbackground=COLORS["bg_panel"], foreground=COLORS["text_primary"],
                        rowheight=25, font=("Segoe UI", 9), borderwidth=0)
        style.configure("Treeview.Heading", background=COLORS["bg_light"],
                        foreground=COLORS["accent_orange"], font=("Segoe UI", 9, "bold"),
                        padding=4)
        style.map("Treeview", background=[("selected", COLORS["accent"])],
                  foreground=[("selected", "#fff")])
        style.configure("Horizontal.TProgressbar", background=COLORS["accent_orange"],
                        troughcolor=COLORS["bg_input"])

    # ---------------- layout ----------------
    def _build_layout(self):
        top = tk.Frame(self, bg=COLORS["bg_medium"], height=60)
        top.pack(side="top", fill="x")
        top.pack_propagate(False)
        tk.Label(top, text="🚀 SC-IT BOSS", bg=COLORS["bg_medium"],
                 fg=COLORS["accent_orange"], font=("Segoe UI", 16, "bold")).pack(side="left", padx=18)
        tk.Label(top, text="WiFi & FTP Network Scanner", bg=COLORS["bg_medium"],
                 fg=COLORS["text_secondary"], font=("Segoe UI", 10)).pack(side="left")
        self.clock_lbl = tk.Label(top, text="", bg=COLORS["bg_medium"],
                                  fg=COLORS["text_secondary"], font=("Consolas", 10))
        self.clock_lbl.pack(side="right", padx=18)

        body = tk.Frame(self, bg=COLORS["bg_dark"])
        body.pack(fill="both", expand=True)

        side = tk.Frame(body, bg=COLORS["bg_medium"], width=220)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        tk.Label(side, text="NAVIGATION", bg=COLORS["bg_medium"],
                 fg=COLORS["text_muted"], font=("Segoe UI", 8, "bold")).pack(
            anchor="w", padx=18, pady=(18, 6))

        nav = [
            ("overview", "📊  Overview"),
            ("wifi", "📶  WiFi Networks"),
            ("ftp", "🔍  FTP Scanner"),
            ("online", "🌐  Online FTP Checker"),
            ("links", "🔗  FTP Link Generator"),
            ("netinfo", "🖧  Network Information"),
            ("history", "🕘  Scan History"),
            ("settings", "⚙  Settings"),
            ("about", "ℹ  About"),
        ]
        self.nav_btns = {}
        for k, lbl in nav:
            b = tk.Button(side, text=lbl, bg=COLORS["bg_medium"],
                          fg=COLORS["text_secondary"], font=("Segoe UI", 10),
                          anchor="w", padx=18, pady=9, bd=0, relief="flat",
                          activebackground=COLORS["bg_light"],
                          activeforeground=COLORS["accent_orange"],
                          cursor="hand2", command=lambda key=k: self._show_page(key))
            b.pack(fill="x", pady=1)
            self.nav_btns[k] = b

        foot = tk.Frame(side, bg=COLORS["bg_medium"])
        foot.pack(side="bottom", fill="x", pady=10)
        tk.Label(foot, text=f"v{APP_VERSION}", bg=COLORS["bg_medium"],
                 fg=COLORS["text_muted"], font=("Segoe UI", 8)).pack()
        tk.Label(foot, text=f"© {DEVELOPER}", bg=COLORS["bg_medium"],
                 fg=COLORS["accent_orange"], font=("Segoe UI", 8, "bold")).pack()

        self.content = tk.Frame(body, bg=COLORS["bg_dark"])
        self.content.pack(side="left", fill="both", expand=True)

        sb = tk.Frame(self, bg=COLORS["bg_medium"], height=26)
        sb.pack(side="bottom", fill="x")
        sb.pack_propagate(False)
        self.status_lbl = tk.Label(sb, text="Ready", bg=COLORS["bg_medium"],
                                    fg=COLORS["text_secondary"], font=("Segoe UI", 9), anchor="w")
        self.status_lbl.pack(side="left", padx=12)
        self.status_dot = tk.Label(sb, text="●", bg=COLORS["bg_medium"],
                                    fg=COLORS["success"], font=("Segoe UI", 12))
        self.status_dot.pack(side="right", padx=12)

    # ---------------- pages ----------------
    def _build_pages(self):
        self.pages = {
            "overview": self._build_overview(),
            "wifi": self._build_wifi(),
            "ftp": self._build_ftp(),
            "online": self._build_online(),
            "links": self._build_links(),
            "netinfo": self._build_netinfo(),
            "history": self._build_history(),
            "settings": self._build_settings(),
            "about": self._build_about(),
        }

    def _show_page(self, key):
        if key not in self.pages:
            return
        for c in self.content.winfo_children():
            c.pack_forget()
        self.pages[key].pack(fill="both", expand=True)
        for k, b in self.nav_btns.items():
            b.configure(bg=COLORS["bg_light"] if k == key else COLORS["bg_medium"],
                        fg=COLORS["accent_orange"] if k == key else COLORS["text_secondary"])

    def _update_clock(self):
        try:
            self.clock_lbl.configure(text=datetime.datetime.now().strftime("%Y-%m-%d  %H:%M:%S"))
            self.after(1000, self._update_clock)
        except Exception:
            pass

    def _set_status(self, msg, kind="info"):
        color = {"info": COLORS["text_secondary"], "success": COLORS["success"],
                 "warning": COLORS["warning"], "danger": COLORS["danger"]}.get(kind, COLORS["text_secondary"])
        self.status_lbl.configure(text=msg, fg=color)
        self.status_dot.configure(fg=color)

    def _process_queue(self):
        try:
            while True:
                fn = self.ui_queue.get_nowait()
                try: fn()
                except Exception as e: print(f"UI error: {e}", file=sys.stderr)
        except queue.Empty:
            pass
        self.after(80, self._process_queue)

    def _log(self, msg):
        self.history.add("Activity", msg)

    # ============ overview ============
    def _build_overview(self):
        p = tk.Frame(self.content, bg=COLORS["bg_dark"])
        tk.Label(p, text="Dashboard Overview", bg=COLORS["bg_dark"],
                 fg=COLORS["accent_orange"], font=("Segoe UI", 20, "bold")).pack(
            anchor="w", padx=24, pady=(20, 4))
        tk.Label(p, text="Live network status and quick actions", bg=COLORS["bg_dark"],
                 fg=COLORS["text_secondary"], font=("Segoe UI", 10)).pack(anchor="w", padx=24, pady=(0, 16))

        cards = tk.Frame(p, bg=COLORS["bg_dark"])
        cards.pack(fill="x", padx=24)
        self.stat = {}
        for i, (k, lbl, color) in enumerate([
            ("local_ip", "Local IP", COLORS["info"]),
            ("gateway", "Gateway", COLORS["info"]),
            ("wifi", "WiFi Networks", COLORS["accent_orange"]),
            ("ftp", "FTP Verified", COLORS["success"]),
            ("open", "Open Ports", COLORS["warning"]),
        ]):
            card = tk.Frame(cards, bg=COLORS["bg_panel"], highlightbackground=COLORS["border"],
                            highlightthickness=1)
            card.grid(row=0, column=i, padx=6, sticky="nsew")
            cards.grid_columnconfigure(i, weight=1)
            tk.Frame(card, bg=color, height=3).pack(fill="x")
            tk.Label(card, text=lbl.upper(), bg=COLORS["bg_panel"], fg=COLORS["text_muted"],
                     font=("Segoe UI", 8, "bold")).pack(anchor="w", padx=14, pady=(10, 2))
            v = tk.Label(card, text="—", bg=COLORS["bg_panel"], fg=COLORS["text_primary"],
                         font=("Segoe UI", 15, "bold"))
            v.pack(anchor="w", padx=14, pady=(0, 12))
            self.stat[k] = v

        act = tk.Frame(p, bg=COLORS["bg_dark"])
        act.pack(fill="x", padx=24, pady=16)
        tk.Label(act, text="Quick Actions", bg=COLORS["bg_dark"],
                 fg=COLORS["accent_orange"], font=("Segoe UI", 13, "bold")).pack(anchor="w")
        row = tk.Frame(act, bg=COLORS["bg_dark"])
        row.pack(anchor="w", pady=8)
        ttk.Button(row, text="📶 Scan WiFi", style="Accent.TButton",
                   command=lambda: (self._show_page("wifi"), self._scan_wifi())).pack(side="left", padx=(0, 8))
        ttk.Button(row, text="🔍 Scan My Network for FTP", style="Orange.TButton",
                   command=lambda: (self._show_page("ftp"), self._scan_my_network())).pack(side="left", padx=8)
        ttk.Button(row, text="🌐 Online FTP Checker", style="Secondary.TButton",
                   command=lambda: self._show_page("online")).pack(side="left", padx=8)

        info = tk.Frame(p, bg=COLORS["bg_panel"], highlightbackground=COLORS["border"], highlightthickness=1)
        info.pack(fill="both", expand=True, padx=24, pady=(8, 24))
        tk.Label(info, text="System Information", bg=COLORS["bg_panel"],
                 fg=COLORS["accent_orange"], font=("Segoe UI", 12, "bold")).pack(anchor="w", padx=16, pady=(10, 4))
        self.overview_text = tk.Text(info, bg=COLORS["bg_panel"], fg=COLORS["text_secondary"],
                                      font=("Consolas", 9), bd=0, height=10, wrap="word")
        self.overview_text.pack(fill="both", expand=True, padx=16, pady=(0, 12))
        self.overview_text.insert("end", "Click 'Scan WiFi' or open 'Network Information' to populate.\n")
        self.overview_text.configure(state="disabled")
        return p

    def _update_overview(self, conn, local_ip, gateway, net_range_label):
        dns = NetworkInfo.get_dns_servers()
        lines = [
            f"Hostname:       {NetworkInfo.get_hostname()}",
            f"Local IP:       {local_ip}",
            f"Gateway:        {gateway or 'N/A'}",
            f"DNS Servers:    {', '.join(dns) if dns else 'N/A'}",
            f"Network Range:  {net_range_label or 'N/A'}",
        ]
        if conn:
            lines += [f"Connected WiFi: {conn.get('ssid','N/A')}",
                      f"WiFi Signal:    {conn.get('signal','N/A')}",
                      f"WiFi Security:  {conn.get('auth','N/A')}"]
        text = "\n".join(lines)
        def upd():
            self.overview_text.configure(state="normal")
            self.overview_text.delete("1.0", "end")
            self.overview_text.insert("end", text)
            self.overview_text.configure(state="disabled")
            self.stat["local_ip"].configure(text=local_ip)
            self.stat["gateway"].configure(text=gateway or "—")
        self.ui_queue.put(upd)

    # ============ wifi ============
    def _build_wifi(self):
        p = tk.Frame(self.content, bg=COLORS["bg_dark"])
        tk.Label(p, text="WiFi Networks", bg=COLORS["bg_dark"], fg=COLORS["accent_orange"],
                 font=("Segoe UI", 20, "bold")).pack(anchor="w", padx=24, pady=(20, 4))
        tk.Label(p, text="Discover available wireless networks", bg=COLORS["bg_dark"],
                 fg=COLORS["text_secondary"], font=("Segoe UI", 10)).pack(anchor="w", padx=24, pady=(0, 12))

        ctrl = tk.Frame(p, bg=COLORS["bg_dark"])
        ctrl.pack(fill="x", padx=24, pady=(0, 8))
        ttk.Button(ctrl, text="🔄 Refresh WiFi", style="Accent.TButton",
                   command=self._scan_wifi).pack(side="left")
        self.wifi_conn_lbl = tk.Label(ctrl, text="Connected: —", bg=COLORS["bg_dark"],
                                       fg=COLORS["success"], font=("Segoe UI", 10))
        self.wifi_conn_lbl.pack(side="left", padx=16)

        cols = ("no", "ssid", "bssid", "signal", "security", "auth")
        hdrs = ("No.", "SSID", "BSSID", "Signal", "Encryption", "Authentication")
        self.wifi_tree = self._make_tree(p, cols, hdrs, [50, 260, 200, 90, 150, 180])
        self.wifi_tree.pack(fill="both", expand=True, padx=24, pady=(0, 24))
        return p

    def _scan_wifi(self):
        self._set_status("Scanning WiFi...", "info")
        def worker():
            nets = WiFiScanner.scan_wifi_networks()
            conn = WiFiScanner.get_connected_wifi()
            local_ip = NetworkInfo.get_local_ip()
            gw = NetworkInfo.get_gateway()
            ip, pfx = NetworkInfo.get_interface_cidr()
            try: net = ipaddress.ip_network(f"{ip}/{pfx}", strict=False)
            except Exception: net = None
            label = str(net) if net else ""
            def upd():
                self.wifi_results = nets
                self.wifi_tree.delete(*self.wifi_tree.get_children())
                for i, n in enumerate(nets, 1):
                    self.wifi_tree.insert("", "end", values=(
                        i, n.get("ssid",""), n.get("bssid",""),
                        n.get("signal",""), n.get("security",""), n.get("auth","")))
                if conn.get("ssid"):
                    self.wifi_conn_lbl.configure(
                        text=f"Connected: {conn['ssid']}  |  {conn.get('signal','')}")
                self.stat["wifi"].configure(text=str(len(nets)))
                self.network_range_label = label
                self._update_overview(conn, local_ip, gw, label)
                self._set_status(f"WiFi: {len(nets)} networks found", "success")
            self.ui_queue.put(upd)
        threading.Thread(target=worker, daemon=True).start()

    # ============ FTP SCANNER (FIXED) ============
    def _build_ftp(self):
        p = tk.Frame(self.content, bg=COLORS["bg_dark"])
        tk.Label(p, text="FTP Scanner", bg=COLORS["bg_dark"], fg=COLORS["accent_orange"],
                 font=("Segoe UI", 20, "bold")).pack(anchor="w", padx=24, pady=(20, 4))
        tk.Label(p, text="Shows ALL results: Open / Closed / Filtered / FTP Verified",
                 bg=COLORS["bg_dark"], fg=COLORS["text_secondary"],
                 font=("Segoe UI", 10)).pack(anchor="w", padx=24, pady=(0, 10))

        cfg = tk.Frame(p, bg=COLORS["bg_panel"], highlightbackground=COLORS["border"], highlightthickness=1)
        cfg.pack(fill="x", padx=24, pady=(0, 8))

        # Row 1: Auto-detect button
        r0 = tk.Frame(cfg, bg=COLORS["bg_panel"])
        r0.pack(fill="x", padx=14, pady=(10, 4))
        ttk.Button(r0, text="⚡ Scan My Network (auto)", style="Orange.TButton",
                   command=self._scan_my_network).pack(side="left")
        self.auto_range_lbl = tk.Label(r0, text="Detecting network range...",
                                        bg=COLORS["bg_panel"], fg=COLORS["text_muted"],
                                        font=("Consolas", 9))
        self.auto_range_lbl.pack(side="left", padx=14)
        ttk.Button(r0, text="🔄 Refresh Range", style="Secondary.TButton",
                   command=self._detect_network_range).pack(side="left", padx=8)

        # Row 2: manual target
        r1 = tk.Frame(cfg, bg=COLORS["bg_panel"])
        r1.pack(fill="x", padx=14, pady=(6, 4))
        tk.Label(r1, text="Target (IP / Range / Hostname):", bg=COLORS["bg_panel"],
                 fg=COLORS["text_secondary"], font=("Segoe UI", 9)).pack(side="left")
        self.ftp_target = tk.Entry(r1, bg=COLORS["bg_input"], fg=COLORS["text_primary"],
                                    insertbackground="#fff", bd=0, font=("Consolas", 10))
        self.ftp_target.pack(side="left", fill="x", expand=True, padx=8, ipady=4)
        self.ftp_target.insert(0, "192.168.1.1-192.168.1.254")

        # Row 3: options
        r2 = tk.Frame(cfg, bg=COLORS["bg_panel"])
        r2.pack(fill="x", padx=14, pady=(4, 10))
        for label, attr, default, width in [
            ("Ports:", "ftp_ports", "21, 990, 2121", 18),
            ("Timeout(s):", "ftp_timeout", "2.5", 6),
            ("Workers:", "ftp_workers", "80", 5),
        ]:
            tk.Label(r2, text=label, bg=COLORS["bg_panel"], fg=COLORS["text_secondary"],
                     font=("Segoe UI", 9)).pack(side="left", padx=(8, 2))
            e = tk.Entry(r2, bg=COLORS["bg_input"], fg=COLORS["text_primary"],
                         insertbackground="#fff", bd=0, font=("Consolas", 10), width=width)
            e.pack(side="left", ipady=4)
            e.insert(0, default)
            setattr(self, attr, e)

        # Row 4: buttons
        r3 = tk.Frame(cfg, bg=COLORS["bg_panel"])
        r3.pack(fill="x", padx=14, pady=(0, 12))
        self.ftp_scan_btn = ttk.Button(r3, text="🚀 Start Scan", style="Accent.TButton",
                                        command=self._start_ftp_scan)
        self.ftp_scan_btn.pack(side="left")
        self.ftp_stop_btn = ttk.Button(r3, text="⏹ Stop", style="Danger.TButton",
                                        command=self._stop_scan, state="disabled")
        self.ftp_stop_btn.pack(side="left", padx=8)
        ttk.Button(r3, text="Clear", style="Secondary.TButton",
                   command=self._clear_ftp).pack(side="left", padx=8)

        self.ftp_progress = ttk.Progressbar(r3, mode="determinate", length=180)
        self.ftp_progress.pack(side="left", padx=12)
        self.ftp_prog_lbl = tk.Label(r3, text="0 / 0", bg=COLORS["bg_panel"],
                                      fg=COLORS["text_muted"], font=("Segoe UI", 9))
        self.ftp_prog_lbl.pack(side="left")
        self.ftp_summary = tk.Label(r3, text="", bg=COLORS["bg_panel"],
                                     fg=COLORS["success"], font=("Segoe UI", 9, "bold"))
        self.ftp_summary.pack(side="left", padx=12)

        # Results table
        cols = ("no", "host", "ip", "port", "proto", "status", "banner", "link", "checked")
        hdrs = ("No.", "Host", "IP", "Port", "Protocol", "Status",
                "Server Banner / Response", "FTP Link", "Last Checked")
        self.ftp_tree = self._make_tree(p, cols, hdrs,
                                         [40, 140, 110, 50, 60, 110, 260, 190, 130])
        self.ftp_tree.pack(fill="both", expand=True, padx=24, pady=(0, 6))
        # Color tags
        self.ftp_tree.tag_configure("verified", foreground=COLORS["success"])
        self.ftp_tree.tag_configure("open", foreground=COLORS["accent_orange"])
        self.ftp_tree.tag_configure("closed", foreground=COLORS["text_muted"])
        self.ftp_tree.tag_configure("error", foreground=COLORS["danger"])
        self.ftp_tree.bind("<Double-1>", self._ftp_dbl_click)

        # Actions
        act = tk.Frame(p, bg=COLORS["bg_dark"])
        act.pack(fill="x", padx=24, pady=(0, 16))
        ttk.Button(act, text="🔗 Copy Link", style="Orange.TButton",
                   command=self._copy_ftp_link).pack(side="left")
        ttk.Button(act, text="🌐 Open Link", style="Secondary.TButton",
                   command=self._open_ftp_link).pack(side="left", padx=8)
        ttk.Button(act, text="💾 TXT", style="Secondary.TButton",
                   command=lambda: self._export_ftp("txt")).pack(side="left", padx=8)
        ttk.Button(act, text="📊 CSV", style="Secondary.TButton",
                   command=lambda: self._export_ftp("csv")).pack(side="left", padx=8)
        ttk.Button(act, text="🗑 Remove Dupes", style="Secondary.TButton",
                   command=self._dedup_ftp).pack(side="left", padx=8)
        return p

    # ---------- detect range ----------
    def _detect_network_range(self):
        def worker():
            ip, pfx = NetworkInfo.get_interface_cidr()
            try:
                net = ipaddress.ip_network(f"{ip}/{pfx}", strict=False)
                hosts = list(net.hosts())
                if len(hosts) > 1022:
                    hosts = hosts[:1022]
                first, last = str(hosts[0]), str(hosts[-1])
                rng = f"{first}-{last}" if first != last else first
                label = f"{net}  ({len(hosts)} hosts)"
            except Exception:
                base = ".".join(ip.split(".")[:3])
                rng = f"{base}.1-{base}.254"
                label = f"{base}.0/24"
            arp = NetworkInfo.get_arp_table()
            def upd():
                self.ftp_target.delete(0, "end")
                self.ftp_target.insert(0, rng)
                self.auto_range_lbl.configure(text=f"Detected: {label}")
                self.network_range_label = label
                self.arp_devices = arp
                self._set_status(f"Network detected: {label}  |  ARP: {len(arp)} devices", "info")
                self._log(f"Network range: {label}, ARP devices: {len(arp)}")
            self.ui_queue.put(upd)
        threading.Thread(target=worker, daemon=True).start()

    def _scan_my_network(self):
        """Detect range, ARP devices, then scan everything on ports 21/990/2121."""
        self._detect_network_range()
        # Small delay to let range detection update the entry
        self.after(400, lambda: self._start_ftp_scan(auto_mode=True))

    def _parse_targets(self, target, auto_mode=False):
        target = target.strip()
        if not target:
            return None, "No target"
        targets = []
        if "/" in target:
            try:
                net = ipaddress.ip_network(target, strict=False)
                hosts = list(net.hosts())
                if len(hosts) > 2048:
                    return None, "Range too large (max 2048 hosts)"
                targets = [str(h) for h in hosts]
            except ValueError as e:
                return None, f"Bad CIDR: {e}"
        elif "-" in target:
            parts = target.split("-")
            if len(parts) != 2:
                return None, "Bad range"
            try:
                a = ipaddress.ip_address(parts[0].strip())
                b = ipaddress.ip_address(parts[1].strip())
            except ValueError as e:
                return None, f"Bad IP: {e}"
            ai, bi = int(a), int(b)
            if ai > bi:
                return None, "Start > end"
            if bi - ai > 2048:
                return None, "Range too large (max 2048 hosts)"
            targets = [str(ipaddress.ip_address(x)) for x in range(ai, bi + 1)]
        elif validate_ip(target):
            targets = [target]
        else:
            # hostname
            targets = [target]
        # Merge ARP devices if auto mode
        if auto_mode and self.arp_devices:
            for ip in self.arp_devices.keys():
                if ip not in targets:
                    targets.append(ip)
        return targets, None

    def _start_ftp_scan(self, auto_mode=False):
        if self.scan_running:
            messagebox.showinfo("Scan Running", "A scan is already running.")
            return
        target = self.ftp_target.get().strip()
        targets, err = self._parse_targets(target, auto_mode)
        if err:
            messagebox.showerror("Invalid Target", err)
            return
        if not targets:
            messagebox.showwarning("No Target", "Enter a target IP, range, or hostname.")
            return

        try:
            ports = [int(p.strip()) for p in self.ftp_ports.get().split(",") if p.strip()]
            if not ports or any(p < 1 or p > 65535 for p in ports):
                raise ValueError
        except ValueError:
            messagebox.showerror("Invalid Ports", "Enter valid ports (1-65535), comma-separated.")
            return
        try:
            timeout = float(self.ftp_timeout.get())
            if timeout <= 0 or timeout > 30: raise ValueError
        except ValueError:
            timeout = DEFAULT_TIMEOUT
        try:
            workers = int(self.ftp_workers.get())
            if workers < 1 or workers > 400: raise ValueError
        except ValueError:
            workers = DEFAULT_WORKERS

        self.scan_running = True
        self.stop_event.clear()
        self.ftp_scan_btn.configure(state="disabled")
        self.ftp_stop_btn.configure(state="normal")
        self.ftp_progress.configure(value=0, maximum=len(targets))
        self.ftp_prog_lbl.configure(text=f"0 / {len(targets)}")
        self.ftp_tree.delete(*self.ftp_tree.get_children())
        self.ftp_results = []
        self.ftp_summary.configure(text="")
        self._set_status(f"Scanning {len(targets)} hosts on ports {ports}...", "info")
        self._log(f"Scan start: {len(targets)} hosts, ports={ports}, timeout={timeout}s, workers={workers}")

        def worker():
            done = 0
            lock = threading.Lock()
            verified = 0
            opened = 0

            def scan_one(host):
                if self.stop_event.is_set():
                    return []
                try:
                    return FTPScanner.scan_host_ports(host, ports, timeout)
                except Exception as e:
                    r = FTPScanResult(host, ports[0])
                    r.status = "Error"; r.details = str(e); r.last_checked = get_timestamp()
                    return [r]

            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
                futures = {ex.submit(scan_one, h): h for h in targets}
                for fut in concurrent.futures.as_completed(futures):
                    if self.stop_event.is_set():
                        break
                    results = fut.result()
                    with lock:
                        done += 1
                        n = done
                    for r in results:
                        self.ftp_results.append(r)
                        if r.status == "FTP Verified":
                            verified += 1
                        elif r.status in ("Open", "FTP-Like Response", "Open (Non-FTP)", "Open (Error)"):
                            opened += 1

                    def upd(results=results, n=n, verified=verified, opened=opened):
                        # FIX: insert ALL results (not just verified)
                        for r in results:
                            self._insert_ftp_row(r)
                        self.ftp_progress.configure(value=n)
                        self.ftp_prog_lbl.configure(text=f"{n} / {len(targets)}")
                        self.stat["ftp"].configure(text=str(verified))
                        self.stat["open"].configure(text=str(opened))
                        self.ftp_summary.configure(
                            text=f"✓ {verified} FTP  |  ⚠ {opened} open  |  {n}/{len(targets)}")
                    self.ui_queue.put(upd)

            def finish():
                self.scan_running = False
                self.ftp_scan_btn.configure(state="normal")
                self.ftp_stop_btn.configure(state="disabled")
                total = len(self.ftp_results)
                v = sum(1 for r in self.ftp_results if r.status == "FTP Verified")
                o = sum(1 for r in self.ftp_results if r.status in
                        ("Open", "FTP-Like Response", "Open (Non-FTP)", "Open (Error)"))
                if self.stop_event.is_set():
                    self._set_status(f"Stopped. FTP={v} Open={o} Total={total}", "warning")
                else:
                    self._set_status(f"Done. FTP={v} Open={o} Closed/Filtered={total - v - o}", "success")
                self.history.add("FTP Scan",
                                 f"Scanned {len(targets)} hosts, FTP={v}, Open={o}",
                                 f"Ports: {ports}")
                self._log(f"Scan complete: FTP={v}, Open={o}, Total={total}")
            self.ui_queue.put(finish)

        self.scan_thread = threading.Thread(target=worker, daemon=True)
        self.scan_thread.start()

    def _insert_ftp_row(self, r):
        """Insert a scan result with colour-coding by status."""
        if r.status == "FTP Verified":
            tag = "verified"
        elif "Open" in r.status or r.status in ("FTP-Like Response",):
            tag = "open"
        elif r.status in ("Closed", "Filtered"):
            tag = "closed"
        else:
            tag = "error"
        banner_disp = (r.banner or r.details or "")[:90].replace("\n", " ").replace("\r", " ")
        self.ftp_tree.insert("", "end", tags=(tag,), values=(
            len(self.ftp_tree.get_children()) + 1,
            r.host, r.ip, r.port, r.protocol,
            r.status, banner_disp, r.link, r.last_checked))

    def _stop_scan(self):
        self.stop_event.set()
        self._set_status("Stopping...", "warning")

    def _clear_ftp(self):
        self.ftp_tree.delete(*self.ftp_tree.get_children())
        self.ftp_results = []
        self.ftp_progress.configure(value=0)
        self.ftp_prog_lbl.configure(text="0 / 0")
        self.ftp_summary.configure(text="")

    def _ftp_dbl_click(self, event):
        item = self.ftp_tree.identify_row(event.y)
        if not item: return
        idx = self.ftp_tree.index(item)
        if 0 <= idx < len(self.ftp_results):
            r = self.ftp_results[idx]
            if r.link:
                webbrowser.open(r.link)

    def _selected_ftp(self):
        sel = self.ftp_tree.selection()
        if not sel: return None
        idx = self.ftp_tree.index(sel[0])
        return self.ftp_results[idx] if 0 <= idx < len(self.ftp_results) else None

    def _copy_ftp_link(self):
        r = self._selected_ftp()
        if not r or not r.link:
            messagebox.showinfo("No Link", "Select a row with an FTP link.")
            return
        self.clipboard_clear(); self.clipboard_append(r.link)
        self._set_status(f"Copied: {r.link}", "success")

    def _open_ftp_link(self):
        r = self._selected_ftp()
        if not r or not r.link:
            messagebox.showinfo("No Link", "Select a row with an FTP link.")
            return
        webbrowser.open(r.link)

    def _export_ftp(self, fmt):
        if not self.ftp_results:
            messagebox.showinfo("No Data", "Nothing to export.")
            return
        if fmt == "txt":
            path = filedialog.asksaveasfilename(defaultextension=".txt",
                                                 filetypes=[("Text", "*.txt")],
                                                 initialfile="ftp_scan.txt")
            if not path: return
            try:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(f"{APP_NAME} - FTP Scan\n{get_timestamp()}\n{'='*70}\n\n")
                    for i, r in enumerate(self.ftp_results, 1):
                        f.write(f"[{i}] {r.host}:{r.port}\n")
                        f.write(f"    IP: {r.ip}  Protocol: {r.protocol}  Status: {r.status}\n")
                        f.write(f"    Banner: {r.banner}\n")
                        f.write(f"    Link: {r.link}\n")
                        f.write(f"    Checked: {r.last_checked}  Details: {r.details}\n\n")
                self._set_status(f"Exported TXT: {path}", "success")
            except Exception as e:
                messagebox.showerror("Export Error", str(e))
        else:
            path = filedialog.asksaveasfilename(defaultextension=".csv",
                                                 filetypes=[("CSV", "*.csv")],
                                                 initialfile="ftp_scan.csv")
            if not path: return
            try:
                with open(path, "w", newline="", encoding="utf-8") as f:
                    w = csv.writer(f)
                    w.writerow(["No","Host","IP","Port","Protocol","Status",
                                "Banner","Link","Checked","Details"])
                    for i, r in enumerate(self.ftp_results, 1):
                        w.writerow([i, sanitize_for_csv(r.host), sanitize_for_csv(r.ip),
                                    r.port, r.protocol, r.status, sanitize_for_csv(r.banner),
                                    sanitize_for_csv(r.link), r.last_checked, sanitize_for_csv(r.details)])
                self._set_status(f"Exported CSV: {path}", "success")
            except Exception as e:
                messagebox.showerror("Export Error", str(e))

    def _dedup_ftp(self):
        seen, uniq = set(), []
        for r in self.ftp_results:
            k = (r.host, r.ip, r.port)
            if k not in seen:
                seen.add(k); uniq.append(r)
        removed = len(self.ftp_results) - len(uniq)
        self.ftp_results = uniq
        self.ftp_tree.delete(*self.ftp_tree.get_children())
        for r in self.ftp_results:
            self._insert_ftp_row(r)
        self._set_status(f"Removed {removed} duplicates", "info")

    # ============ online checker ============
    def _build_online(self):
        p = tk.Frame(self.content, bg=COLORS["bg_dark"])
        tk.Label(p, text="Online FTP Checker", bg=COLORS["bg_dark"],
                 fg=COLORS["accent_orange"], font=("Segoe UI", 20, "bold")).pack(
            anchor="w", padx=24, pady=(20, 4))
        tk.Label(p, text="Check user-provided domain or IP for FTP",
                 bg=COLORS["bg_dark"], fg=COLORS["text_secondary"],
                 font=("Segoe UI", 10)).pack(anchor="w", padx=24, pady=(0, 12))

        cfg = tk.Frame(p, bg=COLORS["bg_panel"], highlightbackground=COLORS["border"], highlightthickness=1)
        cfg.pack(fill="x", padx=24, pady=(0, 12))
        row = tk.Frame(cfg, bg=COLORS["bg_panel"])
        row.pack(fill="x", padx=14, pady=12)
        tk.Label(row, text="Domain / IP:", bg=COLORS["bg_panel"],
                 fg=COLORS["text_secondary"], font=("Segoe UI", 9)).pack(side="left")
        self.online_host = tk.Entry(row, bg=COLORS["bg_input"], fg=COLORS["text_primary"],
                                     insertbackground="#fff", bd=0, font=("Consolas", 10))
        self.online_host.pack(side="left", fill="x", expand=True, padx=8, ipady=4)
        self.online_host.insert(0, "example.com")
        tk.Label(row, text="Port:", bg=COLORS["bg_panel"], fg=COLORS["text_secondary"],
                 font=("Segoe UI", 9)).pack(side="left", padx=(12, 0))
        self.online_port = tk.Entry(row, bg=COLORS["bg_input"], fg=COLORS["text_primary"],
                                     insertbackground="#fff", bd=0, font=("Consolas", 10), width=7)
        self.online_port.pack(side="left", padx=8, ipady=4)
        self.online_port.insert(0, "21")
        self.online_btn = ttk.Button(row, text="🔍 Check", style="Accent.TButton",
                                      command=self._check_online)
        self.online_btn.pack(side="left", padx=(12, 0))

        res = tk.Frame(p, bg=COLORS["bg_panel"], highlightbackground=COLORS["border"], highlightthickness=1)
        res.pack(fill="x", padx=24, pady=(0, 12))
        tk.Label(res, text="Result", bg=COLORS["bg_panel"],
                 fg=COLORS["accent_orange"], font=("Segoe UI", 12, "bold")).pack(anchor="w", padx=14, pady=(10, 4))
        self.online_text = tk.Text(res, bg=COLORS["bg_panel"], fg=COLORS["text_secondary"],
                                    font=("Consolas", 10), bd=0, height=12, wrap="word")
        self.online_text.pack(fill="x", padx=14, pady=(0, 12))
        self.online_text.insert("end", "Enter a domain or IP and click Check.\n"
                                       "Only your exact target is tested — no crawling.\n")
        self.online_text.configure(state="disabled")

        act = tk.Frame(p, bg=COLORS["bg_dark"])
        act.pack(fill="x", padx=24)
        ttk.Button(act, text="🔗 Copy Link", style="Orange.TButton",
                   command=self._copy_online).pack(side="left")
        ttk.Button(act, text="🌐 Open Link", style="Secondary.TButton",
                   command=self._open_online).pack(side="left", padx=8)
        self.online_latest = None
        return p

    def _check_online(self):
        host = self.online_host.get().strip()
        if not host:
            messagebox.showwarning("Input", "Enter a host.")
            return
        try:
            port = int(self.online_port.get())
            if not (1 <= port <= 65535): raise ValueError
        except ValueError:
            port = 21
        self.online_btn.configure(state="disabled")
        self._set_status(f"Checking {host}:{port}...", "info")

        def worker():
            try:
                r = OnlineFTPChecker.check(host, port, DEFAULT_TIMEOUT)
            except Exception as e:
                r = FTPScanResult(host, port)
                r.status = "Error"; r.details = str(e); r.last_checked = get_timestamp()
            def upd():
                self.online_latest = r
                self.online_btn.configure(state="normal")
                lines = [
                    f"Target:        {r.host}",
                    f"Resolved IP:   {r.ip or 'N/A'}",
                    f"Port:          {r.port}",
                    f"Protocol:      {r.protocol}",
                    f"FTPS:          {'Yes' if r.ftps_supported else 'No/Unknown'}",
                    f"Status:        {r.status}",
                    f"Banner:        {r.banner or '(none)'}",
                    f"Response:      {r.response or '(none)'}",
                    f"FTP Link:      {r.link or '(none)'}",
                    f"Last Checked:  {r.last_checked}",
                ]
                if r.details:
                    lines.append(f"Details:       {r.details}")
                self.online_text.configure(state="normal")
                self.online_text.delete("1.0", "end")
                self.online_text.insert("end", "\n".join(lines))
                self.online_text.configure(state="disabled")
                kind = "success" if r.status == "FTP Verified" else (
                    "warning" if "Open" in r.status else "danger")
                self._set_status(f"Result: {r.status}", kind)
                self.history.add("Online Check", f"{r.host}:{r.port} -> {r.status}", r.details)
            self.ui_queue.put(upd)
        threading.Thread(target=worker, daemon=True).start()

    def _copy_online(self):
        if not self.online_latest or not self.online_latest.link:
            messagebox.showinfo("No Link", "Run a check first.")
            return
        self.clipboard_clear(); self.clipboard_append(self.online_latest.link)
        self._set_status(f"Copied: {self.online_latest.link}", "success")

    def _open_online(self):
        if not self.online_latest or not self.online_latest.link:
            messagebox.showinfo("No Link", "Run a check first.")
            return
        webbrowser.open(self.online_latest.link)

    # ============ links ============
    def _build_links(self):
        p = tk.Frame(self.content, bg=COLORS["bg_dark"])
        tk.Label(p, text="FTP Link Generator", bg=COLORS["bg_dark"],
                 fg=COLORS["accent_orange"], font=("Segoe UI", 20, "bold")).pack(
            anchor="w", padx=24, pady=(20, 4))
        tk.Label(p, text="Verified FTP links from scan results",
                 bg=COLORS["bg_dark"], fg=COLORS["text_secondary"],
                 font=("Segoe UI", 10)).pack(anchor="w", padx=24, pady=(0, 12))

        row = tk.Frame(p, bg=COLORS["bg_dark"])
        row.pack(fill="x", padx=24, pady=(0, 8))
        ttk.Button(row, text="🔄 Refresh from Scan", style="Accent.TButton",
                   command=self._refresh_links).pack(side="left")
        ttk.Button(row, text="🗑 Clear", style="Secondary.TButton",
                   command=self._clear_links).pack(side="left", padx=8)

        cols = ("no", "host", "ip", "port", "proto", "status", "banner", "link", "checked")
        hdrs = ("No.", "Host", "IP", "Port", "Proto", "Status",
                "Response", "FTP Link", "Last Checked")
        self.links_tree = self._make_tree(p, cols, hdrs,
                                           [40, 140, 110, 50, 60, 110, 240, 220, 130])
        self.links_tree.pack(fill="both", expand=True, padx=24, pady=(0, 8))

        act = tk.Frame(p, bg=COLORS["bg_dark"])
        act.pack(fill="x", padx=24, pady=(0, 16))
        ttk.Button(act, text="🔗 Copy", style="Orange.TButton",
                   command=self._copy_links).pack(side="left")
        ttk.Button(act, text="🌐 Open", style="Secondary.TButton",
                   command=self._open_links).pack(side="left", padx=8)
        ttk.Button(act, text="💾 TXT", style="Secondary.TButton",
                   command=lambda: self._export_links("txt")).pack(side="left", padx=8)
        ttk.Button(act, text="📊 CSV", style="Secondary.TButton",
                   command=lambda: self._export_links("csv")).pack(side="left", padx=8)
        return p

    def _refresh_links(self):
        self.ftp_link_results = [r for r in self.ftp_results
                                  if r.link and r.status in ("FTP Verified", "FTP-Like Response")]
        self.links_tree.delete(*self.links_tree.get_children())
        for i, r in enumerate(self.ftp_link_results, 1):
            self.links_tree.insert("", "end", values=(
                i, r.host, r.ip, r.port, r.protocol, r.status,
                (r.banner or r.response or "")[:80], r.link, r.last_checked))
        self._set_status(f"Loaded {len(self.ftp_link_results)} verified links", "info")

    def _clear_links(self):
        self.links_tree.delete(*self.links_tree.get_children())
        self.ftp_link_results = []

    def _sel_link(self):
        s = self.links_tree.selection()
        if not s: return None
        i = self.links_tree.index(s[0])
        return self.ftp_link_results[i] if 0 <= i < len(self.ftp_link_results) else None

    def _copy_links(self):
        r = self._sel_link()
        if not r: messagebox.showinfo("No Link", "Select a row."); return
        self.clipboard_clear(); self.clipboard_append(r.link)
        self._set_status(f"Copied: {r.link}", "success")

    def _open_links(self):
        r = self._sel_link()
        if not r: messagebox.showinfo("No Link", "Select a row."); return
        webbrowser.open(r.link)

    def _export_links(self, fmt):
        if not self.ftp_link_results:
            messagebox.showinfo("No Data", "Nothing to export.")
            return
        if fmt == "txt":
            path = filedialog.asksaveasfilename(defaultextension=".txt",
                                                 filetypes=[("Text", "*.txt")],
                                                 initialfile="ftp_links.txt")
            if not path: return
            try:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(f"FTP Links\n{get_timestamp()}\n{'='*60}\n\n")
                    for i, r in enumerate(self.ftp_link_results, 1):
                        f.write(f"{i}. {r.link}\n")
                        f.write(f"   {r.host}  {r.ip}:{r.port}  {r.status}\n\n")
                self._set_status(f"Exported: {path}", "success")
            except Exception as e:
                messagebox.showerror("Error", str(e))
        else:
            path = filedialog.asksaveasfilename(defaultextension=".csv",
                                                 filetypes=[("CSV", "*.csv")],
                                                 initialfile="ftp_links.csv")
            if not path: return
            try:
                with open(path, "w", newline="", encoding="utf-8") as f:
                    w = csv.writer(f)
                    w.writerow(["No","Host","IP","Port","Proto","Status","Response","Link","Checked"])
                    for i, r in enumerate(self.ftp_link_results, 1):
                        w.writerow([i, sanitize_for_csv(r.host), sanitize_for_csv(r.ip), r.port,
                                    r.protocol, r.status, sanitize_for_csv(r.banner or r.response),
                                    sanitize_for_csv(r.link), r.last_checked])
                self._set_status(f"Exported: {path}", "success")
            except Exception as e:
                messagebox.showerror("Error", str(e))

    # ============ netinfo ============
    def _build_netinfo(self):
        p = tk.Frame(self.content, bg=COLORS["bg_dark"])
        tk.Label(p, text="Network Information", bg=COLORS["bg_dark"],
                 fg=COLORS["accent_orange"], font=("Segoe UI", 20, "bold")).pack(
            anchor="w", padx=24, pady=(20, 4))
        tk.Label(p, text="Local configuration and ARP device discovery",
                 bg=COLORS["bg_dark"], fg=COLORS["text_secondary"],
                 font=("Segoe UI", 10)).pack(anchor="w", padx=24, pady=(0, 12))

        row = tk.Frame(p, bg=COLORS["bg_dark"])
        row.pack(fill="x", padx=24, pady=(0, 8))
        ttk.Button(row, text="🔄 Refresh Info", style="Accent.TButton",
                   command=self._refresh_netinfo).pack(side="left")
        ttk.Button(row, text="📡 Discover (ARP + Ping)", style="Orange.TButton",
                   command=self._discover).pack(side="left", padx=8)
        ttk.Button(row, text="🔍 Scan Discovered for FTP", style="Secondary.TButton",
                   command=self._scan_discovered_ftp).pack(side="left", padx=8)

        info = tk.Frame(p, bg=COLORS["bg_panel"], highlightbackground=COLORS["border"], highlightthickness=1)
        info.pack(fill="x", padx=24, pady=(0, 8))
        tk.Label(info, text="Configuration", bg=COLORS["bg_panel"],
                 fg=COLORS["accent_orange"], font=("Segoe UI", 12, "bold")).pack(anchor="w", padx=14, pady=(10, 4))
        self.netinfo_text = tk.Text(info, bg=COLORS["bg_panel"], fg=COLORS["text_secondary"],
                                     font=("Consolas", 10), bd=0, height=11, wrap="word")
        self.netinfo_text.pack(fill="x", padx=14, pady=(0, 12))
        self.netinfo_text.insert("end", "Click Refresh to load.\n")
        self.netinfo_text.configure(state="disabled")

        tk.Label(p, text="Discovered Devices", bg=COLORS["bg_dark"],
                 fg=COLORS["accent_orange"], font=("Segoe UI", 12, "bold")).pack(
            anchor="w", padx=24, pady=(8, 4))
        cols = ("no", "ip", "mac", "src")
        hdrs = ("No.", "IP", "MAC", "Source")
        self.arp_tree = self._make_tree(p, cols, hdrs, [50, 200, 200, 120])
        self.arp_tree.pack(fill="both", expand=True, padx=24, pady=(0, 16))
        return p

    def _refresh_netinfo(self):
        def worker():
            ip, pfx = NetworkInfo.get_interface_cidr()
            try:
                net = ipaddress.ip_network(f"{ip}/{pfx}", strict=False)
                label = str(net)
                hosts_n = len(list(net.hosts())) if net.num_addresses < 5000 else "many"
            except Exception:
                label, hosts_n = f"{ip}/24", "~254"
            local_ip = NetworkInfo.get_local_ip()
            gw = NetworkInfo.get_gateway()
            dns = NetworkInfo.get_dns_servers()
            conn = WiFiScanner.get_connected_wifi()
            arp = NetworkInfo.get_arp_table()
            self.arp_devices = arp
            lines = [
                f"Hostname:      {NetworkInfo.get_hostname()}",
                f"Local IP:      {local_ip}",
                f"Network:       {label}",
                f"Prefix:        /{pfx}  ({hosts_n} hosts)",
                f"Gateway:       {gw or 'N/A'}",
                f"DNS Servers:   {', '.join(dns) if dns else 'N/A'}",
                f"Platform:      {platform.system()} {platform.release()}",
                f"ARP Devices:   {len(arp)}",
            ]
            if conn.get("ssid"):
                lines += [f"WiFi SSID:     {conn.get('ssid')}",
                          f"WiFi Signal:   {conn.get('signal','N/A')}",
                          f"WiFi Security: {conn.get('auth','N/A')}"]
            text = "\n".join(lines)
            def upd():
                self.netinfo_text.configure(state="normal")
                self.netinfo_text.delete("1.0", "end")
                self.netinfo_text.insert("end", text)
                self.netinfo_text.configure(state="disabled")
                self.stat["local_ip"].configure(text=local_ip)
                self.stat["gateway"].configure(text=gw or "—")
                self.network_range_label = label
                self._set_status(f"Network info loaded: {label}", "success")
                self._update_overview(conn, local_ip, gw, label)
            self.ui_queue.put(upd)
        threading.Thread(target=worker, daemon=True).start()

    def _discover(self):
        self._set_status("Discovering devices...", "info")
        def worker():
            ip, pfx = NetworkInfo.get_interface_cidr()
            try:
                net = ipaddress.ip_network(f"{ip}/{pfx}", strict=False)
                hosts = [str(h) for h in list(net.hosts())[:1022]]
            except Exception:
                base = ".".join(ip.split(".")[:3])
                hosts = [f"{base}.{i}" for i in range(1, 255)]
            arp = NetworkInfo.get_arp_table()
            # Ping sweep via TCP probes
            reachable = set(NetworkInfo.ping_sweep(hosts, timeout=0.4, max_workers=100))
            combined = {}
            for h in reachable:
                combined[h] = arp.get(h, "—")
            for h, mac in arp.items():
                if h not in combined:
                    combined[h] = mac
            def upd():
                self.arp_devices = {ip_: mac for ip_, mac in combined.items()}
                self.arp_tree.delete(*self.arp_tree.get_children())
                for i, (ip_, mac) in enumerate(sorted(combined.items(),
                                                       key=lambda x: tuple(map(int, x[0].split(".")))), 1):
                    src = "ARP" if ip_ in arp else "Ping"
                    self.arp_tree.insert("", "end", values=(i, ip_, mac, src))
                self._set_status(f"Discovered {len(combined)} devices ({len(arp)} in ARP)", "success")
                self.history.add("Discovery", f"Found {len(combined)} devices")
            self.ui_queue.put(upd)
        threading.Thread(target=worker, daemon=True).start()

    def _scan_discovered_ftp(self):
        if not self.arp_devices:
            messagebox.showinfo("No Devices", "Click 'Discover' first.")
            return
        # Build range from discovered IPs
        ips = sorted(self.arp_devices.keys(), key=lambda x: tuple(map(int, x.split("."))))
        if not ips:
            messagebox.showinfo("No Devices", "No devices to scan.")
            return
        try:
            a = ipaddress.ip_address(ips[0])
            b = ipaddress.ip_address(ips[-1])
            rng = f"{a}-{b}"
        except Exception:
            rng = ips[0]
        self.ftp_target.delete(0, "end")
        self.ftp_target.insert(0, rng)
        self._show_page("ftp")
        self._start_ftp_scan(auto_mode=True)

    # ============ history ============
    def _build_history(self):
        p = tk.Frame(self.content, bg=COLORS["bg_dark"])
        tk.Label(p, text="Scan History", bg=COLORS["bg_dark"],
                 fg=COLORS["accent_orange"], font=("Segoe UI", 20, "bold")).pack(
            anchor="w", padx=24, pady=(20, 4))
        row = tk.Frame(p, bg=COLORS["bg_dark"])
        row.pack(fill="x", padx=24, pady=12)
        ttk.Button(row, text="🔄 Refresh", style="Accent.TButton",
                   command=self._refresh_history).pack(side="left")
        ttk.Button(row, text="🗑 Clear", style="Danger.TButton",
                   command=self._clear_history).pack(side="left", padx=8)
        cols = ("no", "time", "cat", "summary", "details")
        hdrs = ("No.", "Timestamp", "Category", "Summary", "Details")
        self.hist_tree = self._make_tree(p, cols, hdrs, [50, 150, 120, 300, 400])
        self.hist_tree.pack(fill="both", expand=True, padx=24, pady=(0, 24))
        return p

    def _refresh_history(self):
        entries = self.history.get_all()
        self.hist_tree.delete(*self.hist_tree.get_children())
        for i, e in enumerate(entries, 1):
            self.hist_tree.insert("", "end", values=(
                i, e["timestamp"], e["category"], e["summary"], e["details"]))

    def _clear_history(self):
        if messagebox.askyesno("Clear", "Clear history?"):
            self.history.clear()
            self.hist_tree.delete(*self.hist_tree.get_children())

    # ============ settings ============
    def _build_settings(self):
        p = tk.Frame(self.content, bg=COLORS["bg_dark"])
        tk.Label(p, text="Settings", bg=COLORS["bg_dark"],
                 fg=COLORS["accent_orange"], font=("Segoe UI", 20, "bold")).pack(
            anchor="w", padx=24, pady=(20, 4))
        panel = tk.Frame(p, bg=COLORS["bg_panel"], highlightbackground=COLORS["border"], highlightthickness=1)
        panel.pack(fill="x", padx=24, pady=12)

        def field(label, default, desc):
            r = tk.Frame(panel, bg=COLORS["bg_panel"])
            r.pack(fill="x", padx=14, pady=8)
            tk.Label(r, text=label, bg=COLORS["bg_panel"], fg=COLORS["text_primary"],
                     font=("Segoe UI", 10), width=22, anchor="w").pack(side="left")
            e = tk.Entry(r, bg=COLORS["bg_input"], fg=COLORS["text_primary"],
                         insertbackground="#fff", bd=0, font=("Consolas", 10), width=15)
            e.pack(side="left", padx=8, ipady=4)
            e.insert(0, default)
            tk.Label(r, text=desc, bg=COLORS["bg_panel"], fg=COLORS["text_muted"],
                     font=("Segoe UI", 9)).pack(side="left", padx=8)
            return e

        self.set_timeout = field("Default Timeout (s)", "2.5", "TCP connect timeout")
        self.set_workers = field("Default Workers", "80", "Concurrent scan threads")
        self.set_ports = field("Default Ports", "21, 990, 2121", "Comma-separated")

        def apply():
            try:
                self.ftp_timeout.delete(0, "end"); self.ftp_timeout.insert(0, self.set_timeout.get())
                self.ftp_workers.delete(0, "end"); self.ftp_workers.insert(0, self.set_workers.get())
                self.ftp_ports.delete(0, "end"); self.ftp_ports.insert(0, self.set_ports.get())
                self._set_status("Settings applied", "success")
            except Exception as e:
                messagebox.showerror("Error", str(e))
        ttk.Button(panel, text="Apply", style="Accent.TButton", command=apply).pack(anchor="w", padx=14, pady=14)

        safety = tk.Frame(p, bg=COLORS["bg_panel"], highlightbackground=COLORS["border"], highlightthickness=1)
        safety.pack(fill="x", padx=24, pady=16)
        tk.Label(safety, text="⚠ Safety & Ethical Use", bg=COLORS["bg_panel"],
                 fg=COLORS["warning"], font=("Segoe UI", 12, "bold")).pack(anchor="w", padx=14, pady=(12, 4))
        txt = ("• Only scan networks you own or have permission to test.\n"
               "• No WiFi password collection.\n"
               "• No credential brute-force, no anonymous login, no file upload/delete.\n"
               "• Servers are only marked 'FTP Verified' after a protocol handshake.\n"
               "• Open ports are never falsely reported as FTP servers.")
        tk.Label(safety, text=txt, bg=COLORS["bg_panel"], fg=COLORS["text_secondary"],
                 font=("Segoe UI", 9), justify="left").pack(anchor="w", padx=14, pady=(0, 12))
        return p

    # ============ about ============
    def _build_about(self):
        p = tk.Frame(self.content, bg=COLORS["bg_dark"])
        tk.Label(p, text="About", bg=COLORS["bg_dark"],
                 fg=COLORS["accent_orange"], font=("Segoe UI", 20, "bold")).pack(
            anchor="w", padx=24, pady=(20, 4))
        panel = tk.Frame(p, bg=COLORS["bg_panel"], highlightbackground=COLORS["border"], highlightthickness=1)
        panel.pack(fill="x", padx=24, pady=12)
        tk.Label(panel, text="🚀 SC-IT BOSS", bg=COLORS["bg_panel"],
                 fg=COLORS["accent_orange"], font=("Segoe UI", 24, "bold")).pack(
            anchor="w", padx=18, pady=(18, 2))
        tk.Label(panel, text="WiFi & FTP Network Scanner", bg=COLORS["bg_panel"],
                 fg=COLORS["text_primary"], font=("Segoe UI", 14)).pack(anchor="w", padx=18)
        tk.Label(panel, text=f"Version {APP_VERSION}", bg=COLORS["bg_panel"],
                 fg=COLORS["text_muted"], font=("Segoe UI", 10)).pack(anchor="w", padx=18, pady=(2, 12))
        desc = ("Professional Windows desktop tool for WiFi discovery, authorised local-network "
                "FTP scanning, online FTP checks, and verified FTP link generation.\n\n"
                "Python Standard Library only — no external packages.")
        tk.Label(panel, text=desc, bg=COLORS["bg_panel"], fg=COLORS["text_secondary"],
                 font=("Segoe UI", 10), justify="left", wraplength=900).pack(anchor="w", padx=18, pady=(0, 16))
        tk.Label(panel, text="DEVELOPED BY SC-IT BOSS", bg=COLORS["bg_panel"],
                 fg=COLORS["accent_orange"], font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=18, pady=(8, 4))
        row = tk.Frame(panel, bg=COLORS["bg_panel"])
        row.pack(anchor="w", padx=18, pady=(0, 18))
        for text, url in [("🌐 Website", WEBSITE),
                          ("🛒 SoftKey Bazar", SOFTKEY_BAZAR),
                          ("💻 GitHub", GITHUB)]:
            ttk.Button(row, text=text, style="Secondary.TButton",
                       command=lambda u=url: webbrowser.open_new_tab(u)).pack(side="left", padx=(0, 8))
        tk.Label(p, text=f"© {datetime.datetime.now().year} {DEVELOPER}",
                 bg=COLORS["bg_dark"], fg=COLORS["text_muted"], font=("Segoe UI", 9)).pack(side="bottom", pady=16)
        return p

    # ---------------- helpers ----------------
    def _make_tree(self, parent, cols, hdrs, widths):
        frame = tk.Frame(parent, bg=COLORS["bg_dark"])
        tree = ttk.Treeview(frame, columns=cols, show="headings", selectmode="browse")
        for c, h, w in zip(cols, hdrs, widths):
            tree.heading(c, text=h)
            tree.column(c, width=w, anchor="w", stretch=True)
        vsb = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        hsb = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        frame.grid_rowconfigure(0, weight=1)
        frame.grid_columnconfigure(0, weight=1)
        tree.pack = lambda **kw: frame.pack(**kw)
        return tree

    def _on_close(self):
        if self.scan_running:
            if not messagebox.askyesno("Scan Running", "Exit anyway?"):
                return
            self.stop_event.set()
        self.destroy()


# ============================================================================
def main():
    if platform.system() != "Windows":
        print("Note: WiFi scanning requires Windows 'netsh'. Other features work.")
    try:
        SCITBOSSApp().mainloop()
    except Exception as e:
        import traceback
        traceback.print_exc()
        try: messagebox.showerror("Startup Error", str(e))
        except Exception: pass
        sys.exit(1)


if __name__ == "__main__":
    main()
