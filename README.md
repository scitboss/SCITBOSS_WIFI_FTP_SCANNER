# 🚀 SC-IT BOSS WiFi & FTP Network Scanner

> Advanced WiFi Network Discovery & FTP Server Detection Tool for Windows

![Python](https://img.shields.io/badge/Python-3.8%2B-blue)
![Platform](https://img.shields.io/badge/Platform-Windows-0078D6)
![License](https://img.shields.io/badge/License-Free-green)
![Version](https://img.shields.io/badge/Version-1.1.0-orange)

**Developed by SC-IT BOSS**

🌐 Website: [scitboss.com](https://www.scitboss.com)  
🛒 SoftKey Bazar: [softkeybazar.com](https://www.softkeybazar.com)  
💻 GitHub: [github.com/scitboss](https://github.com/scitboss)

---

## 📖 What Is This?

A professional Windows desktop application that discovers available **WiFi networks**, scans your **local network for FTP servers**, checks **user-provided domains/IPs** for FTP availability, and generates **verified clickable FTP links**.

Built with **Python Standard Library only** — no `pip install` required to run the `.py` file.

---

## ✨ Features

| Module | What it does |
|---|---|
| 📶 **WiFi Scanner** | Lists all nearby WiFi networks (SSID, BSSID, signal, security) + your connected network |
| 🔍 **FTP Scanner** | Scans any IP range / hostname / auto-detected subnet for FTP servers on ports `21, 990, 2121` (customizable) |
| 🌐 **Online FTP Checker** | Tests a specific domain or IP for FTP — DNS resolution, port check, protocol handshake, FTPS detection |
| 🔗 **FTP Link Generator** | Generates verified `ftp://` / `ftps://` links — copy or open in your default FTP client |
| 🖧 **Network Information** | Local IP, gateway, DNS, subnet, ARP discovery, TCP ping-sweep |
| 🕘 **Scan History** | Session log of all scans and actions |
| 📊 **Export** | Save results to **TXT** or **CSV** |
| 🎨 **UI** | Dark theme, orange accents, professional dashboard, sidebar navigation |

**Every scan result is shown** — Open / Closed / Filtered / FTP Verified — color-coded in the table.

---

## ⚙️ Requirements

- **OS:** Windows 10 / 11 (WiFi scanning uses `netsh wlan`)
- **Python:** 3.8 or newer
- **Python Packages:** NONE (Standard Library only)
- **Admin rights:** Not required

---

## 🚀 How To Use

### Option A — Run from Python source (recommended for development)

```bash
# 1. Clone or download the file
git clone https://github.com/scitboss/SCITBOSS_WIFI_FTP_SCANNER.git
cd SCITBOSS_WIFI_FTP_SCANNER

# 2. Run
python SCITBOSS_WIFI_FTP_SCANNER.py
