#!/usr/bin/env python3
"""
Wi-Fi Network Scanner

This script scans nearby Wi-Fi networks and lists their SSID, signal strength,
and security type. Supports Windows (netsh) and Linux (nmcli) platforms.

Usage:
    python wifi_scanner.py

No external Python dependencies are required.

"""

import platform
import subprocess
import re
import shutil

def scan_windows():
    """
    Scan Wi-Fi networks on Windows using `netsh wlan show networks mode=bssid`
    """
    try:
        output = subprocess.check_output(
            ["netsh", "wlan", "show", "networks", "mode=bssid"], 
            encoding="utf-8", errors="ignore"
        )
    except subprocess.CalledProcessError as e:
        print("Failed to execute netsh command:", e)
        return []

    networks = []
    ssid = None
    security = None
    signal = None

    lines = output.splitlines()
    for line in lines:
        line = line.strip()

        # Parse SSID
        if line.startswith("SSID "):
            # SSID 1 : MyNetwork
            match = re.match(r"SSID \d+ : (.*)", line)
            if match:
                ssid = match.group(1).strip()
                security = None
                signal = None

        elif line.startswith("Authentication"):
            # Authentication : WPA2-Personal
            security = line.split(":", 1)[1].strip()

        elif line.startswith("Signal"):
            # Signal : 98%
            signal = line.split(":", 1)[1].strip()

        # Once we get signal, we have one full network info, append it
        if ssid and security and signal:
            networks.append({
                "ssid": ssid,
                "security": security,
                "signal": signal,
            })
            # Reset for next network block
            ssid = None
            security = None
            signal = None

    return networks

def scan_linux():
    """
    Scan Wi-Fi networks on Linux using nmcli or fallback iwlist.

    Returns list of dicts: {ssid, security, signal}
    """
    # Check if nmcli is available
    if shutil.which("nmcli"):
        try:
            output = subprocess.check_output(
                ["nmcli", "-f", "SSID,SECURITY,SIGNAL", "device", "wifi", "list"],
                encoding="utf-8", errors="ignore"
            )
        except subprocess.CalledProcessError as e:
            print("Failed to execute nmcli command:", e)
            return []
        networks = []
        lines = output.splitlines()
        # Skip header line by finding first line with dashes or ignoring first line
        # Format: SSID  SECURITY  SIGNAL
        # Parse columns by splitting
        # nmcli output columns are pretty aligned, so split by multiple spaces
        # Column indices: [SSID, SECURITY, SIGNAL]
        # Use stripped line and regex split

        for line in lines[1:]:
            # Split by 2 or more spaces
            parts = re.split(r"\s{2,}", line.strip())
            if len(parts) >= 3:
                ssid, security, signal = parts[0], parts[1], parts[2]
                if not ssid:
                    ssid = "<Hidden>"
                if not security:
                    security = "Open"
                networks.append({
                    "ssid": ssid,
                    "security": security,
                    "signal": signal + "%",
                })
        return networks

    # nmcli not available, fallback to iwlist scan
    if shutil.which("iwlist"):
        try:
            output = subprocess.check_output(
                ["iwlist", "scanning"], encoding="utf-8", errors="ignore"
            )
        except subprocess.CalledProcessError as e:
            print("Failed to execute iwlist command:", e)
            return []

        networks = []
        cells = output.split("Cell ")
        for cell in cells[1:]:
            ssid = None
            security = "Open"
            signal = None

            ssid_match = re.search(r'ESSID:"([^"]+)"', cell)
            if ssid_match:
                ssid = ssid_match.group(1)
            else:
                ssid = "<Hidden>"

            signal_match = re.search(r'Signal level[=|:]-?(\d+)', cell)
            if signal_match:
                # Signal level in dBm negative but reflect as positive %
                # We just show the raw value for demonstration.
                signal_dbm = int(signal_match.group(1))
                # Approximate conversion from dBm to % (rough):
                signal = f"{max(0,min(100,2 * (signal_dbm + 100)))}%"
            else:
                signal = "N/A"

            if "Encryption key:on" in cell and ("WPA" in cell or "wpa" in cell):
                security = "WPA/WPA2"
            elif "Encryption key:on" in cell:
                security = "WEP"
            else:
                security = "Open"

            networks.append({
                "ssid": ssid,
                "security": security,
                "signal": signal,
            })

        return networks

    print("No suitable Wi-Fi scanning tool found (nmcli or iwlist). Please install one.")
    return []

def print_networks(networks):
    if not networks:
        print("No Wi-Fi networks found.")
        return

    # Determine column widths
    ssid_width = max(len(n["ssid"]) for n in networks)
    ssid_width = max(ssid_width, len("SSID"))
    sec_width = max(len(n["security"]) for n in networks)
    sec_width = max(sec_width, len("SECURITY"))
    sig_width = len("SIGNAL")

    # Header
    print(f"{'SSID'.ljust(ssid_width)}  {'SECURITY'.ljust(sec_width)}  {'SIGNAL'.ljust(sig_width)}")
    print(f"{'-'*ssid_width}  {'-'*sec_width}  {'-'*sig_width}")

    # Helper for bars visualization (optional)
    def signal_bar(signal_str):
        try:
            val = int(signal_str.strip('%'))
            bars = int(val / 10)
            return "▂▃▄▅▆▇█"[max(0, min(bars, 7))] * bars
        except Exception:
            return ""

    # Rows
    for net in networks:
        ssid = net["ssid"]
        security = net["security"]
        signal = net["signal"]
        bar = signal_bar(signal)
        print(f"{ssid.ljust(ssid_width)}  {security.ljust(sec_width)}  {signal.ljust(sig_width)} {bar}")

def main():
    print("Wi-Fi Network Scanner\n")
    system = platform.system()
    if system == "Windows":
        networks = scan_windows()
    elif system == "Linux":
        networks = scan_linux()
    else:
        print(f"Unsupported platform: {system}")
        return
    print_networks(networks)

if __name__ == "__main__":
    main()

