#!/usr/bin/env python3
"""
Advanced WiFi scanner for Windows using native netsh output.

Features:
- Nearby network scan (BSSID-level)
- Interface listing
- Sorting and filtering
- Security posture tagging
- JSON and CSV export
- Watch mode for continuous scans
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import subprocess
import sys
import time
import unicodedata
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Iterable


SSID_RE = re.compile(r"^\s*SSID\s+\d+\s*:\s*(.*)$", re.IGNORECASE)
BSSID_RE = re.compile(r"^\s*BSSID\s+\d+\s*:\s*(.*)$", re.IGNORECASE)
KV_RE = re.compile(r"^\s*([^:]+?)\s*:\s*(.*)$")


SECURITY_LEVEL_MAP = {
    "wpa3": 5,
    "wpa2": 4,
    "wpa": 3,
    "wep": 1,
    "open": 0,
}


DEFAULT_OUI_PREFIXES = {
    "001A2B": "Cisco Systems",
    "001B63": "Apple",
    "001C42": "Parallels",
    "001D0F": "TP-Link",
    "001F3B": "D-Link",
    "002233": "Netgear",
    "00259C": "Ubiquiti Networks",
    "0026F2": "Asus",
    "002A10": "Huawei",
    "002B67": "Sony",
    "002C6A": "Microsoft",
    "003044": "Google",
    "0030BD": "Belkin",
    "0033A6": "Xiaomi",
    "0034FE": "Samsung Electronics",
    "0050F2": "Microsoft",
    "00A0C9": "Intel",
    "00E04C": "Realtek",
    "3C5A37": "Raspberry Pi",
    "8C3BAD": "Amazon Technologies",
    "B827EB": "Raspberry Pi Foundation",
    "D850E6": "LG Electronics",
    "F4F5E8": "Nokia",
}


class Ansi:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    RED = "\033[31m"
    YELLOW = "\033[33m"
    GREEN = "\033[32m"
    CYAN = "\033[36m"
    MAGENTA = "\033[35m"
    DIM = "\033[2m"


@dataclass(slots=True)
class WiFiRecord:
    ssid: str
    bssid: str
    signal_percent: int | None
    channel: str | None
    radio: str | None
    authentication: str | None
    encryption: str | None
    vendor: str
    security_level: int
    risk: str
    score: int
    first_seen_utc: str


@dataclass(slots=True)
class InterfaceRecord:
    name: str
    state: str | None
    ssid: str | None
    signal_percent: int | None
    channel: str | None
    radio: str | None


def normalize_key(text: str) -> str:
    folded = unicodedata.normalize("NFKD", text)
    folded = "".join(c for c in folded if not unicodedata.combining(c))
    return folded.strip().lower()


def parse_signal_percent(value: str | None) -> int | None:
    if not value:
        return None
    match = re.search(r"(\d+)\s*%", value)
    if not match:
        return None
    return int(match.group(1))


def clean_bssid_prefix(bssid: str) -> str:
    return re.sub(r"[^0-9A-Fa-f]", "", bssid).upper()[:6]


def load_oui_map(path: str | None) -> dict[str, str]:
    oui_map = dict(DEFAULT_OUI_PREFIXES)
    if not path:
        return oui_map

    with open(path, "r", encoding="utf-8") as fh:
        payload = json.load(fh)

    if not isinstance(payload, Mapping):
        raise RuntimeError("OUI file must be a JSON object mapping prefix to vendor")

    for key, value in payload.items():
        if not isinstance(key, str) or not isinstance(value, str):
            continue
        prefix = clean_bssid_prefix(key)
        if len(prefix) == 6:
            oui_map[prefix] = value.strip() or "Unknown"
    return oui_map


def resolve_vendor(bssid: str, oui_map: Mapping[str, str]) -> str:
    prefix = clean_bssid_prefix(bssid)
    if len(prefix) != 6:
        return "Unknown"
    return oui_map.get(prefix, "Unknown")


def try_enable_ansi_windows() -> None:
    if os.name != "nt":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:
        return


def color(text: str, ansi: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"{ansi}{text}{Ansi.RESET}"


def command_output(cmd: list[str]) -> str:
    result = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "Command failed")
    return result.stdout


def parse_security(authentication: str | None, encryption: str | None) -> tuple[int, str]:
    a = (authentication or "").lower()
    e = (encryption or "").lower()

    if "open" in a:
        return SECURITY_LEVEL_MAP["open"], "high"
    if "wep" in a or "wep" in e:
        return SECURITY_LEVEL_MAP["wep"], "high"
    if "wpa3" in a:
        return SECURITY_LEVEL_MAP["wpa3"], "low"
    if "wpa2" in a:
        if "tkip" in e:
            return SECURITY_LEVEL_MAP["wpa2"], "medium"
        return SECURITY_LEVEL_MAP["wpa2"], "low"
    if "wpa" in a:
        return SECURITY_LEVEL_MAP["wpa"], "medium"
    return SECURITY_LEVEL_MAP["open"], "unknown"


def compute_score(signal_percent: int | None, security_level: int, risk: str) -> int:
    signal = signal_percent if signal_percent is not None else 0
    score = signal + (security_level * 8)
    if risk == "high":
        score -= 12
    elif risk == "medium":
        score -= 6
    return max(0, min(100, score))


def parse_networks(raw: str, oui_map: Mapping[str, str]) -> list[WiFiRecord]:
    records: list[WiFiRecord] = []
    current_ssid: str | None = None
    current_bssid: str | None = None
    pending: dict[str, str] = {}

    now_utc = datetime.now(timezone.utc).isoformat()

    def finalize_current() -> None:
        nonlocal current_bssid, pending
        if not current_ssid or not current_bssid:
            current_bssid = None
            pending = {}
            return

        signal = parse_signal_percent(pending.get("signal"))
        auth = pending.get("authentication")
        enc = pending.get("encryption")
        channel = pending.get("channel")
        radio = pending.get("radio")
        security_level, risk = parse_security(auth, enc)
        score = compute_score(signal, security_level, risk)

        records.append(
            WiFiRecord(
                ssid=current_ssid,
                bssid=current_bssid,
                signal_percent=signal,
                channel=channel,
                radio=radio,
                authentication=auth,
                encryption=enc,
                vendor=resolve_vendor(current_bssid, oui_map),
                security_level=security_level,
                risk=risk,
                score=score,
                first_seen_utc=now_utc,
            )
        )
        current_bssid = None
        pending = {}

    for line in raw.splitlines():
        ssid_match = SSID_RE.match(line)
        if ssid_match:
            finalize_current()
            current_ssid = ssid_match.group(1).strip() or "<hidden>"
            continue

        bssid_match = BSSID_RE.match(line)
        if bssid_match:
            finalize_current()
            current_bssid = bssid_match.group(1).strip()
            continue

        kv = KV_RE.match(line)
        if not kv or current_bssid is None:
            continue

        key = normalize_key(kv.group(1))
        value = kv.group(2).strip()

        if key in {"signal", "sinal", "senal"}:
            pending["signal"] = value
        elif key in {"channel", "canal"}:
            pending["channel"] = value
        elif key in {"radio type", "tipo de radio", "tipo de radio", "tipo de rede de radio"}:
            pending["radio"] = value
        elif key in {"authentication", "autenticacao", "autenticacion"}:
            pending["authentication"] = value
        elif key in {"encryption", "cifra", "criptografia", "cifrado"}:
            pending["encryption"] = value

    finalize_current()
    return records


def parse_interfaces(raw: str) -> list[InterfaceRecord]:
    interfaces: list[InterfaceRecord] = []
    current: dict[str, str] = {}

    def finalize() -> None:
        if not current.get("name"):
            return
        interfaces.append(
            InterfaceRecord(
                name=current["name"],
                state=current.get("state"),
                ssid=current.get("ssid"),
                signal_percent=parse_signal_percent(current.get("signal")),
                channel=current.get("channel"),
                radio=current.get("radio"),
            )
        )

    for line in raw.splitlines():
        kv = KV_RE.match(line)
        if not kv:
            continue

        key = normalize_key(kv.group(1))
        value = kv.group(2).strip()

        if key == "name":
            if current:
                finalize()
            current = {"name": value}
            continue

        if not current:
            continue

        if key in {"state", "estado"}:
            current["state"] = value
        elif key == "ssid":
            current["ssid"] = value
        elif key in {"signal", "sinal", "senal"}:
            current["signal"] = value
        elif key in {"channel", "canal"}:
            current["channel"] = value
        elif key in {"radio type", "tipo de radio", "tipo de rede de radio"}:
            current["radio"] = value

    if current:
        finalize()

    return interfaces


def scan_networks(interface: str | None = None, oui_map: Mapping[str, str] | None = None) -> list[WiFiRecord]:
    cmd = ["netsh", "wlan", "show", "networks", "mode=bssid"]
    if interface:
        cmd.append(f"interface={interface}")
    output = command_output(cmd)
    resolved_oui = oui_map if oui_map is not None else DEFAULT_OUI_PREFIXES
    records = parse_networks(output, resolved_oui)

    # Deduplicate by BSSID, keeping strongest signal if duplicates appear.
    by_bssid: dict[str, WiFiRecord] = {}
    for item in records:
        prev = by_bssid.get(item.bssid)
        if prev is None:
            by_bssid[item.bssid] = item
            continue
        prev_signal = prev.signal_percent if prev.signal_percent is not None else -1
        cur_signal = item.signal_percent if item.signal_percent is not None else -1
        if cur_signal > prev_signal:
            by_bssid[item.bssid] = item

    return list(by_bssid.values())


def list_interfaces() -> list[InterfaceRecord]:
    output = command_output(["netsh", "wlan", "show", "interfaces"])
    return parse_interfaces(output)


def filter_records(
    records: Iterable[WiFiRecord],
    min_signal: int | None,
    open_only: bool,
    auth_contains: str | None,
) -> list[WiFiRecord]:
    result: list[WiFiRecord] = []
    auth_match = (auth_contains or "").lower().strip()

    for item in records:
        if min_signal is not None:
            signal = item.signal_percent if item.signal_percent is not None else -1
            if signal < min_signal:
                continue

        if open_only:
            auth = (item.authentication or "").lower()
            if "open" not in auth:
                continue

        if auth_match:
            auth = (item.authentication or "").lower()
            if auth_match not in auth:
                continue

        result.append(item)

    return result


def sort_records(records: list[WiFiRecord], sort_by: str) -> list[WiFiRecord]:
    if sort_by == "ssid":
        return sorted(records, key=lambda r: (r.ssid.lower(), -(r.signal_percent or -1)))
    if sort_by == "channel":
        return sorted(records, key=lambda r: (int(r.channel) if (r.channel or "").isdigit() else 10_000, -(r.signal_percent or -1)))
    if sort_by == "score":
        return sorted(records, key=lambda r: r.score, reverse=True)
    return sorted(records, key=lambda r: (r.signal_percent if r.signal_percent is not None else -1), reverse=True)


def print_interface_table(items: list[InterfaceRecord], use_color: bool = False) -> None:
    if not items:
        print("No wireless interfaces found.")
        return

    header = f"{'Name':24} {'State':10} {'SSID':24} {'Signal':8} {'Channel':8} {'Radio'}"
    print(color(header, Ansi.BOLD, use_color))
    print(color("-" * len(header), Ansi.DIM, use_color))
    for it in items:
        signal_txt = f"{it.signal_percent}%" if it.signal_percent is not None else "-"
        print(
            f"{it.name[:24]:24} "
            f"{(it.state or '-')[:10]:10} "
            f"{(it.ssid or '-')[:24]:24} "
            f"{signal_txt:8} "
            f"{(it.channel or '-')[:8]:8} "
            f"{it.radio or '-'}"
        )


def print_network_table(items: list[WiFiRecord], use_color: bool = False) -> None:
    if not items:
        print("No WiFi networks matched your filters.")
        return

    header = (
        f"{'SSID':24} {'BSSID':18} {'Vendor':18} {'Signal':8} {'Ch':4} {'Auth':16} "
        f"{'Enc':10} {'Risk':8} {'Score':6}"
    )
    print(color(header, Ansi.BOLD, use_color))
    print(color("-" * len(header), Ansi.DIM, use_color))

    for it in items:
        signal_txt = f"{it.signal_percent}%" if it.signal_percent is not None else "-"
        risk_color = Ansi.MAGENTA
        if it.risk == "low":
            risk_color = Ansi.GREEN
        elif it.risk == "medium":
            risk_color = Ansi.YELLOW
        elif it.risk == "high":
            risk_color = Ansi.RED

        score_color = Ansi.RED
        if it.score >= 75:
            score_color = Ansi.GREEN
        elif it.score >= 50:
            score_color = Ansi.YELLOW

        print(
            f"{it.ssid[:24]:24} "
            f"{it.bssid[:18]:18} "
            f"{it.vendor[:18]:18} "
            f"{signal_txt:8} "
            f"{(it.channel or '-')[:4]:4} "
            f"{(it.authentication or '-')[:16]:16} "
            f"{(it.encryption or '-')[:10]:10} "
            f"{color(it.risk[:8], risk_color, use_color):8} "
            f"{color(str(it.score), score_color, use_color):6}"
        )


def export_json(path: str, items: list[WiFiRecord]) -> None:
    payload = [asdict(item) for item in items]
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)


def export_csv(path: str, items: list[WiFiRecord]) -> None:
    fieldnames = [
        "ssid",
        "bssid",
        "signal_percent",
        "channel",
        "radio",
        "authentication",
        "encryption",
        "vendor",
        "security_level",
        "risk",
        "score",
        "first_seen_utc",
    ]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for item in items:
            writer.writerow(asdict(item))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Advanced WiFi scanner for Windows")
    parser.add_argument("--list-interfaces", action="store_true", help="Show wireless interfaces and exit")
    parser.add_argument("--interface", help="Interface name, e.g. Wi-Fi")
    parser.add_argument("--min-signal", type=int, help="Only show networks at or above this signal percentage")
    parser.add_argument("--open-only", action="store_true", help="Only show open networks")
    parser.add_argument("--auth", help="Filter authentication text (contains match), e.g. WPA2")
    parser.add_argument("--sort", choices=["signal", "ssid", "channel", "score"], default="signal")
    parser.add_argument("--top", type=int, help="Only show the top N results after sorting")
    parser.add_argument("--json", dest="json_path", help="Export results to JSON path")
    parser.add_argument("--csv", dest="csv_path", help="Export results to CSV path")
    parser.add_argument("--oui-db", help="Path to JSON OUI database, e.g. {'001A2B': 'Vendor Name'}")
    parser.add_argument("--no-color", action="store_true", help="Disable colored output")
    parser.add_argument("--watch", type=float, help="Watch mode interval in seconds")
    return parser


def run_once(args: argparse.Namespace) -> int:
    oui_map = load_oui_map(args.oui_db)
    records = scan_networks(args.interface, oui_map)
    records = filter_records(records, args.min_signal, args.open_only, args.auth)
    records = sort_records(records, args.sort)
    use_color = not args.no_color

    if args.top is not None and args.top > 0:
        records = records[: args.top]

    print_network_table(records, use_color=use_color)

    if args.json_path:
        export_json(args.json_path, records)
        print(f"\nSaved JSON to: {args.json_path}")

    if args.csv_path:
        export_csv(args.csv_path, records)
        print(f"Saved CSV to: {args.csv_path}")

    return 0


def main() -> int:
    if sys.platform != "win32":
        print("This scanner currently supports Windows only.")
        return 2

    parser = build_parser()
    args = parser.parse_args()
    if not args.no_color:
        try_enable_ansi_windows()

    try:
        if args.list_interfaces:
            print_interface_table(list_interfaces(), use_color=not args.no_color)
            return 0

        if args.watch is not None and args.watch > 0:
            while True:
                print("\n" + "=" * 88)
                print(f"Scan time UTC: {datetime.now(timezone.utc).isoformat()}")
                run_once(args)
                time.sleep(args.watch)

        return run_once(args)

    except KeyboardInterrupt:
        print("\nStopped by user.")
        return 130
    except RuntimeError as exc:
        print(f"Error: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
