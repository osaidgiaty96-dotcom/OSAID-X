#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
OSAID-X  |  Terminal security toolkit (Termux / Linux)
================================================================
What it does
  Resolves domains and IPs and reads public WHOIS, lists open ports on a host
  you own, shows the devices on your own Wi-Fi, reads EXIF/GPS from your own
  photos, checks public username presence, and keeps a local command log.

One rule
  Use only on devices and networks you own.
  Read-only recon: no exploits, no credential theft, no remote control.

Usage
  python osaid_x.py
  python osaid_x.py --selftest     (internal test of every module)
"""

import json
import os
import queue
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

VERSION = "1.2"
LOG_PATH = os.path.expanduser("~/.osaid_x_log.jsonl")
W = 78  # interface width, fits an 80 column phone terminal

# ── Colors ───────────────────────────────────────────────────────────────────
G = "\033[38;5;46m"      # bright green
DG = "\033[38;5;35m"     # dim green
DIM = "\033[2m"
B = "\033[1m"
R = "\033[0m"
RED = "\033[38;5;196m"
YEL = "\033[38;5;220m"
CYA = "\033[38;5;51m"
WHT = "\033[38;5;231m"
GRY = "\033[38;5;244m"
BAR = "\033[48;5;22m\033[38;5;46m"

BANNER = [
    r" ██████╗ ███████╗ █████╗ ██╗██████╗      ██╗  ██╗",
    r"██╔═══██╗██╔════╝██╔══██╗██║██╔══██╗     ╚██╗██╔╝",
    r"██║   ██║███████╗███████║██║██║  ██║      ╚███╔╝ ",
    r"██║   ██║╚════██║██╔══██║██║██║  ██║      ██╔██╗ ",
    r"╚██████╔╝███████║██║  ██║██║██████╔╝     ██╔╝ ██╗",
    r" ╚═════╝ ╚══════╝╚═╝  ╚═╝╚═╝╚═════╝      ╚═╝  ╚═╝",
]


# ── UI helpers ───────────────────────────────────────────────────────────────
def out(s=""):
    sys.stdout.write(s + "\n")
    sys.stdout.flush()


def clear():
    sys.stdout.write("\033[2J\033[H")
    sys.stdout.flush()


def vis(s):
    return len(re.sub(r"\033\[[0-9;]*m", "", s))


def pad(s, n):
    return s + " " * max(0, n - vis(s))


def line(content=""):
    """سطر داخل البانيل، بعرض مضبوط وبحدود على الجنبين."""
    out(G + "║" + R + pad(content, W) + G + "║" + R)


def frame_top(title, sub=""):
    out()
    out(G + "╔" + "═" * 3 + " " + B + WHT + title + R + G
        + " " + "═" * max(0, W - vis(title) - 5) + "╗" + R)
    if sub:
        line(" " + DIM + sub + R)


def frame_bottom():
    out(G + "╚" + "═" * W + "╝" + R)


def body(s=""):
    line(" " + s)


def note(s):
    out()
    out("  " + s)


def ok(s):
    body(G + B + "[+]" + R + " " + G + s + R)


def info(s):
    body(CYA + "[*]" + R + " " + s)


def warn(s):
    body(YEL + B + "[!]" + R + " " + YEL + s + R)


def bad(s):
    body(RED + B + "[-]" + R + " " + RED + s + R)


def kv(rows, key_w=18):
    for k, v in rows:
        line(f"  {CYA}{pad(k, key_w)}{R} {WHT}{v}{R}")


def table(headers, rows, widths):
    def sep(l, m, r):
        return G + l + m.join("─" * (w + 2) for w in widths) + r + R

    line("  " + sep("┌", "┬", "┐"))
    line("  " + G + "│" + R + (G + "│" + R).join(
        f" {B}{WHT}{pad(h, w)}{R} " for h, w in zip(headers, widths)) + G + "│" + R)
    line("  " + sep("├", "┼", "┤"))
    for row in rows:
        line("  " + G + "│" + R + (G + "│" + R).join(
            f" {WHT}{pad(c, w)}{R} " for c, w in zip(row, widths)) + G + "│" + R)
    line("  " + sep("└", "┴", "┘"))


def statusbar(hint="1-6 select   |   0 exit   |   Enter back"):
    out()
    out(BAR + " " + pad(hint, W) + " " + R)


def ask(prompt, default=""):
    try:
        sys.stdout.write(G + "  " + B + "»" + R + " " + prompt
                         + (f" {DIM}[{default}]{R}" if default else "") + ": ")
        sys.stdout.flush()
        v = input().strip()
        return v if v else default
    except EOFError:
        return None
    except KeyboardInterrupt:
        out()
        return ""


def pause():
    try:
        sys.stdout.write(GRY + "\n  Enter to return to menu " + R)
        sys.stdout.flush()
        input()
    except (EOFError, KeyboardInterrupt):
        out()


def banner():
    out()
    out(G + "╔" + "═" * W + "╗" + R)
    for i, ln in enumerate(BANNER):
        tag = ""
        if i == 1:
            tag = f"{DIM}v{VERSION}{R}"
        if i == 2:
            tag = f"{DIM}Security Recon Toolkit{R}"
        if i == 4:
            tag = f"{DIM}by osaid{R}"
        art = f"{G}{ln}{R}"
        line(" " + pad(art, W - vis(tag) - 2) + tag + " ")
    out(G + "╚" + "═" * W + "╝" + R)
    out()
    out(YEL + " [!] " + B + "Use only on devices and networks you own." + R)
    out(GRY + "     Read-only recon: no exploits, no credential theft, no remote control." + R)


def sysline():
    ip = local_ip()
    n = len(read_log(500))
    bits = [
        f"{CYA}user{R}:osaid",
        f"{CYA}host{R}:termux",
        f"{CYA}ip{R}:{ip}",
        f"{CYA}log{R}:{n}",
        f"{CYA}time{R}:{datetime.now().strftime('%H:%M')}",
    ]
    out()
    out(DG + " " + "   ".join(bits) + R)


# ── Command log ──────────────────────────────────────────────────────────────
def log_action(kind, target, note=""):
    rec = {
        "ts": datetime.now().isoformat(timespec="seconds"),
        "kind": kind,
        "target": str(target),
        "note": note,
    }
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except OSError as e:
        bad(f"cannot write log: {e}")
    return rec


def read_log(limit=200):
    if not os.path.exists(LOG_PATH):
        return []
    rows = []
    try:
        with open(LOG_PATH, encoding="utf-8") as f:
            for ln in f:
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    rows.append(json.loads(ln))
                except ValueError:
                    continue
    except OSError:
        return []
    return rows[-limit:]


# ── 1) IP / DNS / WHOIS ──────────────────────────────────────────────────────
def resolve_target(target):
    ips = []
    try:
        for info_ in socket.getaddrinfo(target, None):
            ip = info_[4][0]
            if ip not in ips:
                ips.append(ip)
    except socket.gaierror as e:
        return [], f"DNS lookup failed for {target} ({e.strerror or e})"
    rev = ""
    if ips:
        try:
            rev = socket.gethostbyaddr(ips[0])[0]
        except (socket.herror, OSError):
            rev = ""
    return ips, rev


def whois_query(server, query, timeout=8):
    with socket.create_connection((server, 43), timeout=timeout) as s:
        s.sendall((query + "\r\n").encode("ascii", "ignore"))
        chunks = []
        while True:
            d = s.recv(4096)
            if not d:
                break
            chunks.append(d)
    return b"".join(chunks).decode("utf-8", "replace")


WHOIS_KEYS = (
    "domain name", "registrar", "creation date", "created", "expiry", "expires",
    "updated", "orgname", "organisation", "organization", "netname", "cidr",
    "country", "address", "inetnum", "netrange", "name server", "nserver",
    "status", "descr", "admin-c", "tech-c",
)

TLD_WHOIS = {
    "com": "whois.verisign-grs.com", "net": "whois.verisign-grs.com",
    "org": "whois.pir.org", "io": "whois.nic.io", "ma": "whois.nic.ma",
    "co": "whois.nic.co", "me": "whois.nic.me", "dev": "whois.nic.google",
    "app": "whois.nic.google", "info": "whois.afilias.net",
    "xyz": "whois.nic.xyz", "online": "whois.nic.online",
}


def _parse_whois(text):
    fields = {}
    for ln in text.splitlines():
        if ":" not in ln or ln.startswith("%") or ln.startswith("#"):
            continue
        k, v = ln.split(":", 1)
        k, v = k.strip().lower(), v.strip()
        if not v or k not in WHOIS_KEYS:
            continue
        if k not in fields:
            fields[k] = v
    return fields


def _whois_ask(server, target):
    is_ip = bool(re.match(r"^[0-9]{1,3}(\.[0-9]{1,3}){3}$", target))
    tries = (["n + " + target, target] if is_ip else ["domain " + target, target])
    best_fields, best_server = {}, server
    for q in tries:
        try:
            txt = whois_query(server, q)
        except OSError:
            continue
        f = _parse_whois(txt)
        if len(f) > len(best_fields):
            best_fields, best_server = f, server
        if len(f) >= 3:
            break
    return best_server, best_fields


def whois_lookup(target):
    server = "whois.iana.org"
    try:
        text = whois_query(server, target)
    except OSError as e:
        return server, {}, f"WHOIS did not answer ({e})"
    fields = _parse_whois(text)
    refer = ""
    for ln in text.splitlines():
        if ln.lower().startswith("refer:"):
            refer = ln.split(":", 1)[1].strip()
            break
    if not refer:
        m = re.search(r"\.([a-z]{2,})$", target.lower().strip("."))
        if m:
            refer = TLD_WHOIS.get(m.group(1), "")
    if refer and refer != server:
        rserver, rfields = _whois_ask(refer, target)
        if len(rfields) > len(fields):
            server, fields = rserver, rfields
    return server, fields, ""


def cmd_ip_dns(target):
    ips, extra = resolve_target(target)
    if not ips:
        bad(extra or "no address found")
        return
    ok(f"{target}  ->  " + ", ".join(ips[:4]))
    rows = [("target", target), ("addresses", str(len(ips)))]
    if extra:
        rows.append(("reverse", extra))
    out()
    kv(rows)
    if not re.match(r"^[0-9.]+$", target):
        body()
        info("WHOIS (public registry)")
    server, fields, err = whois_lookup(ips[0] if re.match(r"^[0-9.]+$", target) else target)
    if err:
        bad(err)
        return
    if not fields:
        warn("no useful fields in this response")
        return
    body(f"  {GRY}server: {server}{R}")
    out()
    kv(list(fields.items())[:12])


# ── 2) Port scan ─────────────────────────────────────────────────────────────
COMMON_PORTS = [
    (21, "ftp"), (22, "ssh"), (23, "telnet"), (25, "smtp"), (53, "dns"),
    (80, "http"), (110, "pop3"), (139, "netbios"), (143, "imap"),
    (443, "https"), (445, "smb"), (3306, "mysql"), (3389, "rdp"),
    (5555, "adb"), (8080, "http-alt"), (8443, "https-alt"),
]
PORT_NAMES = dict(COMMON_PORTS)


def parse_ports(spec):
    spec = (spec or "").strip().lower()
    if not spec or spec == "common":
        return [p for p, _ in COMMON_PORTS]
    ports = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            try:
                a, b = int(a), int(b)
            except ValueError:
                continue
            if a > b:
                a, b = b, a
            ports.extend(range(max(1, a), min(65535, b) + 1))
        else:
            try:
                p = int(part)
            except ValueError:
                continue
            if 1 <= p <= 65535:
                ports.append(p)
    return sorted(set(ports))[:20000]


def scan_ports(host, ports, timeout=0.8, workers=200):
    found = []
    lock = threading.Lock()
    q = queue.Queue()
    for p in ports:
        q.put(p)

    def worker():
        while True:
            try:
                p = q.get_nowait()
            except queue.Empty:
                return
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            try:
                if s.connect_ex((host, p)) == 0:
                    with lock:
                        found.append(p)
            except OSError:
                pass
            finally:
                s.close()

    n = max(1, min(workers, len(ports)))
    ts = [threading.Thread(target=worker, daemon=True) for _ in range(n)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return sorted(found)


def cmd_ports(host, spec):
    ips, extra = resolve_target(host)
    if not ips:
        bad(extra or "could not resolve target")
        return []
    ip = ips[0]
    ports = parse_ports(spec)
    mode = "nmap" if shutil.which("nmap") else "tcp-connect"
    info(f"target {ip}   ports {len(ports)}   mode {mode}")
    t0 = time.time()
    openp = []
    if shutil.which("nmap"):
        try:
            res = subprocess.run(
                ["nmap", "-Pn", "-T4", "-p", ",".join(map(str, ports)), ip],
                capture_output=True, text=True, timeout=600,
            )
            openp = [int(m) for m in re.findall(r"^(\d+)/tcp\s+open", res.stdout, re.M)]
        except (OSError, subprocess.SubprocessError) as e:
            warn(f"nmap failed ({e}) - falling back to built-in scan")
            openp = []
    if not openp:
        openp = scan_ports(ip, ports)
    dt = time.time() - t0
    out()
    if openp:
        rows = [(f"{G}{p}{R}", PORT_NAMES.get(p, "unknown"), f"{G}open{R}") for p in openp]
        table(["PORT", "SERVICE", "STATE"], rows, [8, 16, 7])
        out()
        ok(f"{len(openp)} open port(s) in {dt:.1f}s")
    else:
        warn(f"no open port in this range ({dt:.1f}s)")
    return openp


# ── 3) Local network scan ────────────────────────────────────────────────────
def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def read_arp():
    table_ = {}
    try:
        with open("/proc/net/arp") as f:
            next(f, None)
            for ln in f:
                p = ln.split()
                if len(p) >= 4 and p[3] != "00:00:00:00:00:00":
                    table_[p[0]] = p[3].lower()
    except OSError:
        pass
    if not table_ and shutil.which("ip"):
        try:
            r = subprocess.run(["ip", "neigh"], capture_output=True, text=True, timeout=6)
            for ln in r.stdout.splitlines():
                m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+.*lladdr\s+([0-9a-f:]{17})", ln)
                if m:
                    table_[m.group(1)] = m.group(2)
        except (OSError, subprocess.SubprocessError):
            pass
    return table_


def probe_host(ip, ports=(80, 443, 22, 5555, 8080), timeout=0.35):
    for p in ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            if s.connect_ex((ip, p)) == 0:
                return True
        except OSError:
            pass
        finally:
            s.close()
    return False


def cmd_lan(limit=254):
    my = local_ip()
    if my == "127.0.0.1":
        warn("no local network address found (you may be offline)")
        return {}
    prefix = ".".join(my.split(".")[:3])
    info(f"interface ip {my}   range {prefix}.0/24")
    arp = read_arp()
    if arp:
        info(f"arp table: {len(arp)} entry")
    hosts = set(arp.keys())
    lock = threading.Lock()
    q = queue.Queue()
    for i in range(1, min(limit, 254) + 1):
        q.put(f"{prefix}.{i}")

    def worker():
        while True:
            try:
                ip = q.get_nowait()
            except queue.Empty:
                return
            if probe_host(ip):
                with lock:
                    hosts.add(ip)

    info("probing hosts ...")
    ts = [threading.Thread(target=worker, daemon=True) for _ in range(96)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    arp2 = read_arp()
    hosts.update(arp2.keys())
    hosts.discard(prefix + ".0")
    hosts.discard(prefix + ".255")
    out()
    rows = []
    for ip in sorted(hosts, key=lambda x: int(x.split(".")[-1])):
        mac = arp2.get(ip, "-")
        tag = "you" if ip == my else ""
        rows.append((f"{G}{ip}{R}" if ip == my else f"{WHT}{ip}{R}",
                     f"{GRY}{mac}{R}", f"{CYA}{tag}{R}"))
    if rows:
        shown = rows[:25]
        table(["IP ADDRESS", "MAC", "NOTE"], shown, [16, 19, 5])
        if len(rows) > len(shown):
            body(f"  {GRY}... and {len(rows) - len(shown)} more hosts{R}")
        out()
    ok(f"{len(hosts)} hosts responded on this network")
    return hosts


# ── 4) EXIF from image ───────────────────────────────────────────────────────
TYPE_SIZE = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8}
EXIF_TAGS = {
    0x0100: "ImageWidth", 0x0101: "ImageHeight", 0x010F: "Make", 0x0110: "Model",
    0x0112: "Orientation", 0x011A: "XResolution", 0x011B: "YResolution",
    0x0131: "Software", 0x0132: "DateTime", 0x013B: "Artist", 0x829A: "ExposureTime",
    0x829D: "FNumber", 0x8827: "ISO", 0x9003: "DateTimeOriginal", 0x920A: "FocalLength",
    0xA002: "PixelXDimension", 0xA003: "PixelYDimension", 0xA430: "CameraOwnerName",
}
GPS_TAGS = {
    0: "GPSVersionID", 1: "GPSLatitudeRef", 2: "GPSLatitude", 3: "GPSLongitudeRef",
    4: "GPSLongitude", 5: "GPSAltitudeRef", 6: "GPSAltitude", 7: "GPSTimeStamp",
    29: "GPSDateStamp",
}


def _read_value(buf, typ, cnt, valoff, endian):
    size = TYPE_SIZE.get(typ, 1) * cnt
    if size <= 4:
        raw = buf[valoff:valoff + size]
    else:
        if valoff + 4 > len(buf):
            return None
        off = int.from_bytes(buf[valoff:valoff + 4], endian)
        raw = buf[off:off + size]
    if typ == 2:
        return raw.split(b"\x00")[0].decode("utf-8", "replace").strip()
    if typ in (5, 10):
        vals = []
        for k in range(cnt):
            ch = raw[8 * k:8 * k + 8]
            if len(ch) < 8:
                break
            num = int.from_bytes(ch[:4], endian)
            den = int.from_bytes(ch[4:], endian) or 1
            vals.append(num / den)
        return vals
    if typ in (3, 4, 8, 9):
        w = TYPE_SIZE[typ]
        return [int.from_bytes(raw[k * w:(k + 1) * w], endian) for k in range(cnt)]
    return raw


def _tiff_ifd(buf, offset, endian):
    entries = {}
    if offset + 2 > len(buf):
        return entries
    n = int.from_bytes(buf[offset:offset + 2], endian)
    for k in range(n):
        e = offset + 2 + 12 * k
        if e + 12 > len(buf):
            break
        tag = int.from_bytes(buf[e:e + 2], endian)
        typ = int.from_bytes(buf[e + 2:e + 4], endian)
        cnt = int.from_bytes(buf[e + 4:e + 8], endian)
        entries[tag] = _read_value(buf, typ, cnt, e + 8, endian)
    return entries


def exif_load(path):
    with open(path, "rb") as f:
        data = f.read(40_000_000)
    if not data.startswith(b"\xff\xd8"):
        raise ValueError("not a JPEG file")
    i = 2
    while i + 4 <= len(data):
        if data[i] != 0xFF:
            i += 1
            continue
        marker = data[i + 1]
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            i += 2
            continue
        if marker == 0xDA:
            break
        seglen = int.from_bytes(data[i + 2:i + 4], "big")
        if marker == 0xE1 and data[i + 4:i + 10] == b"Exif\x00\x00":
            return data[i + 10:i + 2 + seglen]
        i += 2 + seglen
    return None


def exif_report(path):
    buf = exif_load(path)
    if buf is None:
        raise ValueError("this image has no EXIF block")
    endian = "little" if buf[:2] == b"II" else "big"
    if int.from_bytes(buf[2:4], endian) != 42:
        raise ValueError("broken EXIF header")
    off = int.from_bytes(buf[4:8], endian)
    ifd0 = _tiff_ifd(buf, off, endian)
    info_ = {}
    for tag, name in EXIF_TAGS.items():
        if tag in ifd0 and ifd0[tag] not in (None, "", []):
            info_[name] = ifd0[tag]
    gps = {}
    if 0x8825 in ifd0:
        goff = ifd0[0x8825]
        if isinstance(goff, list) and goff:
            goff = goff[0]
        if isinstance(goff, int):
            gifd = _tiff_ifd(buf, goff, endian)
            for tag, name in GPS_TAGS.items():
                if tag in gifd and gifd[tag] not in (None, "", []):
                    gps[name] = gifd[tag]
    lat = lon = None
    try:
        if "GPSLatitude" in gps and "GPSLongitude" in gps:
            def dms(v):
                d, m, s = (list(v) + [0, 0, 0])[:3]
                return d + m / 60 + s / 3600
            lat, lon = dms(gps["GPSLatitude"]), dms(gps["GPSLongitude"])
            if str(gps.get("GPSLatitudeRef", "N")).upper().startswith("S"):
                lat = -lat
            if str(gps.get("GPSLongitudeRef", "E")).upper().startswith("W"):
                lon = -lon
    except (TypeError, ValueError):
        lat = lon = None
    return {"tags": info_, "gps": gps, "lat": lat, "lon": lon}


def cmd_exif(path):
    path = os.path.expanduser(path.strip().strip("'\""))
    if not os.path.isfile(path):
        bad(f"file not found: {path}")
        return None
    rep = exif_report(path)
    tags = rep["tags"]
    if not tags and not rep["gps"]:
        warn("no EXIF data in this image")
        return rep
    rows = []
    for k, v in tags.items():
        if isinstance(v, float):
            v = f"{v:g}"
        elif isinstance(v, list):
            v = ", ".join(str(x) for x in v[:4])
        rows.append((k, str(v)[:40]))
    out()
    kv(rows)
    if rep["lat"] is not None:
        out()
        warn("this photo carries a GPS location")
        body(f"  {CYA}{rep['lat']:.6f}, {rep['lon']:.6f}{R}")
        body(GRY + f"  https://www.google.com/maps?q={rep['lat']:.6f},{rep['lon']:.6f}" + R)
    else:
        out()
        info("no GPS coordinates in this image")
    return rep


# ── 5) OSINT username / phone ────────────────────────────────────────────────
UA = "Mozilla/5.0 (Linux; Android 13) OSAID-X/1.2"
SITES = [
    ("GitHub", "https://api.github.com/users/{}"),
    ("GitLab", "https://gitlab.com/api/v4/users?username={}"),
    ("Reddit", "https://www.reddit.com/user/{}/about.json"),
    ("Telegram", "https://t.me/{}"),
]


def http_get(url, timeout=8):
    req = Request(url, headers={"User-Agent": UA, "Accept": "application/json,text/html"})
    try:
        with urlopen(req, timeout=timeout) as r:
            return r.status, r.read(300_000).decode("utf-8", "replace")
    except HTTPError as e:
        return e.code, ""
    except (URLError, OSError):
        return 0, ""


def check_username(user):
    results = []
    for name, tmpl in SITES:
        status, body_txt = http_get(tmpl.format(user))
        if status == 0:
            results.append((name, "?", "no route"))
        elif status == 200:
            if name == "GitLab" and body_txt.strip() in ("[]", ""):
                results.append((name, "-", "not found"))
            elif name == "Telegram" and "tgme_page_title" not in body_txt:
                results.append((name, "-", "not found"))
            else:
                results.append((name, "+", "found"))
        elif status == 404:
            results.append((name, "-", "not found"))
        else:
            results.append((name, "?", f"http {status}"))
    return results


CC = {
    "212": "Morocco", "213": "Algeria", "216": "Tunisia", "20": "Egypt",
    "966": "Saudi Arabia", "971": "UAE", "974": "Qatar", "965": "Kuwait",
    "33": "France", "34": "Spain", "44": "United Kingdom", "49": "Germany",
    "1": "USA/Canada", "90": "Turkey",
}


def parse_phone(raw):
    digits = re.sub(r"\D", "", raw)
    if not digits:
        return None
    if raw.strip().startswith("00"):
        digits = digits[2:]
    country = ""
    for code in sorted(CC, key=len, reverse=True):
        if digits.startswith(code):
            country = f"+{code} {CC[code]}"
            break
    return {"digits": digits, "e164": "+" + digits, "country": country or "unknown"}


def cmd_osint(q):
    q = q.strip().lstrip("@")
    if not q:
        bad("nothing entered")
        return None
    if re.fullmatch(r"[+\d][\d\s\-()]{5,}", q):
        p = parse_phone(q)
        out()
        kv([("e164", p["e164"]), ("country", p["country"]),
            ("digits", str(len(p["digits"])))])
        out()
        warn("no lookup of other people's accounts - number format only")
        return p
    info(f"searching username: {q}")
    res = check_username(q)
    out()
    rows = []
    for name, mark, note in res:
        color = G if mark == "+" else (RED if mark == "-" else YEL)
        rows.append((f"{color}{mark}{R}", f"{WHT}{name}{R}", f"{GRY}{note}{R}"))
    table(["", "SITE", "RESULT"], rows, [2, 11, 13])
    return res


# ── Menu ─────────────────────────────────────────────────────────────────────
MENU = [
    ("1", "IP / DNS / WHOIS",
     "Resolve a domain or IP, then read its public WHOIS record."),
    ("2", "Port scan",
     "List open ports on an address you own (nmap or built-in scan)."),
    ("3", "Local network scan",
     "Show the devices sharing the Wi-Fi network you are on."),
    ("4", "EXIF from image",
     "Read camera and GPS data from a photo on your own phone."),
    ("5", "OSINT username / phone",
     "Check a username on public sites, or parse a phone number."),
    ("6", "Command log",
     "Local history of everything you ran inside this tool."),
    ("0", "Exit", ""),
]


def menu():
    clear()
    banner()
    sysline()
    out()
    out(G + "╔" + "═" * 3 + " " + B + WHT + "MAIN MENU" + R + G
        + " " + "═" * (W - 14) + "╗" + R)
    for num, title, desc in MENU:
        if num == "0":
            continue
        out(G + "║" + R + f" {G}{B}[{num}]{R}  {B}{WHT}{title}{R}")
        out(G + "║" + R + f"      {GRY}{desc}{R}")
        out(G + "║" + R)
    out(G + "║" + R + f" {RED}{B}[0]{R}  {B}{RED}Exit{R}")
    out(G + "╚" + "═" * W + "╝" + R)
    statusbar()
    return ask("select option")


def main():
    while True:
        ch = menu()
        if ch is None:
            out()
            return
        if ch == "":
            continue
        if ch == "0":
            clear()
            banner()
            out(G + "\n  Session closed. Everything is logged.\n" + R)
            return
        clear()
        banner()
        if ch == "1":
            frame_top("IP / DNS / WHOIS", "only for hosts you own")
            frame_bottom()
            t = ask("domain or IP", "example.com")
            if t:
                log_action("ip_dns", t)
                frame_top("RESULT")
                cmd_ip_dns(t)
                frame_bottom()
            statusbar()
            pause()
        elif ch == "2":
            frame_top("PORT SCAN", "only for hosts you own")
            frame_bottom()
            h = ask("target IP or hostname", "127.0.0.1")
            if not h:
                statusbar()
                pause()
                continue
            if h not in ("127.0.0.1", "localhost"):
                note(YEL + "[!] Confirm this address belongs to you." + R)
                if ask("is this yours? (yes/no)", "no").lower() not in ("yes", "y"):
                    statusbar()
                    pause()
                    continue
            spec = ask("ports (common / 1-1024)", "common")
            log_action("ports", h, spec)
            frame_top("RESULT")
            cmd_ports(h, spec)
            frame_bottom()
            statusbar()
            pause()
        elif ch == "3":
            frame_top("LOCAL NETWORK SCAN", "only the network you are on")
            log_action("lan", local_ip())
            cmd_lan()
            frame_bottom()
            statusbar()
            pause()
        elif ch == "4":
            frame_top("EXIF FROM IMAGE", "only your own photos")
            frame_bottom()
            p = ask("image path", "/sdcard/DCIM/Camera/")
            if p:
                log_action("exif", p)
                frame_top("RESULT")
                try:
                    cmd_exif(p)
                except (ValueError, OSError) as e:
                    bad(str(e))
                frame_bottom()
            statusbar()
            pause()
        elif ch == "5":
            frame_top("OSINT USERNAME / PHONE", "public information only")
            frame_bottom()
            q = ask("username or phone number")
            if q:
                log_action("osint", q)
                frame_top("RESULT")
                cmd_osint(q)
                frame_bottom()
            statusbar()
            pause()
        elif ch == "6":
            frame_top("COMMAND LOG", f"{LOG_PATH}")
            rows = read_log()
            if not rows:
                warn("log is empty - you have not run anything yet")
            else:
                table_rows = []
                for r in rows[-12:]:
                    table_rows.append((
                        f"{GRY}{r.get('ts', '')[5:16]}{R}",
                        f"{G}{r.get('kind', '')}{R}",
                        f"{WHT}{str(r.get('target', ''))[:26]}{R}",
                    ))
                table(["TIME", "ACTION", "TARGET"], table_rows, [14, 8, 26])
                body()
                info(f"total entries: {len(rows)}")
            frame_bottom()
            note(GRY + "  clear the log? type yes at the prompt, or just Enter to keep it" + R)
            if ask("clear log (yes/no)", "no").lower() in ("yes", "y"):
                try:
                    open(LOG_PATH, "w").close()
                    out("  " + G + "[+] log cleared" + R)
                except OSError as e:
                    out("  " + RED + f"[-] {e}" + R)
            statusbar()
            pause()
        else:
            frame_top("ERROR")
            bad("no such option")
            frame_bottom()
            statusbar()
            pause()


# ── Self test ────────────────────────────────────────────────────────────────
def _selftest():
    fails = []

    def step(name, fn):
        try:
            fn()
            out(f"  {G}PASS{R}  {name}")
        except Exception as e:  # noqa: BLE001
            fails.append(name)
            out(f"  {RED}FAIL{R}  {name}: {type(e).__name__}: {e}")

    def t_menu():
        assert len(MENU) == 7

    def t_table():
        table(["A", "B"], [("1", "2")], [4, 4])

    def t_log():
        log_action("selftest", "127.0.0.1", "check")
        assert any(r["kind"] == "selftest" for r in read_log())

    def t_ports():
        assert len(parse_ports("common")) == len(COMMON_PORTS)
        assert parse_ports("1-10") == list(range(1, 11))
        assert parse_ports("22,80") == [22, 80]

    def t_scan():
        scan_ports("127.0.0.1", [1, 22, 80], timeout=0.3)

    def t_dns():
        ips, rev = resolve_target("localhost")
        assert ips, "localhost did not resolve"

    def t_whois():
        server, fields, err = whois_lookup("example.com")
        assert server

    def t_exif():
        import struct
        make = b"OSAIDCAM\x00"
        model = b"TEST-PHONE\x00"
        dt = b"2026:12:20 12:00:00\x00"
        ifd_off = 8
        n = 3
        data_off = ifd_off + 2 + n * 12 + 4
        e1 = struct.pack("<HHI", 0x010F, 2, len(make)) + struct.pack("<I", data_off)
        e2 = struct.pack("<HHI", 0x0110, 2, len(model)) + struct.pack("<I", data_off + len(make))
        e3 = struct.pack("<HHI", 0x0132, 2, len(dt)) + struct.pack("<I", data_off + len(make) + len(model))
        tiff = (b"II" + struct.pack("<HI", 42, ifd_off) + struct.pack("<H", n)
                + e1 + e2 + e3 + struct.pack("<I", 0) + make + model + dt)
        app1 = b"Exif\x00\x00" + tiff
        seg = b"\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1
        jpg = b"\xff\xd8" + seg + b"\xff\xd9"
        path = "/tmp/osaid_x_selftest.jpg"
        with open(path, "wb") as f:
            f.write(jpg)
        rep = exif_report(path)
        assert rep["tags"].get("Make") == "OSAIDCAM", rep

    def t_osint():
        p = parse_phone("+212612882415")
        assert p["e164"] == "+212612882415"
        assert "Morocco" in p["country"]

    def t_net_osint():
        check_username("osaidgiaty96-dotcom")

    step("menu", t_menu)
    step("table", t_table)
    step("log", t_log)
    step("port parsing", t_ports)
    step("local port scan", t_scan)
    step("dns", t_dns)
    step("whois", t_whois)
    step("exif reader", t_exif)
    step("phone parsing", t_osint)
    step("network osint", t_net_osint)
    out()
    if fails:
        out(f"  {RED}{len(fails)} failed{R}: " + ", ".join(fails))
        return 1
    out(f"  {G}all green ✔{R}")
    return 0


if __name__ == "__main__":
    try:
        if "--selftest" in sys.argv:
            sys.exit(_selftest())
        main()
    except KeyboardInterrupt:
        out("\n" + G + "  Closed." + R)
        sys.exit(0)
