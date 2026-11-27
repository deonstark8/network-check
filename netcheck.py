#!/usr/bin/env python3
"""
netcheck.py - internet speed test + network inspector.

Measures download, upload, idle latency, jitter and latency under load
(bufferbloat) against Cloudflare's speed-test servers, and reports details
about the network you're attached to: local IP, interface, MAC, gateway,
gateway ping/loss, DNS servers, Wi-Fi name/signal/channel/rate, public IP,
ISP, ASN, location, IPv6 availability and DNS lookup time.

Standard library only. Works on macOS, Linux and Windows (Python 3.8+).

Usage:
    python3 netcheck.py               # full test (~30 s)
    python3 netcheck.py --quick       # shorter test
    python3 netcheck.py --no-speed    # network info only
    python3 netcheck.py --json        # machine-readable output
    python3 netcheck.py --log runs.csv  # append each result to a CSV history
"""

import argparse, csv, http.client, json, os, platform, re, socket, statistics
import subprocess, sys, threading, time, urllib.parse, uuid
from datetime import datetime

DEFAULT_BASE = "https://speed.cloudflare.com"
CHUNK = 64 * 1024
HDRS = {"User-Agent": "netcheck/1.0 (python)"}
OS = platform.system()  # 'Darwin', 'Linux', 'Windows'


# ---------------------------------------------------------------- helpers
def run(cmd, timeout=8):
    """Run a command, return stdout text ('' on any failure)."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           errors="replace")
        return r.stdout or ""
    except Exception:
        return ""


def grab(pattern, text, flags=re.I | re.M):
    m = re.search(pattern, text, flags)
    return m.group(1).strip() if m else None


class Server:
    def __init__(self, base):
        u = urllib.parse.urlparse(base)
        self.https = u.scheme == "https"
        self.host = u.hostname
        self.port = u.port or (443 if self.https else 80)

    def conn(self, timeout=15):
        cls = http.client.HTTPSConnection if self.https else http.client.HTTPConnection
        return cls(self.host, self.port, timeout=timeout)


def server_time_ms(resp):
    """Cloudflare reports its own processing time; subtract it from RTT."""
    st = resp.getheader("Server-Timing") or ""
    m = re.search(r"dur=([\d.]+)", st)
    return float(m.group(1)) if m else 0.0


# ---------------------------------------------------------------- local network
def local_ip():
    for fam, target in ((socket.AF_INET, ("1.1.1.1", 80)),
                        (socket.AF_INET6, ("2606:4700:4700::1111", 80))):
        try:
            s = socket.socket(fam, socket.SOCK_DGRAM)
            s.connect(target)
            ip = s.getsockname()[0]
            s.close()
            if fam == socket.AF_INET:
                return ip
        except OSError:
            pass
    return None


def gateway_and_iface():
    gw = iface = None
    if OS == "Darwin":
        out = run(["route", "-n", "get", "default"])
        gw, iface = grab(r"gateway:\s*(\S+)", out), grab(r"interface:\s*(\S+)", out)
    elif OS == "Linux":
        out = run(["ip", "route", "show", "default"])
        gw, iface = grab(r"via\s+(\S+)", out), grab(r"dev\s+(\S+)", out)
        if not gw:  # fallback: /proc/net/route
            try:
                for line in open("/proc/net/route").read().splitlines()[1:]:
                    f = line.split()
                    if f[1] == "00000000":
                        iface = f[0]
                        gw = socket.inet_ntoa(bytes.fromhex(f[2])[::-1])
                        break
            except Exception:
                pass
    elif OS == "Windows":
        out = run(["route", "print", "-4", "0.0.0.0"])
        gw = grab(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\S+)", out)
    return gw, iface


def mac_address(iface):
    if OS == "Linux" and iface:
        try:
            return open(f"/sys/class/net/{iface}/address").read().strip()
        except Exception:
            pass
    if OS == "Darwin" and iface:
        m = grab(r"ether\s+([0-9a-f:]{17})", run(["ifconfig", iface]))
        if m:
            return m
    n = uuid.getnode()
    return ":".join(f"{(n >> s) & 0xff:02x}" for s in range(40, -1, -8))


def link_speed(iface):
    if OS == "Linux" and iface:
        try:
            v = int(open(f"/sys/class/net/{iface}/speed").read())
            return f"{v} Mbps" if v > 0 else None
        except Exception:
            return None
    if OS == "Darwin" and iface:
        return grab(r"media:\s*(.+)", run(["ifconfig", iface]))
    return None


def dns_servers():
    servers = []
    if OS == "Windows":
        out = run(["ipconfig", "/all"])
        block = re.findall(r"DNS Servers[ .]*:\s*([\s\S]*?)(?:\n\s*\S[^\n]*\s:\s)", out)
        for b in block:
            servers += re.findall(r"(\d+\.\d+\.\d+\.\d+|[0-9a-f:]{6,})", b)
    else:
        if OS == "Darwin":
            servers = re.findall(r"nameserver\[\d+\]\s*:\s*(\S+)", run(["scutil", "--dns"]))
        if OS == "Linux":
            servers = re.findall(r"DNS Servers?:\s*([^\n]+)", run(["resolvectl", "dns"]) or "")
            servers = " ".join(servers).split()
        if not servers:
            try:
                servers = re.findall(r"^nameserver\s+(\S+)", open("/etc/resolv.conf").read(), re.M)
            except Exception:
                pass
    seen = []
    for s in servers:
        if s not in seen:
            seen.append(s)
    return seen[:6]


def wifi_info(iface):
    """Best effort: SSID, BSSID, signal, noise, channel, PHY rate, security."""
    w = {}
    if OS == "Darwin":
        out = run(["system_profiler", "SPAirPortDataType"], timeout=20)
        cur = out.split("Current Network Information:")
        if len(cur) > 1:
            blk = cur[1].split("Other Local Wi-Fi Networks:")[0]
            w["ssid"] = grab(r"^\s*(.+?):\s*$", blk)
            w["phy_mode"] = grab(r"PHY Mode:\s*(.+)", blk)
            w["channel"] = grab(r"Channel:\s*(.+)", blk)
            w["security"] = grab(r"Security:\s*(.+)", blk)
            sn = grab(r"Signal / Noise:\s*(.+)", blk)
            if sn:
                m = re.findall(r"(-?\d+)\s*dBm", sn)
                if m:
                    w["signal_dbm"] = int(m[0])
                    if len(m) > 1:
                        w["noise_dbm"] = int(m[1])
            w["tx_rate"] = grab(r"Transmit Rate:\s*(.+)", blk)
        if not w.get("ssid") or "redacted" in (w.get("ssid") or "").lower():
            s = grab(r"Current Wi-Fi Network:\s*(.+)",
                     run(["networksetup", "-getairportnetwork", iface or "en0"]))
            if s:
                w["ssid"] = s
    elif OS == "Linux":
        out = run(["nmcli", "-t", "-f", "ACTIVE,SSID,BSSID,SIGNAL,CHAN,FREQ,RATE,SECURITY",
                   "dev", "wifi"])
        for line in out.splitlines():
            if line.startswith("yes:"):
                f = re.split(r"(?<!\\):", line)
                f = [x.replace("\\:", ":") for x in f]
                if len(f) >= 8:
                    w.update(ssid=f[1], bssid=f[2], signal_pct=f[3], channel=f[4],
                             freq=f[5], tx_rate=f[6], security=f[7] or "open")
                break
        if not w and iface:
            out = run(["iw", "dev", iface, "link"])
            if "Connected to" in out:
                w["ssid"] = grab(r"SSID:\s*(.+)", out)
                w["bssid"] = grab(r"Connected to\s+(\S+)", out)
                w["freq"] = grab(r"freq:\s*(\S+)", out)
                sig = grab(r"signal:\s*(-?\d+)", out)
                if sig:
                    w["signal_dbm"] = int(sig)
                w["tx_rate"] = grab(r"tx bitrate:\s*(.+)", out)
    elif OS == "Windows":
        out = run(["netsh", "wlan", "show", "interfaces"])
        if re.search(r"State\s*:\s*connected", out, re.I):
            w["ssid"] = grab(r"^\s*SSID\s*:\s*(.+)", out)
            w["bssid"] = grab(r"BSSID\s*:\s*(.+)", out)
            w["signal_pct"] = grab(r"Signal\s*:\s*(\d+)", out)
            w["channel"] = grab(r"Channel\s*:\s*(.+)", out)
            w["phy_mode"] = grab(r"Radio type\s*:\s*(.+)", out)
            w["band"] = grab(r"Band\s*:\s*(.+)", out)
            w["tx_rate"] = grab(r"Transmit rate \(Mbps\)\s*:\s*(.+)", out)
            w["security"] = grab(r"Authentication\s*:\s*(.+)", out)
    return {k: v for k, v in w.items() if v not in (None, "")}


def ping_host(host, count=5):
    if not host:
        return None
    if OS == "Windows":
        out = run(["ping", "-n", str(count), "-w", "1000", host], timeout=count * 2 + 5)
        avg = grab(r"Average = (\d+)ms", out)
        loss = grab(r"\((\d+)% loss\)", out)
    else:
        out = run(["ping", "-c", str(count), "-i", "0.2", "-W", "1", host], timeout=count * 2 + 5)
        if not out:  # some systems reject -i 0.2 for non-root
            out = run(["ping", "-c", str(count), host], timeout=count * 2 + 5)
        avg = grab(r"= [\d.]+/([\d.]+)/", out)
        loss = grab(r"([\d.]+)% packet loss", out)
    if avg is None and loss is None:
        return None
    return {"avg_ms": float(avg) if avg else None, "loss_pct": float(loss) if loss else None}


def dns_lookup_ms(name="example.com"):
    try:
        t = time.perf_counter()
        socket.getaddrinfo(name, 443)
        return round((time.perf_counter() - t) * 1000, 1)
    except Exception:
        return None


def ipv6_works():
    try:
        s = socket.create_connection(("2606:4700:4700::1111", 443), timeout=3)
        s.close()
        return True
    except Exception:
        return False


def public_info(srv):
    try:
        c = srv.conn(10)
        c.request("GET", "/meta", headers=HDRS)
        r = c.getresponse()
        data = json.loads(r.read() or b"{}")
        c.close()
        return {
            "public_ip": data.get("clientIp"),
            "isp": data.get("asOrganization"),
            "asn": data.get("asn"),
            "city": data.get("city"),
            "region": data.get("region"),
            "country": data.get("country"),
            "server": data.get("colo"),
        }
    except Exception as e:
        return {"error": str(e)}


def network_info(srv):
    gw, iface = gateway_and_iface()
    info = {
        "hostname": socket.gethostname(),
        "os": f"{OS} {platform.release()}",
        "local_ip": local_ip(),
        "interface": iface,
        "mac": mac_address(iface),
        "link_speed": link_speed(iface),
        "gateway": gw,
        "gateway_ping": ping_host(gw),
        "dns_servers": dns_servers(),
        "dns_lookup_ms": dns_lookup_ms(),
        "ipv6": ipv6_works(),
        "wifi": wifi_info(iface),
    }
    info.update(public_info(srv))
    return info


# ---------------------------------------------------------------- speed test
def measure_latency(srv, n=20):
    c = srv.conn()
    c.request("GET", "/__down?bytes=0", headers=HDRS); c.getresponse().read()  # warm up
    samples = []
    for _ in range(n):
        t = time.perf_counter()
        c.request("GET", "/__down?bytes=0", headers=HDRS)
        r = c.getresponse(); r.read()
        samples.append(max(0.0, (time.perf_counter() - t) * 1000 - server_time_ms(r)))
    c.close()
    jitter = statistics.mean(abs(a - b) for a, b in zip(samples, samples[1:]))
    return {"min_ms": round(min(samples), 1), "median_ms": round(statistics.median(samples), 1),
            "jitter_ms": round(jitter, 1)}


class Load:
    """Run parallel download or upload streams for a fixed duration."""

    def __init__(self, srv, mode, streams, seconds):
        self.srv, self.mode, self.streams, self.seconds = srv, mode, streams, seconds
        self.bytes = 0
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.errors = []

    def _add(self, n):
        with self.lock:
            self.bytes += n

    def _down(self):
        size = 50_000_000
        while not self.stop.is_set():
            try:
                c = self.srv.conn()
                c.request("GET", f"/__down?bytes={size}", headers=HDRS)
                r = c.getresponse()
                while not self.stop.is_set():
                    b = r.read(CHUNK)
                    if not b:
                        break
                    self._add(len(b))
                c.close()
            except Exception as e:
                self.errors.append(str(e)); time.sleep(0.2)

    def _up(self):
        size = 25_000_000
        payload = os.urandom(CHUNK)
        while not self.stop.is_set():
            try:
                c = self.srv.conn()
                c.putrequest("POST", "/__up")
                c.putheader("Content-Type", "application/octet-stream")
                c.putheader("User-Agent", HDRS["User-Agent"])
                c.putheader("Content-Length", str(size))
                c.endheaders()
                sent = 0
                while sent < size and not self.stop.is_set():
                    piece = payload[:min(CHUNK, size - sent)]
                    c.send(piece); sent += len(piece); self._add(len(piece))
                if sent >= size:
                    c.getresponse().read()
                c.close()
            except Exception as e:
                self.errors.append(str(e)); time.sleep(0.2)

    def run(self, on_tick=None, latency_conn=None):
        target = self._down if self.mode == "down" else self._up
        threads = [threading.Thread(target=target, daemon=True) for _ in range(self.streams)]
        for t in threads:
            t.start()
        warmup = min(2.0, self.seconds * 0.2)
        start = time.perf_counter()
        base_b = base_t = None
        loaded = []
        while (now := time.perf_counter()) - start < self.seconds:
            if base_t is None and now - start >= warmup:
                base_b, base_t = self.bytes, now
            if latency_conn is not None:  # latency under load
                try:
                    t = time.perf_counter()
                    latency_conn.request("GET", "/__down?bytes=0", headers=HDRS)
                    r = latency_conn.getresponse(); r.read()
                    loaded.append((time.perf_counter() - t) * 1000 - server_time_ms(r))
                except Exception:
                    latency_conn = None
            if on_tick and base_t and now > base_t:
                on_tick((self.bytes - base_b) * 8 / (now - base_t) / 1e6)
            time.sleep(0.25)
        end_b, end_t = self.bytes, time.perf_counter()
        self.stop.set()
        if base_t is None or end_t <= base_t or end_b == base_b:
            mbps = None
        else:
            mbps = round((end_b - base_b) * 8 / (end_t - base_t) / 1e6, 1)
        return mbps, loaded


def speed_test(srv, seconds, streams, quiet):
    def tick(label):
        return None if quiet else (lambda v: print(f"\r  {label:<9}{v:8.1f} Mbps ", end="", flush=True))

    res = {}
    if not quiet: print("  Latency…", end="", flush=True)
    res["latency"] = measure_latency(srv)
    if not quiet: print(f"\r  {'Latency':<9}{res['latency']['median_ms']:8.1f} ms")

    lc = srv.conn(); lc.request("GET", "/__down?bytes=0", headers=HDRS); lc.getresponse().read()
    dl, loaded_d = Load(srv, "down", streams, seconds).run(tick("Download"), lc)
    lc.close()
    if not quiet: print(f"\r  {'Download':<9}{(dl or 0):8.1f} Mbps ")

    lc = srv.conn(); lc.request("GET", "/__down?bytes=0", headers=HDRS); lc.getresponse().read()
    ul, loaded_u = Load(srv, "up", streams, seconds).run(tick("Upload"), lc)
    lc.close()
    if not quiet: print(f"\r  {'Upload':<9}{(ul or 0):8.1f} Mbps ")

    res["download_mbps"], res["upload_mbps"] = dl, ul
    idle = res["latency"]["median_ms"]
    for key, vals in (("download", loaded_d), ("upload", loaded_u)):
        if vals:
            med = statistics.median(vals)
            res[f"loaded_latency_{key}_ms"] = round(med, 1)
    worst = max([v for k, v in res.items() if k.startswith("loaded_latency")] or [idle])
    added = worst - idle
    res["bufferbloat_grade"] = ("A+" if added < 5 else "A" if added < 30 else "B" if added < 60
                                else "C" if added < 200 else "D" if added < 400 else "F")
    return res


# ---------------------------------------------------------------- output
def verdict(dl, ul, lat):
    if dl is None:
        return "Speed test failed - check the connection."
    uses = []
    if dl >= 25 and lat < 100: uses.append("4K streaming")
    if dl >= 10 and ul >= 3 and lat < 150: uses.append("HD video calls")
    if lat < 50: uses.append("online gaming")
    if ul >= 20: uses.append("big uploads/backups")
    return "Good for: " + (", ".join(uses) if uses else "web browsing and email")


def report(info, speed):
    def row(k, v):
        if v not in (None, "", [], {}):
            print(f"  {k:<16}{v}")

    print("\nYOUR CONNECTION")
    row("Public IP", info.get("public_ip"))
    row("ISP", f"{info.get('isp')} (AS{info.get('asn')})" if info.get("isp") else None)
    loc = ", ".join(x for x in (info.get("city"), info.get("region"), info.get("country")) if x)
    row("Location", loc)
    row("Test server", info.get("server"))
    row("IPv6", "yes" if info.get("ipv6") else "no")

    print("\nLOCAL NETWORK")
    row("Device", f"{info['hostname']} ({info['os']})")
    row("Local IP", info.get("local_ip"))
    row("Interface", info.get("interface"))
    row("MAC", info.get("mac"))
    row("Link speed", info.get("link_speed"))
    row("Gateway", info.get("gateway"))
    gp = info.get("gateway_ping")
    if gp:
        row("Gateway ping", f"{gp['avg_ms']} ms, {gp['loss_pct']:.0f}% loss"
            if gp.get("avg_ms") is not None else f"{gp.get('loss_pct')}% loss")
    row("DNS servers", ", ".join(info.get("dns_servers") or []))
    row("DNS lookup", f"{info['dns_lookup_ms']} ms" if info.get("dns_lookup_ms") else None)

    w = info.get("wifi") or {}
    if w:
        print("\nWI-FI")
        row("Network", w.get("ssid"))
        row("Access point", w.get("bssid"))
        if "signal_dbm" in w:
            s = w["signal_dbm"]
            q = "excellent" if s >= -55 else "good" if s >= -67 else "fair" if s >= -75 else "weak"
            snr = f", SNR {s - w['noise_dbm']} dB" if "noise_dbm" in w else ""
            row("Signal", f"{s} dBm ({q}{snr})")
        elif "signal_pct" in w:
            row("Signal", f"{w['signal_pct']}%")
        row("Channel", w.get("channel"))
        row("Frequency", w.get("freq"))
        row("Band", w.get("band"))
        row("Standard", w.get("phy_mode"))
        row("Link rate", w.get("tx_rate"))
        row("Security", w.get("security"))
    elif info.get("interface"):
        print("\n  (Wired connection, or Wi-Fi details unavailable)")

    if speed:
        lat = speed["latency"]
        print("\nSPEED")
        row("Download", f"{speed['download_mbps']} Mbps")
        row("Upload", f"{speed['upload_mbps']} Mbps")
        row("Latency", f"{lat['median_ms']} ms (min {lat['min_ms']}, jitter {lat['jitter_ms']})")
        lo = [f"{k.split('_')[2]} {v} ms" for k, v in speed.items() if k.startswith("loaded_latency")]
        row("Under load", ", ".join(lo))
        row("Bufferbloat", speed["bufferbloat_grade"])
        print(f"\n  {verdict(speed['download_mbps'], speed['upload_mbps'], lat['median_ms'])}")
    print()


def log_csv(path, info, speed):
    w = info.get("wifi") or {}
    row = {
        "time": datetime.now().isoformat(timespec="seconds"),
        "download_mbps": speed.get("download_mbps") if speed else "",
        "upload_mbps": speed.get("upload_mbps") if speed else "",
        "latency_ms": speed["latency"]["median_ms"] if speed else "",
        "jitter_ms": speed["latency"]["jitter_ms"] if speed else "",
        "bufferbloat": speed.get("bufferbloat_grade") if speed else "",
        "ssid": w.get("ssid", ""), "signal": w.get("signal_dbm", w.get("signal_pct", "")),
        "local_ip": info.get("local_ip"), "public_ip": info.get("public_ip"),
        "isp": info.get("isp"), "server": info.get("server"),
    }
    new = not os.path.exists(path)
    with open(path, "a", newline="") as f:
        wr = csv.DictWriter(f, fieldnames=list(row))
        if new:
            wr.writeheader()
        wr.writerow(row)


def main():
    ap = argparse.ArgumentParser(description="Internet speed test + network inspector")
    ap.add_argument("--quick", action="store_true", help="5 s per direction instead of 10")
    ap.add_argument("--no-speed", action="store_true", help="only show network info")
    ap.add_argument("--streams", type=int, default=4, help="parallel connections (default 4)")
    ap.add_argument("--json", action="store_true", help="print JSON instead of a report")
    ap.add_argument("--log", metavar="CSV", help="append results to a CSV file")
    ap.add_argument("--server", default=DEFAULT_BASE, help=argparse.SUPPRESS)
    a = ap.parse_args()

    srv = Server(a.server)
    if not a.json:
        print("Gathering network info…")
    info = network_info(srv)
    speed = None
    if not a.no_speed:
        if not a.json:
            print("Running speed test…")
        try:
            speed = speed_test(srv, 5 if a.quick else 10, a.streams, a.json)
        except Exception as e:
            print(f"Speed test failed: {e}", file=sys.stderr)
    if a.json:
        print(json.dumps({"network": info, "speed": speed}, indent=2))
    else:
        report(info, speed)
    if a.log:
        log_csv(a.log, info, speed)
        if not a.json:
            print(f"Saved to {a.log}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nCancelled.")
