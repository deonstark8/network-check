# Network Check

A phone-friendly internet speed test that also shows details about the network you're on.

**Run it:** https://deonstark8.github.io/network-check/

- Download and upload speed, latency, jitter, latency under load and a bufferbloat grade
- Public IP, ISP, approximate location, Cloudflare test server and IPv6 support
- VPN check: detects VPNs, iCloud Private Relay, Cloudflare WARP and WebRTC leaks where possible
- Test history saved on your device

Tests run against Cloudflare's speed-test servers (speed.cloudflare.com).

`netcheck.py` is a command-line version for Mac, Windows or Linux. It also reports Wi-Fi name, signal, channel, router, local IP and DNS servers:

```
python3 netcheck.py            # full test
python3 netcheck.py --quick    # shorter test
python3 netcheck.py --log history.csv
```
