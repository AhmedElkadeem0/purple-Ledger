"""Start Suricata on every network card that reaches the portal.

The portal has two cards: 10.10.0.20 faces the corp network (the attacker and the
verifier), and 172.27.0.10 faces the lab target network, where the Red Team (ARTEX)
sits. Sniffing both means an attack is seen whether the Command Center replays it
from the corp side or ARTEX itself launches it live from the lab side.
"""
import fcntl
import os
import re
import socket
import struct
from pathlib import Path


def cards():
    """Every interface with a real IPv4 address (so, not loopback). Order is stable."""
    found = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for _, name in socket.if_nameindex():
            try:
                ip = socket.inet_ntoa(fcntl.ioctl(s, 0x8915, struct.pack("256s", name.encode()))[20:24])
            except OSError:
                continue
            if not ip.startswith("127."):
                found.append(name)
    if not found:
        raise SystemExit("no network card has a routable address")
    return found


text = Path("/etc/suricata/suricata.yaml").read_text()
# Log request headers, because the exercise ID is one. It only links records; no rule looks at it.
# Suricata's shorter "custom" list drops headers that it does not know.
text, n = re.subn(r"# dump-all-headers: none", "dump-all-headers: request", text)
if n != 1:
    raise SystemExit("suricata.yaml has changed, so the exercise header would be missing")
Path("/eve/suricata.yaml").write_text(text)
# Load the rules from a writable copy in /eve, so Blue can append a hardened rule and reload Suricata live during the evasion round.
Path("/eve/portal.rules").write_text(Path("/purple/sensor/portal.rules").read_text())
interfaces = [flag for name in cards() for flag in ("-i", name)]      # one -i per card; Suricata allows several
os.execvp("suricata", ["suricata", "-c", "/eve/suricata.yaml", "-S", "/eve/portal.rules", *interfaces, "-l", "/eve", "-k", "none",
                       "--set", "vars.port-groups.HTTP_PORTS=8480"])
