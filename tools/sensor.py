"""Start Suricata on the network card that holds the portal's address."""
import fcntl
import os
import re
import socket
import struct
from pathlib import Path

ADDRESS = "10.10.0.20"


def card():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for _, name in socket.if_nameindex():
            try:
                if socket.inet_ntoa(fcntl.ioctl(s, 0x8915, struct.pack("256s", name.encode()))[20:24]) == ADDRESS:
                    return name
            except OSError:
                pass
    raise SystemExit(f"no network card has {ADDRESS}")


text = Path("/etc/suricata/suricata.yaml").read_text()
# Log request headers, because the exercise ID is one. It only links records; no rule looks at it.
# Suricata's shorter "custom" list drops headers that it does not know.
text, n = re.subn(r"# dump-all-headers: none", "dump-all-headers: request", text)
if n != 1:
    raise SystemExit("suricata.yaml has changed, so the exercise header would be missing")
Path("/eve/suricata.yaml").write_text(text)
# Load the rules from a writable copy in /eve, so Blue can append a hardened rule and reload Suricata live during the evasion round.
Path("/eve/portal.rules").write_text(Path("/purple/sensor/portal.rules").read_text())
os.execvp("suricata", ["suricata", "-c", "/eve/suricata.yaml", "-S", "/eve/portal.rules", "-i", card(), "-l", "/eve", "-k", "none",
                       "--set", "vars.port-groups.HTTP_PORTS=8480"])
