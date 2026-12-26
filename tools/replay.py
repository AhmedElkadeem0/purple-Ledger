"""Send recorded requests exactly as given and report what came back. Reads JSON on stdin, writes JSON on stdout.

It contacts only the lab names and addresses below.
"""
import hashlib
import http.client
import json
import sys
from datetime import datetime, timezone

LAB = {"store-vulnerable:8000", "store-control:8000", "10.10.0.20:8480"}


def send(host, x):
    if host not in LAB:
        raise SystemExit(f"{host} is not a lab target")
    c = http.client.HTTPConnection(host, timeout=10)
    c.request(x["method"], x["target"], body=x.get("body"), headers=x.get("headers") or {})
    r = c.getresponse()
    body = r.read(1_000_000)
    at = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    return {"at": at, "status": r.status, "sha256": hashlib.sha256(body).hexdigest(), "blocked_by": r.getheader("X-Blue-WAF"), "body": body.decode("utf-8", "replace")}


if __name__ == "__main__":
    job = json.load(sys.stdin)
    json.dump({host: [send(host, x) for x in job["requests"]] for host in job["hosts"]}, sys.stdout)
