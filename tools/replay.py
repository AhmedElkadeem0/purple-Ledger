"""Send recorded requests exactly as given and report what came back. Reads JSON on stdin, writes JSON on stdout.

It contacts only the lab names and addresses below. With "live", each answer is also reported on a line of its own as soon as it arrives.
"""
import hashlib
import http.client
import json
import sys
import time
from datetime import datetime, timezone

LAB = {"store-vulnerable:8000", "store-control:8000", "10.10.0.20:8480", "172.27.0.10:8480"}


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
    out = {}
    for host in job["hosts"]:
        for n, x in enumerate(job["requests"]):
            answer = send(host, x)
            out.setdefault(host, []).append(answer)
            if job.get("live"):
                print(json.dumps({"host": host, "n": n, "at": answer["at"], "status": answer["status"], "blocked": bool(answer["blocked_by"])}), flush=True)
                time.sleep(min(float(job.get("pace", 0)), 2))
    json.dump(out, sys.stdout)
