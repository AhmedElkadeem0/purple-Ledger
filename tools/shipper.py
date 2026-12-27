"""Send Suricata's alerts to Blue. An alert gets the exercise ID that its own request carried (API-02), in the form Blue reads.

Every alert has a fixed batch ID, so sending it twice does no harm. While Blue is down, alerts wait in Suricata's file.
"""
import hashlib
import json
import os
import re
import time

import httpx

EVE, WAIT = "/eve/eve.json", 5      # seconds to wait for the record of the request an alert belongs to
UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I)

# The portal is one host on two networks: 10.10.0.20 faces the corp side (the replay)
# and 172.27.0.10 the lab side (where Red/ARTEX attacks live). Blue knows the asset by its
# published address, so a destination on the other card is mapped back to it here: two NICs,
# one asset. Set PORTAL_ALIASES as "from=to,from=to".
ALIASES = dict(pair.split("=", 1) for pair in os.getenv("PORTAL_ALIASES", "172.27.0.10=10.10.0.20").split(",") if "=" in pair)


def canonical(raw):
    """Rewrite an alert's destination from an alias card to the asset's known address."""
    try:
        e = json.loads(raw)
    except ValueError:
        return raw
    if e.get("dest_ip") in ALIASES:
        e["dest_ip"] = ALIASES[e["dest_ip"]]
        return json.dumps(e)
    return raw


def tag(http):
    """The exercise header of a request, if it is a real ID."""
    value = next((h.get("value", "") for h in (http or {}).get("request_headers", []) if h.get("name", "").lower() == "x-exercise-run-id"), "")
    return value.lower() if UUID.fullmatch(value) else None


def line_for(raw, run):
    return f"{raw} X-Exercise-Run-ID={run}" if run else raw


def follow(path):
    while not os.path.exists(path):
        yield None
    with open(path) as f:
        part = ""
        while True:
            part += f.readline()
            if part.endswith("\n"):
                yield part.rstrip("\n")
                part = ""
            else:
                yield None


def main():
    blue = httpx.Client(base_url=os.environ["BLUE_URL"], headers={"Authorization": f"Bearer {os.environ['BLUE_INGEST_TOKEN']}"}, timeout=30)
    tags, waiting = {}, []
    for raw in follow(EVE):
        if raw:
            try:
                e = json.loads(raw)
            except ValueError:
                print("skipped a line that is not JSON")
                continue
            key = e.get("flow_id"), e.get("tx_id")
            if e.get("event_type") == "http":
                tags[key] = tag(e.get("http"))
            elif e.get("event_type") == "alert":
                waiting.append((key, raw, tag(e.get("http")), time.time()))
        for item in list(waiting):
            key, line, run, since = item
            if not run and key not in tags and time.time() - since < WAIT:
                continue
            log = line_for(canonical(line), run or tags.get(key))
            while True:
                try:
                    r = blue.post("/api/v1/events", json={"batch_id": hashlib.sha256(line.encode()).hexdigest(), "logs": [{"source": "suricata", "raw": log}]})
                    r.raise_for_status()
                    print("sent", json.loads(line)["alert"]["signature"], "run", run or tags.get(key), r.json()["incidents"], r.json()["rejected"])
                    break
                except httpx.HTTPError as error:
                    print("Blue did not take the alert, trying again:", type(error).__name__)
                    time.sleep(2)
            waiting.remove(item)
        if raw is None:
            time.sleep(.3)


if __name__ == "__main__":
    main()
