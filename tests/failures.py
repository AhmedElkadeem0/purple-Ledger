#!/usr/bin/env python3
"""What happens when something goes wrong. Needs the running stack after `./purple.py run`.

It stops and restarts this stack's own Blue and GRC, and adds incidents from other addresses. Run ./purple.py reset before a demo.
"""
import copy
import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1]))
import contract  # noqa: E402
import purple as p  # noqa: E402

results, people, env = [], p.logins(), p.settings()


def check(name, ok, detail=""):
    results.append(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}", flush=True)


def status(*args):
    try:
        return 200, p.call(*args)
    except p.Refused as e:
        return e.status, e.answer


def attack(address):
    job = {"hosts": [p.PORTAL], "requests": [{"method": "GET", "target": "/api/catalog?search=x'UNION%20SELECT%201--", "headers": {}}]}
    subprocess.run(["docker", "run", "--rm", "-i", "--network", "purple-ledger_corp", "--ip", address, "--cap-drop", "ALL", "-v", f"{p.ROOT}/tools:/purple/tools:ro", "purple-ledger-tools", "python", "/purple/tools/replay.py"],
                   input=json.dumps(job), text=True, check=True, capture_output=True)


def incidents():
    return p.call(p.BLUE, "GET", "/api/v1/incidents", people[p.DEFENDER])


def in_grc(incident):
    return incident in p.call(p.GRC, "GET", "/api/v1/blue", people[p.ANALYST])


def quietly(*args, **more):
    return p.compose(*args, capture_output=True, **more).stdout


def messages():
    red, sent = env["GRC_RED_TOKEN"], p.call(p.GRC, "GET", "/api/v1/findings", people[p.ANALYST])[0]["finding"]
    count = lambda: len(p.call(p.GRC, "GET", "/api/v1/findings", people[p.ANALYST]))      # noqa: E731
    before = count()
    code, _ = status(p.GRC, "POST", "/api/v1/findings", red, sent)
    check("the same finding twice is stored once in GRC", code == 200 and count() == before)
    forged = copy.deepcopy(sent)
    forged["chain_steps"][0]["observation"] += " (changed later)"
    code, _ = status(p.GRC, "POST", "/api/v1/findings", red, forged)
    check("a finding changed after its review is refused", code in (409, 422) and count() == before, f"HTTP {code}")
    f = next(f for f in p.red_findings() if not p.retest(f)["confirmed"])
    fake, _ = contract.for_grc(f, sent["exercise_run_id"], p.red_classes(f), sent["verified_poc"]["verified_at"])
    code, _ = status(p.GRC, "POST", "/api/v1/findings", red, fake)
    check("the finding that failed the retest is refused by GRC too", code == 422 and count() == before, f"HTTP {code}")
    check("Blue's token cannot send a finding to GRC", status(p.GRC, "POST", "/api/v1/findings", env["GRC_BLUE_TOKEN"], sent)[0] == 403)
    check("no token, no entry", status(p.GRC, "POST", "/api/v1/findings", None, sent)[0] == 401 and status(p.BLUE, "POST", "/api/v1/findings", None, {})[0] == 401)
    guess = lambda base, user, word: status(base, "POST", "/api/v1/login", None, {"username": user, "password": word})[0]      # noqa: E731
    check("a wrong password opens neither screen", (guess(p.BLUE, "ahmed.defender", "wrong"), guess(p.GRC, "omar.officer", "wrong")) == (401, 401))
    check("the right ones open them", all(guess(p.screen(n), p.username(n), word) == 200 for n, word in p.passwords().items()))
    check("guessing is stopped after five tries", [guess(b, "nobody", "wrong") for b in (p.BLUE, p.GRC) for _ in range(6)] == ([401] * 5 + [429]) * 2)
    check("Blue refuses a malformed finding", status(p.BLUE, "POST", "/api/v1/findings", env["BLUE_INGEST_TOKEN"], {"finding_id": "x"})[0] == 422)
    kept = p.call(p.BLUE, "GET", "/api/v1/findings", people[p.DEFENDER])[0]["finding"]
    code, answer = status(p.BLUE, "POST", "/api/v1/findings", env["BLUE_INGEST_TOKEN"], kept)
    check("the same finding twice is stored once in Blue", code == 200 and not answer["new"])
    log = json.dumps({"timestamp": "yesterday", "event_type": "alert"})
    code, answer = status(p.BLUE, "POST", "/api/v1/events", env["BLUE_INGEST_TOKEN"], {"batch_id": "broken-1", "logs": [{"source": "suricata", "raw": log}]})
    check("Blue names a broken log line and goes on", code == 200 and len(answer["rejected"]) == 1)
    record = {"ref": f"evidence:four-eyes-{int(time.time())}", "kind": "observation", "outcome": "confirmed", "observed_at": sent["verified_poc"]["verified_at"], "exercise_run_id": sent["exercise_run_id"],
              "target_asset": "merchant-portal", "note": "Only to test who may confirm it."}
    p.call(p.GRC, "POST", "/api/v1/evidence", people[p.ANALYST], record)
    code, _ = status(p.GRC, "PUT", f"/api/v1/evidence/{record['ref']}/decision", people[p.ANALYST], {"decided": "confirmed", "reason": "I trust myself"})
    check("an analyst cannot confirm their own evidence", code == 403)


def outages():
    # GRC is down: Blue must go on, and its report must arrive later.
    known = {i["incident_id"] for i in incidents()}
    quietly("stop", "-t", "2", "grc")
    attack("10.10.0.97")
    new = p.until(lambda: next((i for i in incidents() if i["incident_id"] not in known and i["actor"] == "10.10.0.97"), None), "no incident while GRC was down", 30)
    check("Blue detects an attack while GRC is down", bool(new))
    saved = quietly("exec", "-T", "blue", "cat", "out/outbox.jsonl")
    check("Blue keeps the report that it could not deliver", new["incident_id"] in saved)
    quietly("start", "--wait", "grc")
    quietly("exec", "-T", "grc", "sh", "-c", "cat > /tmp/outbox && python -m grc.blue /tmp/outbox http://127.0.0.1:8419", input=saved)
    check("the report reaches GRC afterwards", in_grc(new["incident_id"]))
    # Blue is down: the sensor's alert must wait.
    quietly("stop", "-t", "2", "blue")
    attack("10.10.0.96")
    quietly("start", "--wait", "blue")
    late = p.until(lambda: next((i for i in incidents() if i["actor"] == "10.10.0.96"), None), "the alert was lost", 30)
    check("an attack while Blue is down is reported when it returns", in_grc(late["incident_id"]))
    check("Blue still has the patch and its audit log is intact after the restart", any(f["active"] for f in p.call(p.BLUE, "GET", "/api/v1/findings", people[p.DEFENDER])) and p.call(p.BLUE, "GET", "/health")["audit_intact"])


if __name__ == "__main__":
    messages()
    outages()
    print(f"{sum(results)} of {len(results)} passed")
    sys.exit(not all(results))
