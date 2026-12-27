#!/usr/bin/env python3
"""Red, Blue and GRC as one exercise.

  ./purple.py setup            make .env with new tokens and passwords
  ./purple.py up               build and start everything
  ./purple.py run              the whole exercise. It waits wherever a person has to decide on a screen
  ./purple.py run --rehearse   the same, with the decisions made by a script, to try it out
  ./purple.py logins           addresses, usernames and passwords of the screens. They stay the same
  ./purple.py console          the Command Center, http://127.0.0.1:8400
  ./purple.py new [--rehearse] reset, up and run in one go
  ./purple.py report           write out/report.html from what the three systems recorded
  ./purple.py reset            delete this stack's own data and start afresh
"""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import contract

ROOT = Path(__file__).resolve().parent
ENV, OUT = ROOT / ".env", ROOT / "out"
RED = Path(os.getenv("RED_REPO", ROOT.parent / "artex-capstone"))
BLUE, GRC = "http://127.0.0.1:8421", "http://127.0.0.1:8429"
PORTAL, STORE, CONTROL = "10.10.0.20:8480", "store-vulnerable:8000", "store-control:8000"
# In the live-Red round the attack comes from ARTEX's own machine, on the lab network,
# to the portal's address on that same network (the sensor watches both of the portal's cards).
RED_CONTAINER = os.getenv("RED_CONTAINER", "artex-capstone-artex-1")
RED_PORTAL = os.getenv("RED_PORTAL", "172.27.0.10:8480")
ANALYST, OFFICER, DEFENDER = "Mohamed Analyst", "Omar Officer", "Ahmed Defender"      # whose turn the exercise names
DEFENDERS = (DEFENDER, "Amnah Defender")      # Blue analysts
OFFICE = {ANALYST: "analyst", "Jana Analyst": "analyst", OFFICER: "ciso"}      # GRC logins with their roles
RISK = {"asset_id": "merchant-portal", "scenario": "An anonymous visitor reads hidden records through the catalogue search of the portal.", "consequence": "Unpublished products and prices leak, and the database behind the portal is exposed.",
        "owner": "Head of Merchant Services", "stride": ["information_disclosure", "tampering"], "cwes": ["CWE-89"], "controls": [], "contained_by": ["block_ip"], "tried": 4, "succeeds": 3,
        "impact": {"confidentiality": 4, "integrity": 3, "availability": 2, "legal": 3}, "version": 0, "reason": "The portal is reachable from outside and has a search field."}


LEVELS = ("very low", "low", "moderate", "high", "very high")


class Refused(Exception):
    def __init__(self, status, answer):
        super().__init__(f"HTTP {status}: {answer}")
        self.status, self.answer = status, answer


def say(text=""):
    print(text, flush=True)


def write_state(state):
    new = OUT / "state.tmp"
    new.write_text(json.dumps(state))
    new.replace(OUT / "state.json")


def words(scores):
    """The residual risk as people read it."""
    return LEVELS[scores["residual"][0] - 1]


def settings(path=ENV):
    return dict(line.split("=", 1) for line in path.read_text().splitlines() if "=" in line and not line.startswith("#"))


def compose(*args, **more):
    return subprocess.run(["docker", "compose", *args], cwd=ROOT, check=True, text=True, **more)


def call(base, method, path, token=None, data=None):
    headers = {"Content-Type": "application/json"} | ({"Authorization": f"Bearer {token}"} if token else {})
    q = urllib.request.Request(base + path, None if data is None else json.dumps(data).encode(), headers, method=method)
    try:
        with urllib.request.urlopen(q, timeout=60) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        raise Refused(e.code, e.read().decode()[:600]) from None


def until(check, what, seconds=60):
    end = time.time() + seconds
    while time.time() < end:
        if found := check():
            return found
        time.sleep(1)
    raise SystemExit(f"Gave up after {seconds} s: {what}")


# ---- starting ---------------------------------------------------------------

def passwords():
    """{person: password} for the two screens. Made once and kept, so that a new exercise does not change them."""
    file = OUT / "passwords.json"
    known = json.loads(file.read_text()) if file.exists() else {}
    new = lambda: "-".join("".join(secrets.choice("abcdefghjkmnpqrstuvwxyz23456789") for _ in range(4)) for _ in range(3))      # noqa: E731
    people = {name: known.get(name) or new() for name in (*DEFENDERS, *OFFICE)}
    if people != known:
        with open(os.open(file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(people, f, indent=1)
    return people


def username(name):
    return name.lower().replace(" ", ".")


def screen(name):
    return BLUE if name in DEFENDERS else GRC


def right(password, record):
    salt, _, known = record.partition(".")
    return hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), dklen=32, n=2 ** 14, r=8, p=5).hex() == known


def blue_people():
    """Write Blue's analysts into .env in the form Blue reads: a hash of each password, and the fingerprint of the token this program uses."""
    have, lines = settings(), {}
    for n, name in enumerate(DEFENDERS, 1):
        who, _, record = have.get(f"BLUE_LOGIN_{n}", "").rpartition(":")
        if who != name or not right(passwords()[name], record):
            salt = secrets.token_bytes(16)
            record = f"{salt.hex()}.{hashlib.scrypt(passwords()[name].encode(), salt=salt, dklen=32, n=2 ** 14, r=8, p=5).hex()}"
        lines[f"BLUE_LOGIN_{n}"] = f"{name}:{record}"
    tokens = logins()
    token = tokens.setdefault(DEFENDER, secrets.token_urlsafe(32))
    lines["BLUE_ANALYST_1"] = f"{DEFENDER}:{hashlib.sha256(token.encode()).hexdigest()}"
    if any(have.get(k) != v for k, v in lines.items()):
        keep_logins(tokens)
        kept = [x for x in ENV.read_text().splitlines() if x.partition("=")[0] not in lines]
        with open(os.open(ENV, os.O_WRONLY | os.O_TRUNC, 0o600), "w") as f:
            f.write("\n".join([*kept, *(f"{k}={v}" for k, v in lines.items())]) + "\n")


def setup():
    OUT.mkdir(exist_ok=True)
    if made := not ENV.exists():
        new = lambda: secrets.token_urlsafe(32)      # noqa: E731
        with open(os.open(ENV, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
            f.write(f"GRC_RED_TOKEN={new()}\nGRC_BLUE_TOKEN={new()}\nBLUE_INGEST_TOKEN={new()}\nBLUE_REPO={ROOT.parent / 'blue-soc-411'}\nGRC_REPO={ROOT.parent / 'grc-419'}\n")
    blue_people()
    say("Made .env with new tokens and passwords." if made else ".env exists already.")


def logins():
    """{person: token}, with which this program calls Blue and GRC. People use a password."""
    file = OUT / "logins.json"
    return json.loads(file.read_text()) if file.exists() else {}


def keep_logins(people):
    with open(os.open(OUT / "logins.json", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump(people, f)


def up():
    setup()
    compose("up", "-d", "--build", "--wait", "grc", "blue")
    compose("up", "-d")
    people = logins()
    for name, role in OFFICE.items():
        try:
            if name in people and call(GRC, "GET", "/api/v1/me", people[name]):
                continue
        except Refused:
            pass
        out = compose("exec", "-T", "grc", "python", "-m", "grc.people", "add", name, role, capture_output=True).stdout
        people[name] = next(w for w in out.split() if re.fullmatch(r"[\w-]{43}", w))
        compose("exec", "-T", "grc", "python", "-m", "grc.people", "password", name, input=passwords()[name] + "\n", capture_output=True)
    keep_logins(people)
    compose("exec", "-T", "attacker", "python", "-c", f"import time,http.client as h\nfor _ in range(40):\n try:\n  c=h.HTTPConnection('{PORTAL}',timeout=2);c.request('GET','/health');assert c.getresponse().status==200;break\n except Exception: time.sleep(1)\nelse: raise SystemExit('the portal does not answer')")
    until(lambda: "Engine started" in compose("logs", "sensor", capture_output=True).stdout, "Suricata did not start")
    say(f"Ready. Blue: {BLUE}   GRC: {GRC}   Passwords: ./purple.py logins")


def reset():
    setup()      # compose needs every setting, also to stop
    compose("--profile", "*", "down", "-v")
    for name in ("run.json", "report.html", "state.json"):
        (OUT / name).unlink(missing_ok=True)
    keep_logins({k: v for k, v in logins().items() if k == DEFENDER})


# ---- Red --------------------------------------------------------------------

def red_findings():
    """Read Red's verified findings from its database, as Red's own exporter does. Reads only."""
    sql = """SELECT COALESCE(json_agg(t ORDER BY t.id),'[]') FROM (SELECT f.id,f.task_id,f.vulnclass,f.name,f.severity,f.summary,f.evidence,f.verification_status,
      (SELECT json_agg(json_build_object('role',b.role,'note',b.note,'position',b.position,'snapshot_id',b.snapshot_id,'method',s.method,'url',s.url,'status',s.status,
       'captured_at',s.captured_at,'req_hash',s.req_hash,'resp_hash',s.resp_hash)) FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=f.id) AS exchanges
      FROM findings f WHERE f.verification_status='verified') t"""
    out = subprocess.run(["docker", "exec", os.getenv("RED_DATABASE", "artex-capstone-postgres-1"), "sh", "-c", 'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At -c "$1"', "-", sql], check=True, capture_output=True, text=True).stdout
    return [f for f in json.loads(out) if f["exchanges"]]


def red_classes(f):
    """Red's own classification code."""
    spec = importlib.util.spec_from_file_location("red_exporter", RED / "capstone/exporter.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["red_exporter"] = module
    spec.loader.exec_module(module)
    tax = dict(module.classify_finding(f))
    tax["cvss_vector"] = tax.get("cvss_vector") or tax["cvss_high" if f["severity"] in ("critical", "high") else "cvss_default"]
    return tax


def red_reads_assets(run):
    """Red's own GRC client fetches the assets and ranks them (API-01). Returns [(rank, tier, asset)]."""
    out = subprocess.run([sys.executable, "-m", "capstone.grc_client", "pull", "--grc-url", GRC, "--exercise-run-id", run], cwd=RED, check=True, capture_output=True, text=True, timeout=60,
                         env=os.environ | {"PYTHONDONTWRITEBYTECODE": "1"}).stdout
    return [(int(n), int(tier), asset) for n, tier, asset in re.findall(r"^(\d+)\. \[(\d)\] (\S+) \(", out, re.M)]


def replay(who, hosts, requests, seen=None, pace=0):
    """Send the requests from one of the lab machines. `seen(answer)` is called for each one the moment it is answered."""
    job = json.dumps({"hosts": hosts, "requests": requests, "live": bool(seen), "pace": pace})
    with subprocess.Popen(["docker", "compose", "exec", "-T", who, "python", "/purple/tools/replay.py"], cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as p:
        p.stdin.write(job)
        p.stdin.close()
        for line in p.stdout:
            answer = json.loads(line)
            if seen and "host" in answer:
                seen(answer)
    if p.returncode:
        raise SystemExit(f"The requests from {who} could not be sent.")
    return answer


def red_replay(requests, seen=None, pace=0):
    """Send the attack from the Red Team's own machine (ARTEX) to the portal on the lab network.

    Same requests, same exercise header as the recorded replay, but the packets now leave
    ARTEX's container, so Suricata sees the Red system itself as the source. The replay tool
    runs inside ARTEX from its source on disk, because that container has no /purple mount.
    """
    source = (ROOT / "tools" / "replay.py").read_text()
    job = json.dumps({"hosts": [RED_PORTAL], "requests": requests, "live": bool(seen), "pace": pace})
    with subprocess.Popen(["docker", "exec", "-i", RED_CONTAINER, "python3", "-I", "-c", source], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as p:
        p.stdin.write(job)
        p.stdin.close()
        answer = None
        for line in p.stdout:
            answer = json.loads(line)
            if seen and "host" in answer:
                seen(answer)
    if p.returncode:
        raise SystemExit("The attack from the Red Team's machine (ARTEX) could not be sent. Is its container running and on the lab network?")
    return answer


def retest(f, seen=None):
    """Repeat Red's proof independently, on the vulnerable store and on the secure build."""
    proof, normal = contract.with_role(f, "proof"), [x for x in contract.with_role(f, "baseline") if x["status"] == 200]
    requests = [contract.request(x, f["evidence"]) for x in proof + normal]
    replies = replay("verifier", [STORE, CONTROL], requests, seen and (lambda a: seen(requests[a["n"]], a)), .25 if seen else 0)
    n, bad, safe = len(proof), replies[STORE], replies[CONTROL]
    ok, why = contract.judge(proof, bad[:n], safe[:n], list(zip(bad[n:], safe[n:])))
    return {"confirmed": ok, "reason": why, "at": max(r["at"] for r in bad), "vulnerable": bad[:n], "control": safe[:n], "baseline": (normal[0], bad[n]) if normal else None}


# ---- the exercise -----------------------------------------------------------

class Exercise:
    def __init__(self, rehearse, red_live=False):
        self.rehearse, self.red_live, self.people = rehearse, red_live, logins()
        self.run, self.notes = settings(RED / ".env")["ARTEX_EXERCISE_RUN_ID"].strip().lower(), []
        self.red_token = settings()["GRC_RED_TOKEN"]
        self.evasion = None
        self.state = {"status": "running", "pid": os.getpid(), "rehearsal": rehearse, "red_live": red_live, "exercise_run_id": self.run, "started_at": contract.z(datetime.now(timezone.utc)), "step": 0, "waiting": None, "risk": [], "findings": [], "facts": {}, "timeline": self.notes, "events": []}

    def show(self, **more):
        """Keep the state for the Command Center. Written in one move, so that nobody reads half a file."""
        self.state |= more
        write_state(self.state)

    def step(self, n, what):
        say(f"\n{n}. {what}")
        self.show(step=n)

    def fact(self, **facts):
        self.show(facts=self.state["facts"] | facts)

    def risk(self, scores):
        """The risk now, at the step the exercise has reached."""
        self.event("GRC", f"The risk on merchant-portal is {words(scores)}", kind="risk", level=scores["residual"][0])
        self.show(risk=[*self.state["risk"], {"step": self.state["step"], "level": scores["residual"][0], "n": len(self.state["events"])}])

    def event(self, who, what, to=None, kind="note", at=None, **more):
        """One thing that really happened, for the live map. `to` is the system that received it."""
        self.state["events"].append({"at": at or contract.z(datetime.now(timezone.utc)), "step": self.state["step"], "who": who, "to": to, "kind": kind, "what": what[:400], **more})
        self.show()

    def request(self, who, to):
        """Report one request of a replay the moment it is answered."""
        def seen(x, answer):
            path = urllib.parse.unquote_plus(x["target"])
            self.event(who, f"{x['method']} {path[:160]}", to=to, kind="request", at=answer["at"], status=answer["status"], blocked=answer["blocked"], control=answer["host"] == CONTROL)
        return seen

    def note(self, who, what, to=None, kind="note", **more):
        """One line of the record, which is also an event."""
        self.notes.append({"at": contract.z(datetime.now(timezone.utc)), "who": who, "what": what, "step": self.state["step"], **more})
        self.event(who, what, to, kind, **({"confirmed": more["confirmed"]} if "confirmed" in more else {}))
        say(f"  [{who}] {what}")

    def grc(self, method, path, data=None, who=ANALYST):
        return call(GRC, method, path, self.people[who], data)

    def blue(self, method, path, data=None):
        return call(BLUE, method, path, self.people[DEFENDER], data)

    def person(self, who, what, act, done, page, by=None):
        """A decision that belongs to a person. In a rehearsal a script makes it; otherwise wait for the screen. A colleague with the same role may decide too, so `by()` reads the name from the system."""
        if self.rehearse:
            act()
        else:
            url = f"{screen(who)}/#{page}"
            role = DEFENDERS if who in DEFENDERS else [n for n, r in OFFICE.items() if r == OFFICE[who]]
            say(f"\n  >>> {who}: {what}\n      {url}   (waiting)")
            self.show(waiting={"who": who, "or": [n for n in role if n != who], "what": what, "url": url, "since": contract.z(datetime.now(timezone.utc))})
        until(done, what, 1800)
        self.show(waiting=None)
        who = by() if by else who
        verb, rest = what.split(" ", 1)
        self.note(who, f"{({'confirm': 'confirmed', 'approve': 'approved', 'decide': 'decided', 'write': 'wrote'}[verb])} {rest}", rehearsed=self.rehearse)

    def evidence(self, *entries):
        """The analyst enters the records. They count only after the CISO has confirmed them."""
        for e in entries:
            self.grc("POST", "/api/v1/evidence", e)
        refs = [e["ref"] for e in entries]

        def confirm():
            for ref in refs:
                self.grc("PUT", f"/api/v1/evidence/{ref}/decision", {"decided": "confirmed", "reason": "Rehearsal: confirmed by a script, not by a person."}, OFFICER)

        def done():
            state = {r["ref"]: r["state"] for r in self.grc("GET", "/api/v1/evidence")["records"]}
            if bad := [r for r in refs if state.get(r) in ("refused", "withdrawn")]:
                raise SystemExit(f"The CISO refused {', '.join(bad)}. The exercise stops here.")
            return all(state.get(r) == "confirmed" for r in refs)
        self.person(OFFICER, f"confirm evidence {', '.join(r.removeprefix('evidence:') for r in refs)}", confirm, done, "evidence")

    def incident(self):
        return next((i for i in self.blue("GET", "/api/v1/incidents") if i["exercise_run_id"] == self.run and i["target_asset"] == "merchant-portal"), None)

    def score(self, risk):
        r = next(r for r in self.grc("GET", "/api/v1/risks")["risks"] if r["risk_id"] == risk)
        method = self.grc("GET", "/api/v1/risks")["method"]["method"]
        return r, {k: (v["level"], v["score"]) for k, v in r["scores"][method].items()}

    # ---- closed-loop evasion round -------------------------------------------

    HARDENED = ('alert http ![10.10.0.50,10.10.0.98] any -> [10.10.0.20,172.27.0.10] any '
                '(msg:"SQL injection: UNION SELECT across comments or newlines"; flow:established,to_server; http.uri; '
                'pcre:"/\\bunion\\b[\\s\\S]{0,80}\\bselect\\b/i"; classtype:web-application-attack; priority:1; '
                'metadata:mitre_technique_id T1190; sid:9100003; rev:1;)\n')

    def alerts(self):
        """How many alerts Suricata has written so far. The difference across one request shows whether that request was detected."""
        out = compose("exec", "-T", "sensor", "sh", "-c", 'grep -c \'"event_type":"alert"\' /eve/eve.json 2>/dev/null || echo 0', capture_output=True).stdout
        return int(out.strip() or 0)

    def harden_sensor(self):
        """Blue adds a newline- and comment-tolerant rule and reloads Suricata without restarting it."""
        compose("exec", "-T", "sensor", "sh", "-c", "cat >> /eve/portal.rules", input=self.HARDENED)
        compose("exec", "-T", "sensor", "sh", "-c", "kill -USR2 1")
        time.sleep(3)

    def through_portal(self, v):
        """Send one adapted request from the attacker through the portal. Returns (blocked by the patch, seen by the sensor)."""
        before = self.alerts()
        report = self.request("Red", "Portal")
        reply = replay("attacker", [PORTAL], [v["request"]], lambda a: report(v["request"], a), .4)[PORTAL][0]
        time.sleep(2.5)
        return bool(reply["blocked_by"]), self.alerts() > before

    def evasion_round(self, risk, good):
        """Red adapts the confirmed attack to slip past the defences; Blue must still detect and contain it, and GRC updates residual risk."""
        self.step(8, "Red adapts the attack to slip past the defences (closed-loop evasion round)")
        f = good[0][0]
        union = next((x for x in contract.with_role(f, "proof") if "union" in x["url"].lower()), None)
        if not union:
            return self.note("Red", "no UNION-based attack to adapt, so the evasion round is skipped")
        variants = contract.evasions(contract.request(union, f["evidence"], self.run))
        for v, reply in zip(variants, replay("verifier", [STORE], [v["request"] for v in variants])[STORE], strict=True):
            v["leaks"] = reply["status"] == 200 and '"name":2' in reply["body"]      # the UNION column map only a working attack returns
        working = [v for v in variants if v["leaks"]]
        self.note("Red", f"adapted the confirmed SQL injection into {len(variants)} variants that change only its encoding ({', '.join(v['name'] for v in variants)}). {len(working)} still steal data from an unpatched copy of the store", to="Portal", kind="message")
        for v in variants:
            v["waf_blocked"], v["seen"] = self.through_portal(v)
            self.note("Blue", f"adapted attack by {v['name']}: the network sensor {'alerted' if v['seen'] else 'did not alert'}, and the virtual patch {'blocked it' if v['waf_blocked'] else 'let it through'}", to="Portal", kind="verdict", confirmed=v["waf_blocked"])
        missed = [v for v in working if not v["seen"]]
        hardened = None
        if missed:
            self.note("Blue", f"the sensor missed {len(missed)} working variant ({', '.join(v['name'] for v in missed)}). Adding a rule that reads across comments and newlines, and reloading it live", to="Blue", kind="message")
            self.harden_sensor()
            hardened = all(self.through_portal(v)[1] for v in missed)
            self.note("Blue", f"after the live reload the sensor {'now catches' if hardened else 'still misses'} the evasive variant", kind="verdict", confirmed=bool(hardened))
        held = all(v["waf_blocked"] for v in working)
        was = self.state["risk"][-1]["level"] if self.state["risk"] else 0
        now = self.score(risk)[1]
        self.risk(now)      # GRC updates residual risk in real time from the renewed attack telemetry
        rose = now["residual"][0] > was
        if not held:
            self.note("GRC", f"an adapted attack slipped past the patch, so residual risk on {risk} is {words(now)} and needs review")
        elif rose:
            self.note("GRC", f"the patch blocked every adapted attack, but Blue reports the asset is under renewed attack, so GRC raises residual risk on {risk} to {words(now)} until the team re-validates the patch (the step-7 workflow)")
        else:
            self.note("GRC", f"the patch blocked every adapted attack, so residual risk on {risk} stays {words(now)}")
        self.evasion = {"variants": [{k: v.get(k) for k in ("name", "description", "leaks", "seen", "waf_blocked")} for v in variants], "hardened": hardened, "held": held, "residual": words(now), "rose": rose}
        self.fact(evasion=self.evasion)

    def start(self):
        self.step(1, "GRC publishes the assets, and Blue and Red read them")
        rows = call(GRC, "GET", "/api/v1/assets/profile")
        tier = next(r["criticality_tier"] for r in rows if r["asset_id"] == "merchant-portal")
        self.note("GRC", f"{len(rows)} assets published. merchant-portal is tier {tier}", to="Blue", kind="message")
        ranked = red_reads_assets(self.run)
        place = next((n for n, _, asset in ranked if asset == "merchant-portal"), None)
        if len(ranked) != len(rows) or not place:
            raise SystemExit("Red did not read the same assets that GRC published.")
        self.event("GRC", f"The same {len(rows)} assets go to Red", to="Red", kind="message")
        self.note("Red", f"read the {len(ranked)} assets and ranked them by importance: {', '.join(a for _, _, a in ranked[:3])} first, merchant-portal is number {place}. This exercise repeats Red's recorded proof, which is on merchant-portal")
        self.fact(ranked=[{"asset": a, "tier": t} for _, t, a in ranked], place=place)
        mine = [r for r in self.grc("GET", "/api/v1/risks")["risks"] if r["scenario"] == RISK["scenario"]]
        risk = mine[0]["risk_id"] if mine else self.grc("POST", "/api/v1/risks", RISK)["risk_id"]
        before = self.score(risk)[1]
        self.risk(before)
        self.fact(asset="merchant-portal", tier=tier, assets=len(rows), risk_id=risk)
        self.note(ANALYST, f"{risk} is in the register, risk {words(before)}")

        self.step(2, "Red attacks the portal from its own machine, with the exercise ID" if self.red_live
                  else "Red's attack is repeated against the portal, with the exercise ID")
        found = red_findings()
        good, rejected = [], []
        self.note("Red", f"{len(found)} findings that Red calls verified")
        attacks = [contract.request(x, f["evidence"], self.run) for f in found for x in sorted(f["exchanges"], key=lambda x: x["captured_at"])]
        report = self.request("Red", "Portal")
        if self.red_live:
            replies = red_replay(attacks, lambda a: report(attacks[a["n"]], a), .8)[RED_PORTAL]
            self.note("Red", f"attacked the portal live from its own machine ({RED_CONTAINER}); {len(attacks)} requests sent, {sum(r['status'] == 200 for r in replies)} answered with 200", attack_at=[r["at"] for r in replies])
        else:
            replies = replay("attacker", [PORTAL], attacks, lambda a: report(attacks[a["n"]], a), .8)[PORTAL]
            self.note("Red", f"{len(attacks)} recorded requests sent through the portal; {sum(r['status'] == 200 for r in replies)} answered with 200", attack_at=[r["at"] for r in replies])
        self.fact(claims=len(found), requests=len(attacks))

        self.step(3, "Blue detects it")
        i = until(self.incident, "Blue opened no incident for this exercise")
        self.note("Blue", f"incident {i['incident_id'][:8]}, {i['label']}, {', '.join(i['mitre_technique_ids'])}: {i['explanation']['reasoning'].split(' Model:')[0]}", to="Blue", kind="alert", incident_id=i["incident_id"])
        self.fact(incident_id=i["incident_id"], techniques=i["mitre_technique_ids"])

        until(lambda: i["incident_id"] in self.grc("GET", "/api/v1/blue"), "Blue's incident did not reach GRC")
        self.event("Blue", "The incident report has arrived in GRC", to="GRC", kind="message")

        self.step(4, "Red's claims are checked independently")
        for f in found:
            r = retest(f, self.request("Retest", "Stores"))
            (good if r["confirmed"] else rejected).append((f, r))
            self.show(findings=[self.short(*x) for x in good + rejected])
            self.note("Retest", f"{contract.label(f)} {'CONFIRMED' if r['confirmed'] else 'REJECTED'}: {f['name']}. {r['reason']}", kind="verdict", confirmed=r["confirmed"])
        if not good:
            raise SystemExit("No finding survived the retest, so nothing is passed on.")

        self.step(5, "The confirmed finding goes to GRC, with evidence")
        for f, r in good:
            tax = red_classes(f)
            message, entries = contract.for_grc(f, self.run, tax, r["at"])
            try:
                call(GRC, "POST", "/api/v1/findings", self.red_token, message)
                raise SystemExit("GRC accepted a finding without evidence. That must not happen.")
            except Refused as e:
                self.note("GRC", f"refuses the finding while there is no confirmed evidence (HTTP {e.status})", kind="refused")
            self.evidence(*entries)
            self.evidence({"ref": f"evidence:{contract.label(f).lower()}-verification", "kind": "finding_verification", "outcome": "confirmed", "finding": message, "classification": True,
                           "note": r["reason"]})
            call(GRC, "POST", "/api/v1/findings", self.red_token, message)
            self.note("GRC", f"finding {message['finding_id'][:8]} accepted", kind="accepted", finding_id=message["finding_id"])
        raised = self.score(risk)[1]
        self.risk(raised)
        self.note("GRC", f"{risk} after Red's proof: risk {words(raised)}")

        self.step(6, "Blue patches the weakness and proves it")
        for f, r in good:
            m = contract.for_blue(f, self.run, red_classes(f), r["vulnerable"], r["control"], r["baseline"])
            call(BLUE, "POST", "/api/v1/findings", settings()["BLUE_INGEST_TOKEN"], m)
            self.event("Red", f"{contract.label(f)} handed to Blue, with the requests that prove it", to="Blue", kind="message")
            fid = m["finding_id"]
            get = lambda: next(x for x in self.blue("GET", "/api/v1/findings") if x["finding"]["finding_id"] == fid)      # noqa: E731, B023
            self.person(DEFENDER, "approve the virtual patch", lambda: self.blue("POST", f"/api/v1/findings/{fid}/patch", {"reason": "Rehearsal: approved by a script, not by a person."}), lambda: get()["status"] != "open", "incidents", lambda: get()["history"][-1]["by"])      # noqa: B023
            patch = get()
            self.note("Blue", f"{patch['status']}: {patch['reason']} ({sum(bool(t['ok']) for t in patch['tests'])} of {len(patch['tests'])} tests passed)", to="Portal", kind="patch")
            self.fact(patch=patch["status"], tests_passed=sum(bool(t["ok"]) for t in patch["tests"]), tests=len(patch["tests"]))
            if patch["status"] != "mitigated":
                raise SystemExit("The patch is not proven, so the risk stays as it is.")
        patched = patch["history"][-1]["at"]
        waiting = lambda: [(n, a) for n, a in enumerate(self.incident()["actions"]) if a["status"] == "pending_approval"]      # noqa: E731

        def approve():
            for n, _ in waiting():
                self.blue("POST", f"/api/v1/incidents/{i['incident_id']}/actions/{n}/decision", {"approve": True, "reason": "Rehearsal: approved by a script, not by a person."})
        if waiting():
            self.person(DEFENDER, f"decide about {', '.join(a['intent'] + ' ' + a['target'] for _, a in waiting())}", approve, lambda: not waiting(), "incidents",
                        lambda: next(e["analyst"] for e in self.blue("GET", "/api/v1/activity?people=true")["entries"] if e["what"] == "human_decision"))

        self.step(7, "An independent retest of the patch, then GRC lowers the risk")
        blocked = []
        for f, r in good:
            proof = [contract.request(x, f["evidence"], None) for x in contract.with_role(f, "proof")]
            normal = [contract.request(r["baseline"][0], f["evidence"], None)] if r["baseline"] else []
            report = self.request("Retest", "Portal")
            again = replay("verifier", [PORTAL], proof + normal, lambda a, sent=proof + normal: report(sent[a["n"]], a), .7)[PORTAL]      # noqa: B023
            if not all(x["blocked_by"] for x in again[:len(proof)]) or any(x["status"] != 200 for x in again[len(proof):]):
                raise SystemExit("The retest shows that the patch does not hold.")
            blocked += again[:len(proof)]
        self.note("Retest", f"{len(blocked)} attacks blocked at the portal, and a normal request still works")
        self.fact(blocked=len(blocked))
        said = lambda: self.grc("GET", "/api/v1/blue")[i["incident_id"]]      # noqa: E731
        until(lambda: any(c["key"] == "fixed" for c in said()["claims"]), "Blue has not reported the repair to GRC")
        self.event("Blue", "The report of the repair has arrived in GRC", to="GRC", kind="message")
        for c in said()["claims"]:
            if c["key"] in ("start", "fixed"):
                own = {"observed_at": contract.z(datetime.fromisoformat(patched)), "note": f"Blue's patch passed its tests, and a separate retest at {again[0]['at']} was blocked."} if c["key"] == "fixed" else {"note": "The first alert of this exercise in the sensor's log."}
                self.evidence(c["suggest"] | {"outcome": "confirmed"} | own)
        for f, r in good:
            fid = contract.finding_id(f)
            row = lambda: next(e for e in self.score(risk)[0]["evidence"] if e["finding_id"] == fid)      # noqa: E731, B023
            self.person(ANALYST, f"confirm the independent retest of the repair on {risk}", lambda: self.grc("PUT", f"/api/v1/risks/{risk}/evidence", {"finding_id": fid, "decided": "fix_confirmed", "seen": (row()["decision"] or {"n": 0})["n"],      # noqa: B023
                        "reason": "Rehearsal: the attack was repeated through the portal and blocked."}), lambda: row()["state"] == "fixed", "risks", lambda: row()["decision"]["who"])      # noqa: B023
        after = self.score(risk)[1]
        self.risk(after)
        self.note("GRC", f"{risk} after the repair: risk {words(after)}")

        self.evasion_round(risk, good)

        self.step(9, "After-action review")
        mine = lambda: next(x for x in self.grc("GET", "/api/v1/reviews") if x["incident_id"] == i["incident_id"])      # noqa: E731

        def write():
            x = mine()
            self.grc("PUT", f"/api/v1/reviews/{i['incident_id']}", {"cause": "The catalogue search builds its database query from the visitor's text.", "lessons": "Rehearsal text. The patch stops the attack at the portal; the search itself still needs a code fix.",
                                                                    "accepted": [a["id"] for a in x["facts"]["advice"]], "basis": x["basis"], "seen": x["review"]["n"] if x["review"] else 0})
        self.person(ANALYST, "write the after-action review", write, lambda: mine()["review"], "reviews", lambda: mine()["review"]["who"])
        self.person(OFFICER, "approve the after-action review", lambda: self.grc("PUT", f"/api/v1/reviews/{i['incident_id']}/approval", {"reason": "Rehearsal: approved by a script.", "mark": mine()["review"]["mark"]}, OFFICER), lambda: (mine()["review"] or {}).get("approval"), "reviews")
        self.show(status="done", finished_at=contract.z(datetime.now(timezone.utc)))
        self.save(i, risk, before, raised, after, good, rejected)
        say(f"\nDone. {risk}: {words(before)} before, {words(raised)} when proven, {words(after)} after the repair. Now: ./purple.py report")

    @staticmethod
    def short(f, r):
        return {"finding_id": contract.finding_id(f), "red_reference": contract.label(f), "name": f["name"], "severity": f["severity"], "confirmed": r["confirmed"], "reason": r["reason"], "tested_at": r["at"]}

    def save(self, i, risk, before, raised, after, good, rejected):
        (OUT / "run.json").write_text(json.dumps({"exercise_run_id": self.run, "rehearsal": self.rehearse, "red_live": self.red_live, "incident_id": i["incident_id"], "risk_id": risk, "scores": {"before": before, "proven": raised, "repaired": after},
                                                  "findings": [self.short(*x) for x in good + rejected], "evasion": self.evasion, "timeline": self.notes}, indent=1))


def run(rehearse, red_live=False):
    if (OUT / "state.json").exists():
        raise SystemExit("This stack already holds an exercise. Use ./purple.py new, which deletes it and starts afresh.")
    exercise = Exercise(rehearse, red_live)
    try:
        exercise.start()
    except BaseException as error:
        exercise.show(status="failed", waiting=None, problem=str(error)[:500] or type(error).__name__)
        raise


def new(rehearse, red_live=False):
    begin = {"status": "starting", "pid": os.getpid(), "rehearsal": rehearse}
    write_state(begin)      # first, so that the old result is never taken for the new one
    try:
        reset()
        write_state(begin)
        up()
    except BaseException as error:
        write_state({"status": "failed", "rehearsal": rehearse, "problem": f"The stack did not start: {error}"[:500]})
        raise
    (OUT / "state.json").unlink()
    run(rehearse, red_live)


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("what", choices=["setup", "up", "run", "new", "console", "logins", "report", "reset"])
    a.add_argument("--rehearse", action="store_true")
    a.add_argument("--red-live", action="store_true", help="Red attacks the portal live from its own machine (ARTEX), not a replay")
    a = a.parse_args()
    OUT.mkdir(exist_ok=True)
    if a.what in ("run", "new"):
        {"run": run, "new": new}[a.what](a.rehearse, a.red_live)
    elif a.what == "console":
        import console
        console.serve()
    elif a.what == "logins":
        say(f"{'Screen':<24}{'Username':<18}Password")
        for name, password in passwords().items():
            say(f"{screen(name):<24}{username(name):<18}{password}")
    elif a.what == "report":
        import report
        say(report.write(OUT, logins()[ANALYST], call, GRC))
    else:
        {"setup": setup, "up": up, "reset": reset}[a.what]()


if __name__ == "__main__":
    main()
