"""Turn what Red recorded into the message each other system reads (API-03). No network access here, so it is easy to test.

Red's own exports cannot be used as they are:
- its GRC message uses one evidence reference for two purposes, which GRC refuses;
- its Blue message leaves out request bodies and uses a different finding ID.
Red's evidence is not altered. Where a request body is needed, it is taken from Red's written proof and accepted only if it has the
SHA-256 that Red stored when it sent the request.
"""
import hashlib
import json
import re
import uuid
from datetime import datetime, timezone
from urllib.parse import parse_qsl, quote, urlsplit

NAMESPACE = uuid.UUID("5f1d2e3a-4b6c-5d7e-8f90-a1b2c3d4e5f6")      # the same as in Red's exporter, so the IDs agree with it
ASSETS = {"store-vulnerable": "merchant-portal", "ai-lab": "support-assistant"}      # lab machine -> its role in GRC's register
STRIDE = ("spoofing", "tampering", "repudiation", "information_disclosure", "denial_of_service", "elevation_of_privilege")
EMPTY = hashlib.sha256(b"").hexdigest()


class Unusable(ValueError):
    """This finding cannot be passed on, and why."""


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def finding_id(f):
    return str(uuid.uuid5(NAMESPACE, f"cnc418-finding:{label(f)}"))


def label(f):
    return f"RED-T{f['task_id'] or 0}-F{f['id']:04d}"


def z(moment):
    return moment.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def asset(f):
    hosts = {urlsplit(x["url"]).hostname for x in f["exchanges"]}
    if len(hosts) != 1 or not hosts <= ASSETS.keys():
        raise Unusable(f"no asset in GRC's register stands for {', '.join(sorted(map(str, hosts)))}")
    return ASSETS[hosts.pop()]


def body_of(x, proof):
    """(body, content type) of a recorded request, proven by Red's own hash."""
    if x["req_hash"] == EMPTY:
        return None, None
    for text in re.findall(r"\{[^{}\n]*\}", proof):
        if sha(text) == x["req_hash"]:
            return text, "application/json"
    for name, value in re.findall(r"\b(\w+)=(\S+)", proof):
        if sha(text := f"{name}={quote(value, safe='')}") == x["req_hash"]:
            return text, "application/x-www-form-urlencoded"
    raise Unusable(f"the request body of {x['method']} {urlsplit(x['url']).path} is not in Red's proof, so the attack cannot be repeated")


def request(x, proof, run=None):
    u = urlsplit(x["url"])
    body, kind = body_of(x, proof)
    headers = ({"Content-Type": kind} if kind else {}) | ({"X-Exercise-Run-ID": run} if run else {})
    return {"method": x["method"], "target": u.path + (f"?{u.query}" if u.query else ""), "body": body, "headers": headers}


def evasions(request):
    """Red adapts one attack into variants that change only its encoding, not the exploit. `request` is a built request whose query holds the payload.

    Returns [{name, description, request}]. Used for the closed-loop evasion round, where some variants slip past a narrow network rule but the virtual patch still stops them.
    """
    base, _, query = request["target"].partition("?")
    if "union" not in query.lower() or "%20" not in query:
        return []
    cased = re.sub(r"select", "SeLeCt", re.sub(r"union", "UnIoN", query, flags=re.I), flags=re.I)
    forms = [("inline comments", "spaces replaced with /**/ SQL comments", query.replace("%20", "/**/")),
             ("newline split", "spaces replaced with newlines (%0a)", query.replace("%20", "%0a")),
             ("mixed case", "keywords written in mixed case", cased)]
    return [{"name": name, "description": why, "request": {**request, "target": f"{base}?{q}"}} for name, why, q in forms]


def with_role(f, role):
    return sorted((x for x in f["exchanges"] if x["role"] == role), key=lambda x: (x["captured_at"], x["position"]))


def judge(expected, vulnerable, control, baselines=()):
    """Compare fresh replies with Red's record. Returns (confirmed, reason).

    `expected` are Red's proof exchanges; `baselines` are (reply of the vulnerable store, reply of the secure store) to normal requests.
    """
    same = lambda a, b: (a["status"], a["sha256"]) == (b["status"], b["sha256"])      # noqa: E731
    if not expected:
        return False, "Red marked no request as proof."
    for x, now in zip(expected, vulnerable, strict=True):
        if (now["status"], now["sha256"]) != (x["status"], x["resp_hash"]):
            return False, f"{x['method']} {urlsplit(x['url']).path} does not give the answer that Red recorded."
    if not all(same(a, b) for a, b in baselines):
        return False, "The secure build answers a normal request differently, so the comparison would prove nothing."
    if any(same(a, b) for a, b in zip(vulnerable, control, strict=True)):
        return False, "The secure build of the same application gives the same answer, so this is allowed behaviour and not a weakness."
    return True, f"All {len(expected)} attacks gave exactly the answers that Red recorded, and none of them works on the secure build."


def classification(tax, enum=STRIDE):
    """Red's own classes, with the first named class where Red gives several."""
    first = lambda text, cut: re.split(cut, text)[0].strip()      # noqa: E731
    stride = first(tax["stride_category"], "/").lower().replace(" ", "_")
    technique = first(tax["mitre_technique_id"], "->|→|/|,")
    if stride not in enum:
        raise Unusable(f"unknown STRIDE class {stride}")
    return {"cwe_id": tax["cwe_id"], "stride_category": stride, "mitre_technique_id": technique if re.fullmatch(r"T\d{4}(\.\d{3})?", technique) else None, "cvss_vector": tax["cvss_vector"]}


def common(f, run, tax):
    return {"finding_id": finding_id(f), "exercise_run_id": run, "target_asset": asset(f), **classification(tax), "exploit_status": "verified"}


def for_grc(f, run, tax, verified_at):
    """(finding, evidence entries) in GRC's format. `verified_at` is the time of the independent retest, not of Red's own check."""
    fid, where = finding_id(f), asset(f)
    stem, steps, entries = f"evidence:{label(f).lower()}", [], []
    bound = {"exercise_run_id": run, "target_asset": where, "finding_id": fid}
    for n, x in enumerate(with_role(f, "proof"), 1):
        ref, at = f"{stem}-step-{n}", z(datetime.fromtimestamp(x["captured_at"], timezone.utc))
        what = f"{x['method']} {x['url']} -> HTTP {x['status']}. {x['note']}"
        steps.append({"step": n, "asset_id": where, "observed_at": at, "observation": " ".join(what.split())[:2000], "evidence_refs": [ref]})
        entries.append({"ref": ref, "kind": "observation", "outcome": "confirmed", "observed_at": at, "step": n, **bound,
                        "note": f"Red's traffic record {x['snapshot_id'][:16]}. Reply SHA-256 {x['resp_hash']}, repeated exactly in the retest."})
    proof = f"{stem}-retest"
    entries.append({"ref": proof, "kind": "reproduction", "outcome": "confirmed", "observed_at": verified_at, **bound,
                    "note": "Every step was repeated against the vulnerable store with identical replies, and fails on the secure build."})
    return {"schema_version": "1", **common(f, run, tax), "chain_steps": steps, "verified_poc": {
        "verification_id": str(uuid.uuid5(NAMESPACE, f"retest:{fid}:{verified_at}")), "verified_at": verified_at,
        "method": "Independent replay against the vulnerable store and a secure build of the same application", "evidence_refs": [proof]}}, entries


def only_here(body, *others):
    """A piece of the reply that no harmless reply contains. It shows that the attack worked."""
    pieces = [p.strip(" ,]}\n") for p in re.split(r"[{\n]", body)]
    found = next((p[:200] for p in pieces if len(p) > 8 and not any(p[:200] in o for o in others)), None)
    if not found:
        raise Unusable("nothing in the reply sets the attack apart from normal use")
    return found


def for_blue(f, run, tax, vulnerable, control, baseline=None):
    """The finding as Blue replays it. `baseline` is (exchange, reply) of a normal request that a patch must not block."""
    def ask(x):
        u, (body, kind) = urlsplit(x["url"]), body_of(x, f["evidence"])
        r = {"method": x["method"], "path": u.path}
        if u.query:
            r["query"] = dict(parse_qsl(u.query, keep_blank_values=True))
        if body:
            r |= {"json": json.loads(body)} if "json" in kind else {"form": dict(parse_qsl(body))}
        return r
    c = common(f, run, tax)
    if not c["mitre_technique_id"]:
        raise Unusable("Blue needs an ATT&CK technique")
    steps = []
    for x, now, safe in zip(with_role(f, "proof"), vulnerable, control, strict=True):
        poc = {"request": ask(x), "success": {"status": now["status"], "body_contains": only_here(now["body"], safe["body"], baseline[1]["body"] if baseline else "")}}
        if baseline:
            poc["control"] = {"request": ask(baseline[0]), "success": {"status": baseline[1]["status"], "body_contains": baseline[1]["body"][:200]}}
        steps.append({"cwe_id": c["cwe_id"], "verified_poc": poc})
    return c | {"chain_steps": steps[:10], "red_reference": label(f)}
