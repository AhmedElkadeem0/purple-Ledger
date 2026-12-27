"""One page that follows the exercise through all three systems: asset, attack, finding, incident, response, risk, review."""
import json
from html import escape

LEVELS = ("very low", "low", "moderate", "high", "very high")
STYLE = """body{font:16px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;color:#1c2430;background:#fff}h1{font-size:1.6rem}h2{font-size:1.15rem;margin-top:2rem}
table{border-collapse:collapse;width:100%}td,th{text-align:left;vertical-align:top;padding:.45rem .6rem;border-bottom:1px solid #d8dde5}th{font-weight:600}td:first-child{white-space:nowrap}
code{font-size:.85em;overflow-wrap:anywhere}.note{background:#fff4d6;padding:.7rem 1rem;border-radius:.3rem}"""


def table(head, rows):
    cells = lambda r, t: "".join(f"<{t}>{escape(str(c))}</{t}>" for c in r)      # noqa: E731
    return f"<table><tr>{cells(head, 'th')}</tr>{''.join(f'<tr>{cells(r, chr(116) + chr(100))}</tr>' for r in rows)}</table>"


def write(out, token, call, grc):
    run = json.loads((out / "run.json").read_text())
    get = lambda path: call(grc, "GET", path, token)      # noqa: E731
    incident = next(i for i in get("/api/v1/incidents") if i["incident"]["incident_id"] == run["incident_id"])
    review = next(r for r in get("/api/v1/reviews") if r["incident_id"] == run["incident_id"])["review"]
    i, level = incident["incident"], lambda s: LEVELS[run["scores"][s]["residual"][0] - 1]
    seconds = lambda v: "not proven" if v is None else f"{v:.1f} s"      # noqa: E731
    trace = [("Exercise", run["exercise_run_id"]), ("Asset (GRC)", i["target_asset"]), *[(f"Finding (Red) {f['red_reference']}", f["finding_id"]) for f in run["findings"] if f["confirmed"]],
             ("Incident (Blue)", i["incident_id"]), ("Incident linked to finding by GRC", ", ".join(f"{x['finding_id']}: {x['state']}" for x in incident["links"]) or "no"),
             ("Risk (GRC)", f"{run['risk_id']}: {level('before')} before, {level('proven')} when proven, {level('repaired')} after the repair"),
             ("After-action review", f"written by {review['who']}, approved by {review['approval']['who']}" if review and review["approval"] else "not approved")]
    ev = run.get("evasion")
    yn = lambda b: "yes" if b is True else "no" if b is False else "\u2013"      # noqa: E731
    evasion = ""
    if ev:
        rows = [(v["name"], yn(v["leaks"]), "alerted" if v["seen"] else "missed", "blocked" if v["waf_blocked"] else "let through") for v in ev["variants"]]
        note = ("Blue hardened the sensor live, so it now catches the variant it first missed. " if ev.get("hardened") else "")
        note += ("The patch blocked every adapted attack, so residual risk is unchanged." if ev.get("held") else "A variant slipped past containment, so residual risk needs review.")
        evasion = (f"<h2>Closed-loop evasion round</h2><p>Red re-ran the same attack with its encoding changed, to slip past the defences.</p>"
                   f"{table(('Adapted attack', 'Steals data (unpatched)', 'Network sensor', 'Virtual patch'), rows)}<p>{escape(note)}</p>")
    html = f"""<!DOCTYPE html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Purple team exercise</title><style>{STYLE}</style>
<h1>Purple team exercise on {escape(i['target_asset'])}</h1>
{'<p class="note">This was a rehearsal. A script made every decision in their names, so nothing here counts as approved.</p>' if run['rehearsal'] else ''}
{'<p class="note">Red attacked live: the attack left the Red Team\'s own machine (ARTEX) on the lab network, and the sensor detected it at the source.</p>' if run.get('red_live') else ''}
<h2>One attack, followed through all three systems</h2>{table(("What", "Record"), trace)}
<h2>Red's claims after an independent retest</h2>{table(("Finding", "Result", "Why"), [(f["red_reference"], "Confirmed" if f["confirmed"] else "Rejected", f"{f['name']}. {f['reason']}") for f in run["findings"]])}
<h2>Response times that GRC accepts as proven</h2>{table(("Measure", "Value"), [("Time to detect", seconds(i["mttd_sec"])), ("Time to contain", seconds(i["mttc_sec"])), ("Time to repair", seconds(i["mttr_sec"]))])}
{evasion}
<h2>What happened</h2>{table(("Time (UTC)", "Who", "What"), [(n["at"][11:19], n["who"], n["what"]) for n in run["timeline"]])}
</html>"""
    (out / "report.html").write_text(html)
    return str(out / "report.html")
