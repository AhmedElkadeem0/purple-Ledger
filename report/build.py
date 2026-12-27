"""Build report/Integration_Report.pdf from report/report.html.

Run: ./purple.py new (to produce out/run.json), then python3 report/build.py
The evidence figures are read from out/run.json, so the report cannot drift from the run. The data-flow
diagram is report/diagram.svg (regenerate with: dot -Tsvg report/diagram.dot -o report/diagram.svg). Needs Chromium.
"""
import json
import re
import subprocess
from html import escape
from pathlib import Path

HERE = Path(__file__).parent
RUN = json.loads((HERE.parent / "out" / "run.json").read_text())
LEVELS = ("very low", "low", "moderate", "high", "very high")


def diagram():
    svg = (HERE / "diagram.svg").read_text()
    return svg[svg.index("<svg"):]  # drop the XML declaration and DOCTYPE so it inlines cleanly


def findings():
    rows = ""
    for f in RUN["findings"]:
        ok = f["confirmed"]
        verdict = '<span class="ok">Confirmed</span>' if ok else '<span class="no">Rejected</span>'
        rows += (f"<tr><td>{escape(f['red_reference'])}</td><td>{verdict}</td>"
                 f"<td><code>{escape(f['finding_id'])}</code></td><td>{escape(f.get('reason', ''))}</td></tr>")
    return rows


def level(stage):
    return LEVELS[RUN["scores"][stage]["residual"][0] - 1]


def mode():
    live = RUN.get("red_live")
    if RUN.get("rehearsal"):
        base = "rehearsal (a script made each decision in the team's names)"
    else:
        base = "with people (each decision made under a real login)"
    return base + (", Red attacking live from ARTEX" if live else ", replay from the lab attacker machine")


def evasion():
    ev = RUN.get("evasion") or {}
    yn = lambda b: '<span class="no">yes</span>' if b else "no"      # noqa: E731
    rows = ""
    for v in ev.get("variants", []):
        rows += (f"<tr><td>{escape(v['name'])}</td><td>{yn(v['leaks'])}</td>"
                 f"<td>{'alerted' if v['seen'] else '<span class=no>missed</span>'}</td>"
                 f"<td class=ok>{'blocked' if v['waf_blocked'] else 'let through'}</td></tr>")
    return rows


html = (HERE / "report.html").read_text()
values = {
    "DIAGRAM": diagram(),
    "RUNID": RUN["exercise_run_id"],
    "MODE": mode(),
    "FINDINGS": findings(),
    "RISK": RUN["risk_id"],
    "RISK_BEFORE": level("before"),
    "RISK_PROVEN": level("proven"),
    "RISK_REPAIRED": level("repaired"),
    "INCIDENT": RUN["incident_id"],
    "EVASION": evasion(),
}
for key, value in values.items():
    assert "{{" + key + "}}" in html, key
    html = html.replace("{{" + key + "}}", value)
assert not re.search(r"\{\{", html), "unfilled placeholder remains"

built = HERE / "built.html"
built.write_text(html)
subprocess.run(["chromium", "--headless=new", "--no-pdf-header-footer",
                f"--print-to-pdf={HERE / 'Integration_Report.pdf'}", built.as_uri()],
               check=True, capture_output=True, timeout=60)
built.unlink()
print("wrote", HERE / "Integration_Report.pdf")
