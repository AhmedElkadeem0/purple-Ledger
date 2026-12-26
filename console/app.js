// Text from the exercise can hold what an attacker wrote, so everything reaches the page through textContent, never as HTML.
"use strict";
const $ = id => document.getElementById(id);
const LEVELS = ["very low", "low", "moderate", "high", "very high"];
const LANES = ["Red", "Retest", "Blue", "GRC"];
const STEPS = [["GRC", "Context"], ["Red", "Attack"], ["Blue", "Detect"], ["Retest", "Check claims"], ["GRC", "Prove"], ["Blue", "Patch"], ["Retest", "Test patch"], ["GRC", "Review"]];
const DOING = ["Preparing", "GRC sets the scene", "Red's attack is running", "Blue is looking for it", "Red's claims are being checked", "GRC asks for evidence", "Blue closes the hole", "The patch is being tested", "The team looks back"];
const LANE = { "Dana Analyst": "GRC", "Omar Officer": "GRC", "Sam Defender": "Blue" };
let shown = "";

function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) k in el ? el[k] = v : el.setAttribute(k, v);
  el.append(...children.flat().filter(c => c != null));
  return el;
}
function svg(tag, props, ...children) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(props)) el.setAttribute(k, v);
  el.append(...children);
  return el;
}
const name = s => (s.facts?.asset || "").replaceAll("-", "\u2011");      // a hyphen that never breaks the line
const system = name => name === "GRC" ? "GRC" : "Blue";

function lead(s) {
  const last = s.risk?.at(-1), level = last && LEVELS[last.level - 1], mode = s.rehearsal ? "Rehearsal, decisions made by a script" : "Exercise with people";
  const say = (status, headline, detail) => { $("status").textContent = status; $("headline").textContent = headline; $("detail").textContent = detail; };
  if (s.status === "none") say("No exercise yet", "One attack, three systems, one record.", "Start an exercise to follow an attack from Red, through Blue's defence, to the risk that GRC reports.");
  else if (s.status === "starting") say(mode, "Starting Blue and GRC…", "Both begin with empty data. This takes about a minute.");
  else if (s.status === "failed") say("The exercise stopped", "Something went wrong.", s.problem || "");
  else if (s.status === "done") {
    const real = s.findings.filter(f => f.confirmed).length;
    say(`${mode}, finished`, `The risk on ${name(s)} is ${level} again.`, `Red claimed ${s.findings.length} weaknesses. ${real} proved real. It is patched, and the patch was tested. The code still needs its own fix.`);
  } else say(mode, `${DOING[s.step]}.`, level ? `The risk on ${name(s)} is ${level} now.` : "");
  const w = s.waiting, turn = $("turn");
  turn.className = w ? "wanted" : "";
  if (w) {
    const evidence = w.what.startsWith("confirm evidence") ? w.what.slice(17).split(", ").length : 0;
    turn.replaceChildren(h("span", null, `${w.who}'s turn`), h("strong", null, evidence ? `Confirm ${evidence} ${evidence === 1 ? "piece" : "pieces"} of evidence` : w.what[0].toUpperCase() + w.what.slice(1)),
      h("a", { className: "button", href: w.url, target: "_blank", rel: "noopener" }, `Decide in ${system(LANE[w.who])}`));
  } else turn.replaceChildren(h("strong", null, "Nobody has to decide now"), h("span", { className: "soft" }, s.status === "done" ? "Every decision is recorded." : "Decisions appear here, with a link to the right screen."));
}

function board(s) {
  const box = $("board"), at = s.status === "done" ? 9 : s.step || 0;
  const risk = h("div", { className: "risk" }, "Risk");
  box.replaceChildren(...LANES.map(l => h("div", { className: `lane ${l}` }, l)), risk);
  const width = box.clientWidth, left = 78, column = (width - left) / 8, x = n => left + column * (n - .5), y = lane => LANES.indexOf(lane) * 60 + 30;
  const route = upto => STEPS.slice(0, upto).map(([lane], i) => {
    if (!i) return `M${x(1)} ${y(lane)}`;
    const middle = x(i + 1) - column / 2, before = y(STEPS[i - 1][0]);
    return `C${middle} ${before} ${middle} ${y(lane)} ${x(i + 1)} ${y(lane)}`;
  }).join("");
  const lines = svg("svg", { width, height: 240, "aria-hidden": "true" }, svg("path", { class: "path", d: route(8) }));
  if (at > 1) lines.append(svg("path", { class: "path done", d: route(Math.min(at, 8)) }));
  lines.style.cssText = "left:0;top:0";
  box.append(lines);
  STEPS.forEach(([lane, name], i) => {
    const done = i + 1 < at, now = i + 1 === at, node = h("div", { className: `node ${lane} ${done ? "done" : now ? "now" : ""}` }, name);
    if (now) node.setAttribute("aria-current", "step");
    node.style.left = `${x(i + 1)}px`; node.style.top = `${y(lane)}px`;
    box.append(node);
  });
  const points = s.risk || [], top = 240, height = level => top + 130 - (level - 2) * 38;
  if (!points.length) { risk.append(h("p", { className: "empty" }, "The risk appears once GRC has it in its register.")); return; }
  const end = s.status === "done" ? x(8) + column / 2 : x(Math.max(at, 1));
  let d = `M${x(points[0].step)} ${height(points[0].level)}`;
  points.slice(1).forEach(p => { d += `H${x(p.step)}V${height(p.level)}`; });
  d += `H${end}`;
  const chart = svg("svg", { width, height: 392, role: "img", "aria-label": `Risk: ${points.map(p => LEVELS[p.level - 1]).join(", then ")}` },
    svg("path", { class: "area", d: `${d}V${top + 140}H${x(points[0].step)}Z` }), svg("path", { class: "line", d }));
  points.forEach((p, i) => { if (p.level >= 4) chart.append(svg("path", { class: "line high", d: `M${x(p.step)} ${height(p.level)}H${points[i + 1] ? x(points[i + 1].step) : end}` })); });
  chart.style.cssText = "left:0;top:0";
  risk.append(chart);
  points.forEach(p => { const el = h("span", { className: "level" }, LEVELS[p.level - 1][0].toUpperCase() + LEVELS[p.level - 1].slice(1)); el.style.left = `${x(p.step)}px`; el.style.top = `${height(p.level)}px`; box.append(el); });
}

function rest(s) {
  const f = s.facts || {}, claims = s.findings || [], none = t => [h("p", { className: "soft" }, t)];
  $("claims").replaceChildren(...(claims.length ? claims.map(c => h("div", { className: "claim" }, h("span", { className: `verdict ${c.confirmed ? "yes" : "no"}` }, c.confirmed ? "Confirmed" : "Rejected"), h("div", null, h("strong", null, c.name), h("p", null, c.reason)))) : none("Each claim is tested on the vulnerable store and on a secure build of it.")));
  const rows = [["Claims by Red", f.claims], ["Proved real", claims.length && s.step > 4 ? claims.filter(c => c.confirmed).length : null], ["Tests that the patch passed", f.tests && `${f.tests_passed} of ${f.tests}`], ["Attacks blocked in the retest", f.blocked]];
  $("numbers").replaceChildren(...rows.map(([k, v]) => h("div", null, h("dt", null, k), h("dd", null, v == null ? "–" : String(v)))));
  const notes = s.timeline || [];
  $("record").replaceChildren(...(notes.length ? [...notes].reverse().map(n => h("li", { className: LANE[n.who] || n.who }, h("time", { dateTime: n.at }, new Date(n.at).toLocaleTimeString("en-GB")), h("b", null, n.who), h("span", null, n.what))) : [h("li", null, h("span", { className: "soft" }, "Nothing yet."))]));
  for (const [name, x] of Object.entries(s.systems)) for (const a of document.querySelectorAll(`[data-system=${name}]`)) { a.href = x.url; a.target = "_blank"; a.rel = "noopener"; a.classList.toggle("down", x.up === false); a.title = x.up === false ? "Does not answer" : ""; }
  $("report").hidden = !s.report || s.status !== "done";
  $("new").disabled = s.status === "starting";
}

async function refresh() {
  let s;
  try { s = await (await fetch("/api/state", { cache: "no-store" })).json(); }
  catch { shown = ""; $("status").textContent = "The Command Center does not answer. Is ./purple.py console still running?"; return; }
  const text = JSON.stringify(s);
  if (text === shown) return;
  shown = text; lead(s); board(s); rest(s);
}
addEventListener("resize", () => { if (shown) board(JSON.parse(shown)); });
$("new").onclick = () => { $("ask-problem").textContent = ""; $("ask").showModal(); };
$("cancel").onclick = () => $("ask").close();
for (const b of document.querySelectorAll("[data-mode]")) b.onclick = async () => {
  try {
    const r = await fetch("/api/start", { method: "POST", headers: { "Content-Type": "application/json", "X-Command-Center": "1" }, body: JSON.stringify({ mode: b.dataset.mode }) });
    if (!r.ok) throw new Error((await r.json()).detail);
    $("ask").close(); refresh();
  } catch (e) { $("ask-problem").textContent = `Not started: ${e.message}.`; }
};
refresh(); setInterval(refresh, 1000);
