// Text from the exercise can hold what an attacker wrote, so everything reaches the page through textContent, never as HTML.
// Whatever moves on the map stands for something that happened: a request, a message, an alert, or a system that answered a health check.
"use strict";
const $ = id => document.getElementById(id);
const LEVELS = ["Very low", "Low", "Moderate", "High", "Very high"];
const STEPS = [["GRC", "Context"], ["Red", "Attack"], ["Blue", "Detect"], ["Retest", "Check claims"], ["GRC", "Prove"], ["Blue", "Patch"], ["Retest", "Test patch"], ["Red", "Evade"], ["GRC", "Review"]];
const DOING = ["Preparing", "GRC sets the scene", "Red is attacking", "Blue is looking for it", "Red's claims are being checked", "GRC asks for evidence", "Blue closes the hole", "The patch is being tested", "Red is adapting to slip past the defences", "The team looks back"];
const PERSON = { "Mohamed Analyst": "GRC", "Jana Analyst": "GRC", "Omar Officer": "GRC", "Ahmed Defender": "Blue", "Amnah Defender": "Blue" };
const ICON = {
  GRC: "M4 12l5 5L20 6", Red: "M13 2L5 14h6l-1 8 8-12h-6z", Blue: "M12 3l8 3v6c0 5-4 8-8 9-4-1-8-4-8-9V6z", Portal: "M4 5h16v14H4zM4 9h16M7 7v.1M10 7v.1",
  Retest: "M10 4a6 6 0 100 12 6 6 0 000-12M15 15l6 6", Stores: "M4 6c0-4 16-4 16 0v12c0 4-16 4-16 0zM4 6c0 4 16 4 16 0M4 12c0 4 16 4 16 0",
};
const NODES = {      // name: x, y, note, where the name stands
  GRC: [600, 66, "LEDGEX: assets, evidence, risk", "above"], Red: [130, 236, "ARTEX repeats its attack", "below"], Portal: [600, 236, "merchant-portal, behind Blue's firewall", "across"],
  Blue: [1070, 236, "VIGEX detects and patches", "below"], Retest: [330, 400, "Independent check", "below"], Stores: [600, 400, "Vulnerable copy and secure copy", "side"],
};
const LINKS = {
  "GRC Red": "M600 66Q250 66 130 236", "GRC Blue": "M600 66Q950 66 1070 236", "Red Portal": "M130 236H600", "Portal Blue": "M600 236H1070", "Portal Stores": "M600 236V400",
  "Retest Stores": "M330 400H600", "Retest Portal": "M330 400Q400 262 600 236", "Red Blue": "M130 236C330 118 870 118 1070 236",
};
const calm = matchMedia("(prefers-reduced-motion: reduce)");
let live = null, run = null, seen = 0, queue = [], playing = false, replay = null, beats = {}, drawn = 0;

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
const wait = ms => new Promise(r => setTimeout(r, ms));
const lane = who => PERSON[who] || who;
const system = who => lane(who) === "GRC" ? "GRC" : "Blue";
const asset = s => (s.facts?.asset || "").replaceAll("-", "\u2011");      // a hyphen that never breaks the line
const zulu = at => new Date(at).toLocaleTimeString("en-GB");

// ---- the map ----------------------------------------------------------------

function buildMap() {
  const map = $("map"), links = svg("g", {}), nodes = svg("g", {});
  for (const [id, d] of Object.entries(LINKS)) links.append(svg("path", { d, class: "link", "data-link": id }));
  for (const [name, [x, y, about, side]] of Object.entries(NODES)) {
    const text = { x: side === "below" ? 0 : 56, y: { side: -4, above: -27, across: -11, below: 62 }[side], "text-anchor": side === "below" ? "middle" : "start" };
    const title = svg("text", { ...text, class: "name" }), note = svg("text", { ...text, y: text.y + (side === "across" ? 33 : 19), class: "about" });
    title.textContent = name; note.textContent = about;
    nodes.append(svg("g", { class: `node ${name}`, "data-node": name, transform: `translate(${x} ${y})` },
      svg("circle", { r: 74, class: "aura" }), svg("circle", { r: 40, class: "ring" }), svg("circle", { r: 48, class: "orbit" }), svg("circle", { r: 40, class: "disc" }),
      svg("path", { d: ICON[name], class: "icon", transform: "translate(-16.8 -16.8) scale(1.4)" }), title, note));
  }
  map.replaceChildren(links, svg("g", { id: "traffic" }), nodes, svg("g", { id: "marks" }));
}
const node = name => document.querySelector(`[data-node="${name}"]`);

function ripple(name, tone, big) {
  if (calm.matches || !NODES[name]) return;
  const [x, y] = NODES[name], ring = svg("circle", { cx: x, cy: y, r: 40, class: `ripple ${tone}` });
  $("traffic").append(ring);
  ring.animate([{ r: "40px", opacity: big ? .9 : .35 }, { r: big ? "92px" : "56px", opacity: 0 }], { duration: big ? 900 : 1500, easing: "cubic-bezier(.2,.7,.3,1)" }).onfinish = () => ring.remove();
}

function mark(name, text, tone) {
  const [x, y] = NODES[name], width = text.length * 8.6 + 22, label = svg("text", { x: 0, y: 5, "text-anchor": "middle" });
  label.textContent = text;
  const g = svg("g", { class: `mark ${tone}`, transform: `translate(${x} ${y - 62})` }, svg("rect", { x: -width / 2, y: -13, width, height: 26, rx: 13 }), label);
  $("marks").replaceChildren(g);
  g.animate([{ opacity: 0 }, { opacity: 1, offset: .12 }, { opacity: 1, offset: .8 }, { opacity: 0 }], { duration: 1900 }).onfinish = () => g.remove();
}

// One comet from a to b. A comet that is turned back comes home again.
async function fly(a, b, tone, speed = 1) {
  const id = LINKS[`${a} ${b}`] ? `${a} ${b}` : `${b} ${a}`, d = LINKS[id];
  if (!d) return;
  const forward = id === `${a} ${b}`, track = document.querySelector(`[data-link="${id}"]`);
  track.classList.add("used");
  if (calm.matches) { await wait(120); return; }
  const parts = [[90, "tail"], [34, "body"], [8, "head"]].map(([size, kind]) => {
    const p = svg("path", { d, class: `comet ${kind} ${tone}` });
    $("traffic").append(p);
    const length = p.getTotalLength();
    p.style.strokeDasharray = `${size} ${length + 200}`;
    const from = forward ? size : -length, to = forward ? -length + (size === 90 ? 40 : 0) : size;
    return p.animate([{ strokeDashoffset: from }, { strokeDashoffset: to }], { duration: 760 / speed, easing: "cubic-bezier(.45,.05,.55,.95)", fill: "forwards" }).finished.then(() => p.remove());
  });
  await Promise.all(parts);
}

async function act(e) {
  const from = lane(e.who), hurry = replay ? 1.6 : queue.length > 3 ? 2.6 : 1;      // requests come faster than they can be shown one by one
  switch (e.kind) {
    case "request":
      await fly(from, e.to, from, 1.25 * hurry);
      if (e.blocked) { ripple(e.to, "Blue", true); mark(e.to, "Blocked", "Blue"); }
      else { ripple(e.to, from, true); if (e.to === "Portal") fly("Portal", "Stores", from, 1.8); }
      return;
    case "alert": await fly("Portal", "Blue", "alarm"); ripple("Blue", "alarm", true); mark("Blue", "Attack detected", "alarm"); return wait(700);
    case "verdict": ripple("Retest", e.confirmed ? "GRC" : "none", true); mark("Retest", e.confirmed ? "Confirmed" : "Rejected", e.confirmed ? "GRC" : "none"); return wait(1100 / hurry);
    case "refused": await fly("Red", "GRC", "Red"); ripple("GRC", "warn", true); mark("GRC", "No evidence yet", "warn"); await fly("GRC", "Red", "warn"); return wait(300);
    case "accepted": await fly("Red", "GRC", "Red"); ripple("GRC", "GRC", true); mark("GRC", "Finding accepted", "GRC"); return wait(700);
    case "patch": await fly("Blue", "Portal", "Blue"); ripple("Portal", "Blue", true); mark("Portal", "Patched", "Blue"); return wait(900);
    case "risk": ripple("GRC", e.level > 3 ? "alarm" : "GRC", true); return wait(350);
    case "message": await fly(from, e.to, from); ripple(e.to, from, true); return wait(150);
    default: ripple(from, from, true); return wait(PERSON[e.who] ? 350 : 120);
  }
}

// Events are played one after the other. When many are waiting, the page catches up by showing the rest at once.
async function play() {
  if (playing) return;
  playing = true;
  while (queue.length) {
    if (!replay && (document.hidden || queue.length > 30)) { queue = []; break; }
    const e = queue.shift();
    seen++; draw();
    await act(e).catch(() => {});
  }
  playing = false; seen = replay ? seen : live?.events?.length || 0;
  if (replay) { replay = null; seen = live?.events?.length || 0; }
  draw();
}

// ---- what stands around it --------------------------------------------------

// The exercise as it stood after the events that the page has shown so far.
function view() {
  const s = live, events = s.events || [], n = Math.min(seen, events.length);
  if (n >= events.length && !replay) return { ...s, events };
  const shown = events.slice(0, n), verdicts = shown.filter(e => e.kind === "verdict").length;
  return { ...s, events: shown, status: "running", step: shown.at(-1)?.step || 0, waiting: null, risk: (s.risk || []).filter(r => r.n <= n), findings: (s.findings || []).slice(0, verdicts), late: true };
}

function lead(s) {
  const last = s.risk?.at(-1), level = last && LEVELS[last.level - 1].toLowerCase(), redlive = s.red_live ? " · Red attacks live from ARTEX" : "", mode = (replay ? "Recording of the last exercise" : s.rehearsal ? "Rehearsal, a script makes the decisions" : "Exercise with people") + redlive;
  const say = (status, headline, detail) => { $("status").textContent = status; $("headline").textContent = headline; $("detail").textContent = detail; };
  if (s.status === "none") say("Ready", "One attack, three systems.", "Start an exercise to follow an attack from Red, through Blue's defence, to the risk that GRC reports.");
  else if (s.status === "starting") say(mode, "Starting Blue and GRC…", "Both begin with empty data. This takes about a minute.");
  else if (s.status === "failed") say("The exercise stopped", "Something went wrong.", s.problem || "");
  else if (s.status === "done") {
    const real = s.findings.filter(f => f.confirmed).length;
    say(s.rehearsal ? "Rehearsal, finished" : "Exercise, finished", `The risk is ${level} again.`, `Red claimed ${s.findings.length} weaknesses. ${real} proved real. It is patched, and the patch was tested. The code still needs its own fix.`);
  } else say(mode, `${DOING[s.step]}.`, level ? `The risk on ${asset(s)} is ${level} now.` : "");
  $("live").hidden = !["running", "starting"].includes(live.status) && !replay;
  $("live").className = replay ? "recording" : ""; $("live").firstElementChild.textContent = replay ? "Recording" : "Live";
  $("replay").hidden = live.status !== "done" || !!replay || playing;
}

function turn(s) {
  const w = s.waiting, box = $("turn"), key = JSON.stringify([w, s.status, !!replay]);
  if (box.dataset.key === key) return;
  box.dataset.key = key; box.className = w ? "wanted" : "";
  if (w) {
    const evidence = w.what.startsWith("confirm evidence") ? w.what.slice(17).split(", ").length : 0;
    box.replaceChildren(h("span", null, `${w.who}'s turn`), h("strong", null, evidence ? `Confirm ${evidence} ${evidence === 1 ? "piece" : "pieces"} of evidence` : w.what[0].toUpperCase() + w.what.slice(1)),
      h("p", { className: "soft" }, `The exercise waits for this decision. Sign in as ${[w.who, ...(w.or || [])].map(n => n.toLowerCase().replaceAll(" ", ".")).join(" or ")}`), h("a", { className: "button", href: w.url, target: "_blank", rel: "noopener" }, `Decide in ${system(w.who)}`));
  } else box.replaceChildren(h("strong", null, "Nobody has to decide now"), h("p", { className: "soft" }, s.status === "done" ? "Every decision is recorded under the name of the person who made it." : "Decisions appear here, with a link to the right screen."));
}

function stations(s) {
  const current = s.status === "running" ? STEPS[s.step - 1]?.[0] : null, waits = s.waiting && system(s.waiting.who), high = s.risk?.at(-1)?.level > 3;
  for (const name of Object.keys(NODES)) {
    const el = node(name), up = s.systems[name.toLowerCase()]?.up;
    el.classList.toggle("now", name === current); el.classList.toggle("waits", name === waits); el.classList.toggle("down", up === false);
    el.querySelector(".about").textContent = up === false ? "Does not answer" : name === waits ? "Waits for a decision" : name === "GRC" && high ? "The risk is high" : name === "Portal" && patched(s) ? "merchant-portal, patched" : NODES[name][2];
  }
  node("GRC").classList.toggle("alarm", high); node("Portal").classList.toggle("shielded", patched(s));
}
const patched = s => (s.events || []).some(e => e.kind === "patch");

function steps(s) {
  const at = s.status === "done" ? 10 : s.status === "none" ? 0 : s.step || 0, box = $("steps");
  if (!box.childElementCount) box.append(...STEPS.map(([l, name]) => h("li", { className: l }, h("i", { "aria-hidden": "true" }), h("span", null, name))));
  [...box.children].forEach((li, i) => {
    li.classList.toggle("done", i + 1 < at); li.classList.toggle("now", i + 1 === at);
    i + 1 === at ? li.setAttribute("aria-current", "step") : li.removeAttribute("aria-current");
  });
}

// The connection that an event used, so that a page opened later shows the same lines as one that watched.
function used(e) {
  const from = lane(e.who), pairs = e.kind === "alert" ? [["Portal", "Blue"]] : ["refused", "accepted"].includes(e.kind) ? [["GRC", "Red"]] : e.to ? [[from, e.to], ...(e.kind === "request" && e.to === "Portal" && !e.blocked ? [["Portal", "Stores"]] : [])] : [];
  for (const [a, b] of pairs) (document.querySelector(`[data-link="${a} ${b}"]`) || document.querySelector(`[data-link="${b} ${a}"]`))?.classList.add("used");
}
function feed(s) {
  const box = $("feed"), events = s.events || [];
  if (events.length < drawn || !events.length) { box.replaceChildren(); drawn = 0; document.querySelectorAll(".link.used").forEach(l => l.classList.remove("used")); }
  if (!events.length) { box.append(h("li", { className: "empty soft" }, "Nothing has happened yet. Every request, alert, message and decision appears here the moment it happens.")); return; }
  if (!drawn) box.replaceChildren();
  const fresh = events.length - drawn < 6 && drawn > 0;
  for (const e of events.slice(drawn)) {
    used(e);
    if (e.kind === "risk") continue;      // the risk has a panel of its own
    const outcome = e.kind !== "request" ? null : h("em", { className: e.blocked ? "stopped" : "" }, e.blocked ? "Blocked" : `Answer ${e.status}${e.to === "Stores" ? e.control ? ", secure copy" : ", vulnerable copy" : ""}`);
    box.prepend(h("li", { className: `${lane(e.who)} ${e.kind}${fresh ? " fresh" : ""}` }, h("time", { dateTime: e.at }, zulu(e.at)), h("b", null, e.to && e.to !== e.who ? `${e.who} → ${e.to}` : e.who), h("span", null, e.what, outcome && " ", outcome)));
  }
  drawn = events.length;
}

function risk(s) {
  const points = s.risk || [], last = points.at(-1), box = $("gauge"), key = JSON.stringify(points);
  $("risk-title").textContent = s.facts?.risk_id && last ? `${s.facts.risk_id} on ${asset(s)}` : "Risk";
  if (box.dataset.key === key) return;
  box.dataset.key = key;
  $("risk").classList.toggle("high", last?.level > 3);
  if (!last) { box.replaceChildren(h("p", { className: "soft" }, "The risk appears once GRC has it in its register.")); return; }
  if (!box.querySelector(".bars")) box.replaceChildren(h("strong", { className: "word" }), h("div", { className: "bars", "aria-hidden": "true" }, LEVELS.map(() => h("i"))), h("ol", { className: "path" }));
  box.querySelector(".word").textContent = LEVELS[last.level - 1];
  [...box.querySelector(".bars").children].forEach((b, i) => b.classList.toggle("on", i < last.level));
  const why = ["Before the attack", "Red's proof counts", "Repair confirmed", "Evasion re-exposes it", "Patch re-validated"];
  box.querySelector(".path").replaceChildren(...points.map((p, i) => h("li", { className: p.level > 3 ? "up" : "" }, h("b", null, LEVELS[p.level - 1]), h("span", { className: "soft" }, why[i] || ""))));
}

function rest(s) {
  const f = s.facts || {}, claims = s.findings || [], none = t => [h("p", { className: "soft" }, t)];
  $("claims").replaceChildren(...(claims.length ? claims.map(c => h("div", { className: "claim" }, h("span", { className: `verdict ${c.confirmed ? "yes" : "no"}` }, c.confirmed ? "Confirmed" : "Rejected"), h("strong", null, c.name), h("p", null, c.reason))) : none("Each claim is tested on the vulnerable store and on a secure copy of it.")));
  const rows = [["Claims by Red", f.claims], ["Proved real", claims.length && s.step > 4 ? claims.filter(c => c.confirmed).length : null], ["Tests that the patch passed", s.step > 5 && f.tests ? `${f.tests_passed} of ${f.tests}` : null], ["Attacks blocked in the retest", s.step > 6 ? f.blocked : null]];
  $("numbers").replaceChildren(...rows.map(([k, v]) => h("div", null, h("dt", null, k), h("dd", null, v == null ? "–" : String(v)))));
  $("rank").replaceChildren(...(f.ranked ? f.ranked.slice(0, 5).map(r => h("li", { className: r.asset === f.asset ? "here" : "" }, h("span", null, r.asset), h("span", { className: "soft" }, `Tier ${r.tier}`))) : [h("li", { className: "empty soft" }, "Red reads GRC's asset list in the first step.")]));
  for (const [name, x] of Object.entries(s.systems)) for (const a of document.querySelectorAll(`[data-system=${name}]`)) { a.href = x.url; a.target = "_blank"; a.rel = "noopener"; a.classList.toggle("down", x.up === false); a.title = x.up === false ? "Does not answer" : ""; }
  const ev = f.evasion, yn = b => b === true ? "yes" : b === false ? "no" : "\u2013";
  $("evasion-box").hidden = !ev;
  if (ev) $("evasion").replaceChildren(
    h("table", { className: "variants" },
      h("tr", null, h("th", null, "Adapted attack"), h("th", null, "Steals data (unpatched)"), h("th", null, "Network sensor"), h("th", null, "Virtual patch")),
      ...ev.variants.map(v => h("tr", null, h("td", null, v.name), h("td", null, yn(v.leaks)),
        h("td", { className: v.seen ? "ok" : "stopped" }, v.seen ? "alerted" : "missed"),
        h("td", { className: v.waf_blocked ? "ok" : "stopped" }, v.waf_blocked ? "blocked" : "let through")))),
    h("p", { className: "soft" }, (ev.hardened ? "Blue hardened the sensor live, so it now catches the variant it first missed. " : "") +
      (!ev.held ? "A variant slipped past containment, so GRC flags residual risk for review."
        : ev.rose ? `The patch blocked every adapted attack; GRC still raises residual risk to ${ev.residual} on the renewed activity, until the team re-validates the patch.`
        : "The patch blocked every adapted attack, so GRC leaves residual risk unchanged.")));
  $("report").hidden = !live.report || live.status !== "done";
  $("new").disabled = live.status === "starting";
}

function draw() { if (!live) return; const s = view(); lead(s); turn(s); stations(s); steps(s); feed(s); risk(s); rest(s); clock(); }

function clock() {
  if (!live?.started_at || replay) { $("clock").textContent = ""; return; }
  const t = Math.max(0, Math.floor((Date.now() - Date.parse(live.started_at)) / 1000)), two = n => String(n).padStart(2, "0");
  $("clock").textContent = `${two(Math.floor(t / 60))}:${two(t % 60)}`;
}

function take(s) {
  const first = !live, id = s.started_at || s.status;
  live = s;
  const events = s.events || [];
  if (first) seen = events.length;      // what happened before the page was opened is listed, not acted out
  else if (id !== run) { queue = []; seen = replay ? seen : 0; replay = null; }
  run = id;
  for (const [name, x] of Object.entries(s.systems)) { if (beats[name] != null && x.beat > beats[name] && x.up) ripple(({ grc: "GRC", red: "Red", blue: "Blue" })[name], "beat"); beats[name] = x.beat; }
  if (!replay) { queue = events.slice(seen); if (queue.length) play(); }
  draw();
}

function listen() {
  const source = new EventSource("/api/stream");
  source.onmessage = m => take(JSON.parse(m.data));
  source.onerror = () => { $("status").textContent = "The Command Center does not answer. Is ./purple.py console still running?"; $("live").hidden = true; if (source.readyState === 2) setTimeout(listen, 2000); };
}
$("replay").onclick = () => { replay = true; seen = 0; drawn = 0; queue = [...live.events]; scrollTo({ top: 0 }); play(); };
$("new").onclick = () => { $("ask-problem").textContent = ""; $("ask").showModal(); };
$("cancel").onclick = () => $("ask").close();
for (const b of document.querySelectorAll("[data-mode]")) b.onclick = async () => {
  try {
    const r = await fetch("/api/start", { method: "POST", headers: { "Content-Type": "application/json", "X-Command-Center": "1" }, body: JSON.stringify({ mode: b.dataset.mode, red: $("red-live").checked }) });
    if (!r.ok) throw new Error((await r.json()).detail);
    $("ask").close();
  } catch (e) { $("ask-problem").textContent = `Not started: ${e.message}.`; }
};
buildMap(); listen(); setInterval(clock, 1000);
