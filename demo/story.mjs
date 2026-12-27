// Records the integrated demo: it replays the last exercise on the Command Center (8400), step by step, with
// Egyptian-Arabic/English (franco) narration. Started by demo/run.sh, which also makes the video and captions.
// The Command Center must be running (./purple.py console) with a finished exercise in out/. Nothing is re-run here;
// the page animates its own recorded events, so the demo is deterministic and does not touch the live stack.
import { spawn } from "node:child_process";
import { writeFileSync, writeFile } from "node:fs";
const [,, url, out] = process.argv, sleep = ms => new Promise(r => setTimeout(r, ms)), FAST = process.env.FAST === "1";
const chrome = spawn("chromium", ["--headless=new", "--remote-debugging-port=9377", `--user-data-dir=${out}/profile`, "--no-first-run", "--hide-scrollbars", "about:blank"], { stdio: "ignore" });
let page; for (let i = 0; i < 80 && !page; i++) { await sleep(200); try { page = (await (await fetch("http://127.0.0.1:9377/json")).json()).find(t => t.type === "page"); } catch { /* not up yet */ } }
const ws = new WebSocket(page.webSocketDebuggerUrl); await new Promise(r => ws.onopen = r);
let n = 0; const wait = new Map(), errors = [], frames = [], lines = [];
const cmd = (method, params = {}) => new Promise(r => { wait.set(++n, r); ws.send(JSON.stringify({ id: n, method, params })); });
ws.onmessage = m => {
  const d = JSON.parse(m.data);
  if (d.id) return wait.get(d.id)(d.result ?? d.error);
  if (d.method === "Page.screencastFrame") { const name = `${String(frames.length).padStart(6, "0")}.jpg`; cmd("Page.screencastFrameAck", { sessionId: d.params.sessionId }); frames.push([name, d.params.metadata.timestamp]); writeFile(`${out}/frames/${name}`, Buffer.from(d.params.data, "base64"), () => {}); }
  if (d.method === "Runtime.exceptionThrown") errors.push(d.params.exceptionDetails.exception?.description);
};
const js = async e => { const r = await cmd("Runtime.evaluate", { expression: e, awaitPromise: true, returnByValue: true }); if (r.exceptionDetails) throw new Error(`${r.exceptionDetails.exception?.description}\nin ${e}`); return r.result?.value; };
const until = async (e, seconds = 10) => { for (const end = Date.now() + seconds * 1000; Date.now() < end;) { if (await js(e).catch(() => false) === true) return; await sleep(80); } throw new Error(`never became true: ${e}`); };
const q = JSON.stringify;
const say = async text => { const line = [Date.now() / 1000, text]; lines.push(line); console.log("-", text); await sleep(FAST ? 40 : 1700 + text.split(" ").length * 300); line.push(Date.now() / 1000); };

let failed = null;
try {
  for (const d of ["Runtime", "Page", "DOM"]) await cmd(`${d}.enable`);
  await cmd("Emulation.setDeviceMetricsOverride", { width: 1280, height: 720, deviceScaleFactor: 1, mobile: false });
  const { frameTree } = await cmd("Page.getFrameTree");
  const card = body => cmd("Page.setDocumentContent", { frameId: frameTree.frame.id, html: `<!DOCTYPE html><body style="margin:0;height:720px;display:grid;place-content:center;justify-items:center;text-align:center;background:radial-gradient(60% 60% at 50% 35%,#1a1430,#08070d);font:22px Geist,system-ui,sans-serif;color:#f3f0fa">${body}` });
  if (!FAST) await cmd("Page.startScreencast", { format: "jpeg", quality: 82, everyNthFrame: 3, maxWidth: 1280, maxHeight: 800 });

  await card(`<h1 style="font-size:40px;margin:0 0 10px;letter-spacing:.01em">Purple Ledger</h1><p style="font-size:19px;margin:0;color:#cbbcff">Red, Blue &amp; GRC &mdash; one closed-loop exercise &middot; CNC 418 &middot; 411 &middot; 419</p>`);
  await say("Da el Command Center bta3 Purple Ledger. ARTEX (Red), VIGEX (Blue) w LEDGEX (GRC) — talat systems shaghaleen fe nafs el wa2t, w el shasha di bet-drive w bet-visualize el exercise kollo.");
  await say("Kol el data synthetic, w kol decision mohem beyetakhed fe Blue aw GRC ta7t esm 7a2ee2y. Dilwa2ti han-replay akher exercise etsagelt, step be step.");

  await cmd("Page.navigate", { url });
  await until(`typeof live!=='undefined'&&!!live&&live.status==='done'&&!!live.events&&live.events.length>0`, 40);
  await js(`for(let i=1;i<100000;i++)clearInterval(i)`);                 // stop the clock timer so it cannot churn the DOM mid-animation
  if (errors.length) throw new Error(`console error: ${errors[0]}`);
  const steps = await js(`live.events.map(e=>e.step)`);
  if ([1,2,3,4,5,6,7,8,9].some(k => !steps.includes(k))) throw new Error(`missing steps: have ${[...new Set(steps)]}`);

  await js(`replay=true;seen=0;drawn=0;document.querySelectorAll('.link.used').forEach(l=>l.classList.remove('used'));document.getElementById('traffic').replaceChildren();document.getElementById('marks').replaceChildren();draw();scrollTo(0,0);`);
  await sleep(500);

  const FR = [
    "Awel haga, LEDGEX (GRC) beyedy el context: el assets w el risk. Red beye2ra el asset list 3ashan ye3raf yehagem eh el awel.",
    "ARTEX (Red) beyhagem el merchant portal, w el request bta3o shayel el exercise ID fe header.",
    "El Suricata sensor beyshoof el traffic 3al el wire, w VIGEX (Blue) beyekshef el attack w beyeftah incident.",
    "Retest mosta2el beyecheck el claims bta3et Red 3ala copy vulnerable w copy secure, 3ashan ne2arrar eh elly 7a2ee2y.",
    "El finding el mu2akkad beyewsal GRC, w el residual risk beyetla3 High 3ala tool.",
    "Blue beyhot virtual patch 3al el portal 3ashan ye2fel el weakness.",
    "El patch byetestet tany — el attacks kollaha etblockit.",
    "Round el evasion: Red beyghayyar el encoding 3ashan yefoot. El patch beyblock kollaha, bas el sensor fawwat variant — Blue zawwad rule w reload el sensor live le7ad ma mesko.",
    "GRC beyra2'i el risk: lamma el patch etvalidate, el residual risk byenzel, w fi after-action review byetkateb.",
  ];
  for (let k = 1; k <= 9; k++) {
    const a = steps.findIndex(s => s === k); let b = steps.findIndex(s => s > k); if (b < 0) b = steps.length;
    const playing = js(`(async()=>{for(let i=${a};i<${b};i++){seen=i+1;draw();await act(live.events[i]);}})()`);
    await say(FR[k - 1]);
    await playing;
    if (k === 5 || k === 9) { await js(`document.getElementById('risk').scrollIntoView({block:'center'})`); await sleep(FAST ? 20 : 650); await js(`scrollTo(0,0)`); }
  }

  await js(`replay=null;seen=live.events.length;drawn=0;draw();`);
  await js(`document.getElementById('risk').scrollIntoView({block:'center'})`); await sleep(FAST ? 20 : 900);
  await say("Keda el finding et-tab3 men el awel le el akher 3abr el talat systems: el risk tele3 3al el proof bta3 Red, w nezel 3al el evidence bta3 Blue — kollo men Command Center wa7da. Da Purple Ledger.");
} catch (e) { failed = e; } finally {
  if (!FAST) await cmd("Page.stopScreencast"); const end = Date.now() / 1000; ws.close(); chrome.kill();
  if (!failed && !FAST) {
    writeFileSync(`${out}/frames/list.txt`, "ffconcat version 1.0\n" + frames.map(([f, t], i) => `file ${f}\nduration ${Math.max(.001, (frames[i + 1]?.[1] ?? end) - t).toFixed(3)}`).join("\n") + `\nfile ${frames.at(-1)[0]}\n`);
    writeFileSync(`${out}/seconds`, String((end - frames[0][1]).toFixed(1)));
    const start = frames[0][1], time = s => new Date(Math.max(0, s - start) * 1000).toISOString().slice(11, 23).replace(".", ",");
    writeFileSync(`${out}/captions.srt`, lines.map(([t, text, stop], i) => `${i + 1}\n${time(t)} --> ${time(stop)}\n${text}\n`).join("\n"));
  }
}
if (failed) { console.error("FAILED:", failed.message); process.exit(1); }
console.log(`The integrated demo passed: ${lines.length} scenes.`);
