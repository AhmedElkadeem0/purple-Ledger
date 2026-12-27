# Purple Ledger — demo video scripts

Four screencast scripts: one per course (ARTEX / VIGEX / LEDGEX) and one for the integrated closed loop.
Each is shoot-ready: **[SCREEN]** is what to show, plain text is the narration to read. Aim for the stated length;
speak slowly and pause on each result so it is readable on video. Record at 1080p, hide any `.env` / token values.

Logins for the standalone and integrated screens: `./purple.py logins` (they stay the same).
Blue analyst password (do not read it aloud or show it): `cat ~/blue-soc-411/out/blue-login.txt`.

---

## 1. ARTEX — Red Team (CNC 418) · target ~2:30

**[SCREEN] Terminal, ARTEX repo.**
> This is ARTEX, our Red Team platform for CNC 418. It attacks web, LLM and mobile targets, proves each finding, and exports it for the Blue Team and GRC. Everything runs on an isolated, internal-only Docker lab with no published ports.

**[SCREEN] Run `./capstone/stack.sh up`, then `./capstone/stack.sh status`.**
> One command brings up ARTEX and all three lab targets, which cover the four CNC 418 domains. Status shows the ARTEX URL and the target container addresses — all on the internal lab subnet.

**[SCREEN] Browser `http://localhost:8787`. Open the target list, start a task against the vulnerable store.**
> The agent plans an attack against the vulnerable store. Here it finds an unauthenticated SQL injection in the catalogue search.

**[SCREEN] Open the finding. Show the evidence: the request, the response, the reproduction steps.**
> Every finding carries its own evidence: the exact request, the answer, and the steps to reproduce it. A finding is not a guess — it is proof.

**[SCREEN] Show the allowlist / scope control (sandbox/labscope) and the JSON/SARIF export + the GRC bridge.**
> Two safety controls matter for the capstone. First, a hard-coded target allowlist compiled into the binary: ARTEX refuses any address outside the lab subnet, even if asked. Second, every verified finding exports as JSON and SARIF 2.1.0, and the GRC bridge hands it straight to the risk platform.

> That is the Red half: find, prove, export — safely and inside scope.

---

## 2. VIGEX — Blue Team (CNC 411) · target ~3:00

**[SCREEN] Terminal, Blue repo. Run `docker compose up --build`.**
> This is VIGEX, our Blue Team pipeline for CNC 411. It is vendor-agnostic: it reads logs from FortiGate, Cisco, Suricata, Windows and Linux, normalises them into one schema, and detects multi-stage attacks with rules and a model.

**[SCREEN] Browser `http://127.0.0.1:8411`, sign in. Show the empty Incidents and Log sources pages.**
> This is the analyst screen. Right now it is quiet. Let me show that it really aggregates five different log sources, not just one.

**[SCREEN] Second terminal. Run `python3 -m lab.attack ad`, then `linux`, then `cisco`, then `fortinet`, pausing after each.**
> I will run one attack from each source on demand. Kerberoasting on Active Directory… a privilege escalation on Linux… ARP poisoning seen by Cisco… and a DNS tunnel seen by FortiGate. Each is parsed in its own vendor format.

**[SCREEN] Refresh the Log sources page — show the per-source counts rising.**
> The Log sources page shows all four arriving within seconds — Windows, Linux, Cisco and FortiGate — on top of Suricata network traffic. That is the aggregation the brief asks for.

**[SCREEN] Open one incident. Show the explanation, the ATT&CK technique, and the SHAP factors.**
> Every alert is explained: which rule matched, how each measured value moved the score, and the raw log lines. No black box.

**[SCREEN] Show the evaluation page (confusion matrix, precision/recall/F1).**
> On a labelled synthetic test set the pipeline reaches precision 0.99 and recall 0.96. We are honest about limits: on real recorded Windows attacks it flags fewer, and the report says so.

**[SCREEN] Open an incident with a containment action; show the approval gate.**
> Containment goes through a safety gate. A high-risk action on a critical asset always waits for a person, and some targets are refused even if a person approves.

> That is the Blue half: aggregate, detect, explain, contain — with a human in the loop.

---

## 3. LEDGEX — GRC (CNC 419) · target ~2:30

**[SCREEN] Terminal, GRC repo. Run `./run.sh`.**
> This is LEDGEX, our GRC platform for CNC 419. It owns the asset register, holds the evidence, and turns what Red and Blue do into risk the business can read.

**[SCREEN] Browser `http://127.0.0.1:8419`, sign in. Show the risk register and an asset profile with its tier.**
> Each asset has a criticality tier and recovery targets — RTO and WRT within the maximum tolerable downtime. These profiles are what Blue weights its alerts by.

**[SCREEN] Second terminal: `./run.sh samples attack`. Refresh the register.**
> When Red proves an attack, the matching risks rise. Here two risks move up.

**[SCREEN] Show that a finding needs evidence + CISO confirmation before it is accepted.**
> GRC does not take anyone's word for it. A finding is refused until an analyst enters evidence and a CISO confirms it. Governance, not guesswork.

**[SCREEN] `./run.sh samples containment`, then `./run.sh samples fix`. Refresh after each.**
> When Blue contains the attack, only the risk that was actually repaired falls — revoking one grant does not fix the portal. And a reported repair changes nothing until an independent retest is confirmed.

**[SCREEN] Show the resilience view (RTO/WRT/MTD) and a generated after-action review.**
> Finally, resilience: recovery targets against tolerable downtime, and an after-action review an analyst writes and a CISO approves.

> That is the GRC half: assets, evidence, risk and resilience — evidence-driven, with approvals.

---

## 4. Integration — the closed loop (bonus) · target ~3:30

**[SCREEN] Terminal. Run `./purple.py console`. Open `http://127.0.0.1:8400`.**
> Now all three together. This is the Command Center. It drives one attack through Red, Blue and GRC and shows it moving between them live.

**[SCREEN] Press "New exercise". Choose "Red attacks live from ARTEX". (Mention "Rehearsal" exists for a scripted run.)**
> I will tick "Red attacks live from ARTEX", so the attack leaves ARTEX's own container on the lab network — not a replay. GRC starts the loop by publishing its assets.

**[SCREEN] Watch steps 1–3 light up on the map.**
> GRC publishes the assets. ARTEX attacks the portal. Suricata sees it on the wire and Blue opens an incident — and notice Blue detected it from the network, not from any message Red sent it. The two channels stay separate.

**[SCREEN] Steps 4–5. Follow one finding; show the independent retest and GRC accepting it.**
> Red's claim is retested by someone else: it must reproduce exactly and must fail on the secure build. Once an analyst enters evidence and the CISO confirms, GRC accepts the finding and the risk rises to high.

**[SCREEN] Steps 6–7. Blue approves the virtual patch; retest; risk falls.**
> A Blue analyst approves a virtual patch. It stays only because Blue's tests prove it. The attack is retested, a person confirms, and GRC lowers the risk back to moderate.

**[SCREEN] Step 8, the evasion round. Show a variant the sensor misses, then the live reload.**
> Then the closed loop. Red re-runs the attack with its encoding changed to evade detection. The patch blocks every variant, but the sensor misses one — so Blue adds a rule and reloads the sensor live until it catches it too. GRC raises residual risk in real time while the attack is renewed.

**[SCREEN] Step 9. Show the after-action review; then open `./purple.py report` output.**
> An analyst writes the after-action review and the CISO approves it. One finding has now travelled through all three systems and back, with evidence at every step.

**[SCREEN] Optional: show the integration report PDF and the two contract test suites passing.**
> The whole exchange follows a small, strict contract — one finding ID, one exercise ID, UTC everywhere — covered by 14 contract checks and 17 fault checks. That is Purple Ledger: three projects, one closed loop.
