# Purple Ledger: Red, Blue and GRC as one exercise

This connects our three course projects. Each one stays in its own repository and still works alone.

| System | Repository | Part in the exercise |
|---|---|---|
| **ARTEX**, Red (CNC 418) | [artex-capstone](https://github.com/AhmedElkadeem0/artex-capstone) | finds and proves attacks |
| **VIGEX**, Blue (CNC 411) | [AI-Augmented-Blue-Team-Pipeline](https://github.com/AhmedElkadeem0/AI-Augmented-Blue-Team-Pipeline) | detects them, patches, reports |
| **LEDGEX**, GRC (CNC 419) | [AI-Powered-GRC-Resilience-Platform](https://github.com/AhmedElkadeem0/AI-Powered-GRC-Resilience-Platform) | owns the assets, evidence and risk |

```mermaid
flowchart LR
  GRC[GRC<br>assets, evidence, risk]
  RED[(Red's findings<br>and evidence)]
  ATT[Attacker<br>replays Red's requests]
  FW[merchant-portal<br>Blue's firewall]
  STORE[Vulnerable store]
  SAFE[Secure build<br>of the store]
  SENSOR[Suricata]
  BLUE[Blue<br>detects and patches]
  TEST[Independent retest]
  GRC -- "API-01 assets" --> BLUE
  GRC -- "API-01 assets" --> RED
  RED --> ATT -- "API-02 exercise ID" --> FW --> STORE
  FW -.-> SENSOR -- alerts --> BLUE
  RED --> TEST --> STORE
  TEST --> SAFE
  TEST -- "API-03 confirmed finding" --> GRC
  TEST -- "API-03 confirmed finding" --> BLUE
  BLUE -- "virtual patch" --> FW
  BLUE -- "API-04 incident" --> GRC
```

## Run it

You need Docker, Python 3.11 or newer, and the three repositories next to this folder as `artex-capstone`, `blue-soc-411` and `grc-419`. Red's stack must be running with its store lab (`capstone/stack.sh up` in Red's repository), with at least one finding that Red verified.

```sh
./purple.py console            # the Command Center on http://127.0.0.1:8400
./purple.py logins             # usernames and passwords for the Blue and GRC screens. They stay the same
```

Open the Command Center and press **New exercise**. It empties and starts Blue and GRC, then follows the attack through all systems. Choose *With people* to make the decisions yourselves, or *Rehearsal* to let a script make them in their names. When somebody has to decide, the page says who, and links to the right screen. The decision itself is made in Blue or GRC, under that person's login.

The map moves only when something happens: a request, an alert, a message, a decision, or a system that answers its health check. A request appears when it is answered, and the page then shows the events one after the other, so it can be a few seconds behind. *Watch it again* plays the events of a finished exercise once more and is marked as a recording. Open pages in Blue and GRC update by themselves.

The same works in a terminal: `./purple.py new`, or `./purple.py new --rehearse`, then `./purple.py report`. `./purple.py reset` deletes this stack's data.

**Red attacks live.** Tick *Red attacks live from ARTEX* in the start dialog (or add `--red-live`) and step 2 changes: instead of a replay from the lab's attacker machine, the attack leaves ARTEX's own container on the lab network and reaches the portal on its lab-side address. The sensor watches both of the portal's network cards, so it sees the Red Team itself as the source (`172.27.0.2`), tags the alert with the exercise ID that rides Red's request, and Blue opens the incident from Red's real traffic. Everything after — retest, finding to GRC, patch, risk — is unchanged. The payloads are still Red's verified ones; to have ARTEX's agent plan the attack in the moment, assign a task in the ARTEX UI against `http://172.27.0.10:8480` with an intercept rule that adds the `X-Exercise-Run-ID` header, and the same pipeline picks it up.

Blue and GRC share one bright look. The Command Center is dark, like a big screen in a control room. `BLUE_REPO` and `GRC_REPO` in `.env` say which copy of each repository is used.

## What happens

1. GRC publishes ten assets. Blue loads them when it starts. Red's own GRC client reads them too and ranks them by importance. The ranking does not choose the target of this exercise: Red's proof was recorded earlier, on merchant-portal.
2. Red's recorded requests are sent again through the portal, one after the other, each with the exercise ID.
3. Suricata raises alerts, and Blue opens an incident with an explanation.
4. Red's claims are tested by someone else. The attack must give exactly the answer that Red recorded, and must **not** work on the secure build of the same store.
5. GRC refuses the finding until an analyst has entered evidence and a CISO has confirmed it. Then the risk rises.
6. A Blue analyst approves a virtual patch. It stays only if Blue's tests prove it.
7. The attack is tested again from another machine. After a person confirms the result, GRC lowers the risk.
8. **Closed-loop evasion round.** Red re-runs the same attack with its encoding changed (inline comments, newlines, mixed case) to slip past the defences. Each variant still steals data from an unpatched copy, but the virtual patch blocks them all. The network sensor misses the newline variant, so Blue adds a rule and reloads the sensor live until it catches it too. GRC raises residual risk in real time on the renewed attack, until the patch is re-validated.
9. An analyst writes the after-action review, and a CISO approves it.

## Shared rules

| Subject | Rule |
|---|---|
| Finding ID | One UUID in all systems, made from Red's own number (`RED-T1-F0001`), which Blue's copy carries as `red_reference` |
| Exercise ID | A UUID, sent as the header `X-Exercise-Run-ID`. It links records. No detection rule reads it |
| Asset | The `asset_id` in GRC's register. The lab uses the register's addresses, so `10.10.0.20` is `merchant-portal` everywhere |
| Time | UTC. A finding's `verified_at` is the time of the independent retest, not of Red's own check |
| Evidence | Each reference has one purpose: a step that was seen, a repeated attack, or a check of the whole finding |
| Repeats | Sending a message twice stores it once. A changed message with a known ID is refused |

The messages follow `finding.v1.json` in the GRC repository, and `findings.schema.json` and `incident.schema.json` in the Blue repository. [contract.py](contract.py) builds them and names what had to be adapted.

## Result with Red's findings of 2026-12-26

| Finding | Red | Retest | Reason |
|---|---|---|---|
| SQL injection in the catalogue search | verified | **confirmed** | Three attacks repeat exactly and fail on the secure build |
| SSRF in the preview | verified | **rejected** | The address that Red fetched is one the store allows on purpose. The secure build gives the same answer |

## When something fails

```sh
python3 -m unittest tests.test_contract      # 14 checks, no services needed
python3 tests/failures.py                    # 17 checks on the running stack, after a run
```

The second one covers repeated, changed and malformed messages, wrong tokens, self-approval, an outage of GRC and an outage of Blue. It adds incidents, so reset afterwards.

## Limits

- The attack is a replay of what Red's agent did earlier. The agent itself does not attack during the exercise.
- Blocking the attacker's address is simulated. The virtual patch is real, but covers one weakness on one path, so the store still needs a code fix.
- In the evasion round, detection is signature-based: the network sensor is hardened live to cross comments and newlines, but a fundamentally different technique could still evade it. The patch is the enforcement point that holds. GRC raises residual risk on renewed activity because Blue's alerts do not tell it the attempts were blocked; the team re-validates with the step-7 workflow.
- GRC therefore shows no proven time to contain. The time to detect is close to zero because Suricata recognises the first attack request by a written rule.
- The secure build exists because this is a lab. For a real application, the retest would need another way to tell a weakness from allowed behaviour.
- Alerts from Blue's patch test and from the verifier are switched off by address. An attacker on one of those two machines would not be seen here.
- After an outage of GRC, a person has to import Blue's saved reports. Blue does not send them again.
- If a later run finds the rules or the store changed, the retest rejects the finding. It never guesses.

The font in `console/` is Geist, under the SIL Open Font License.

All data is synthetic, and the attack tools accept only lab addresses.
