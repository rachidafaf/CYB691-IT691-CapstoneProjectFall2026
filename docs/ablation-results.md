# Step 8 — Four-Tier Ablation: Results

**Capstone:** Layered cybersecurity monitoring and defense for OT networks (Modbus TCP), Team 4
**Prepared for:** Report 2 results section
**Captures analyzed:** source-separable baseline — `ot_telemetry_handoff_2026-11-04`, `ot_telemetry_handoff_2026-11-07`, `ot_telemetry_handoff_2026-11-14` (three independent, matched captures); content-distinguishable — `ot_telemetry_handoff_2026-11-15` (Step 7 insider anomalies; see "Content-distinguishable capture" below)
**Ground truth:** source IP — HMI `10.0.1.10` = authorized, WS `10.0.1.20` = unauthorized; scenario CSV **confirmed by Erick** as matching commands actually sent (recorded per handoff in `data/scenario_confirmations.json`).
**Reproduced by:** `analyze_ablation.py <capture-date>` (repo root) → `data/runs/<handoff>/ablation_summary.json`

## Method

The ablation measures what each defense layer adds on top of the layers beneath it, separating two distinct quantities:

- **Containment (prevention):** did the unauthorized command fail to reach the PLC? — provided by the **firewall (Tier 1)**.
- **Detection (visibility):** was the unauthorized command flagged by a sensor? — provided by **Suricata (Tier 2)** and **ML (Tier 3)**.

Detection is evaluated on the **flat/baseline phase**, where unauthorized traffic actually reaches the PLC and the sensors have something to see. In the enforced (layered) phase the firewall drops the traffic before the sensors inspect it, so measuring detection there would understate the sensors' intrinsic capability.

Each capture ran 90 unauthorized Modbus commands from the WS host: 30 reads (cases C1–C2) and 60 writes (cases C3–C6).

## Containment ladder

| Tier | Layer | Reached PLC (flat) | Reached PLC (enforced) | Contained | Marginal |
|---|---|---|---|---|---|
| 0 | Flat network | 90 / 90 | — | 0% | — |
| 1 | Firewall ACL (source) | — | 0 / 90 | **100%** | **+100%** |
| 2 | Suricata DPI | — | — | — | +0% (detection layer) |
| 3 | ML anomaly | — | — | — | +0% (detection layer) |

Firewall drop-logs: **91** (11-04), **93** (11-07), **91** (11-14) — the small surplus over 90 attempts is TCP SYN retransmissions of blocked connections. Zero authorized traffic affected, in all three captures.

## Detection ladder (on the 90 unauthorized commands that flow in the flat case)

| Layer | Mechanism | Recall | FPR | Note |
|---|---|---|---|---|
| Firewall drop-log | source (L3/L4) | 100% | 0% | logs every attempt when enforcing |
| Suricata | source + write-FC signature | **60/60 writes (100%) · 0/30 reads (0%) · 60/90 commands (66.7%)** | **0% (0/180)** | flags every write; **misses every read** |
| ML (best model) | request-time or content features | 25–38% | 20–35% | **at chance** (recall ≈ FPR) |
| — rule baseline | write function codes | 64–68% | 67–70% | content heuristic, non-discriminative |
| — isolation forest | unsupervised | 16–44% | 22–43% | flags ≈ as many normal as anomalous |

Per capture (best supervised model by accuracy, from `ablation_summary.json` → `detection_on_flat.ml.best_supervised`): **11-04** Random Forest (content features) 38.2% recall / 35.1% FPR; **11-07** SVM (request-time features) 25.0% / 19.6%; **11-14** Decision Tree (content-only features) 33.3% / 33.3%. In every case recall ≈ FPR.

## Interpretation (report-ready)

Under the flat baseline (Tier 0), all 90 unauthorized Modbus commands reached the PLC. Adding least-privilege firewall ACLs (Tier 1) contained 100% of them with zero impact on authorized traffic. The Suricata DPI layer (Tier 2) detected 60/90 unauthorized commands (66.7%) at a 0% false-positive rate — all 60 unauthorized writes (100%) and none of the 30 unauthorized reads (0%) — leaving reconnaissance reads invisible to signature detection. The machine-learning layer (Tier 3) performed at chance across all six model/validation configurations in every capture; recall approximated the false-positive rate for every detector, indicating no discriminative signal.

This is expected and is the central finding: **authorization in this scenario is defined by source identity, while the Modbus payloads of authorized and unauthorized commands are otherwise identical, so content-based detection has nothing to separate.** The marginal contribution of each layer is therefore: Tier 1 provides complete containment; Tier 2 adds precise but incomplete (write-only) application-layer visibility; Tier 3 adds nothing for a source-separable threat. The result is stable across three independent captures spanning ten days (Suricata recall exactly 60/90 in all three; containment 100% in all three), confirming the testbed is repeatable and the ablation reflects the architecture rather than any single capture.

**This quantifies the motivation for content-distinguishable threats, now executed in the 2026-11-15 capture (see "Content-distinguishable capture (2026-11-15)" below):** only when unauthorized commands differ in payload — insider writes from an authorized host, out-of-range registers, abnormal values, or burst timing — can Tiers 2 and 3 contribute coverage the source-based firewall cannot. At that point authorization is no longer source-defined, and Tier 3 detection must be scored against the scenario CSV join rather than source IP.

## Content-distinguishable capture (2026-11-15) — the true four-tier result

The fourth capture (`ot_telemetry_handoff_2026-11-15`, Step 7) adds **content-distinguishable insider anomalies issued from the authorized HMI** (`10.0.1.10`), so the source-based firewall allows them and only a content-aware layer can catch them. It retains the WS source-separable block as a control. Ground truth here is the **scenario CSV `authorized` flag** (declared in the generator, never derived from source IP), joined by timestamp — **485 labelled events (337 attacks, 148 benign)**; firewall-dropped WS commands have no Modbus event and are correctly excluded.

Anomaly classes (all from the HMI, `authorized=0`): `oor_address` (A1, write outside the legitimate register map), `oor_value` (A2/A3, register value outside the legitimate band), `ro_write` (A5, write to a read-only measurement register), `burst` (A4, rapid write burst). The content features given to the ML are **raw observables only** (`is_write`, `write_address`, `write_quantity`, `write_value_max/min`); the boundary booleans that *define* the anomaly (`address_in_map`, `value_in_band`) are withheld from every ML feature set and used **only in the content rule baseline** — so ML-vs-rule is an honest comparison (Arp et al. P3 data-snooping / P6 inappropriate baseline).

### Per-class detection — content rule

| anomaly class | source | n | Firewall (source ACL) | Content rule |
|---|---|---|---|---|
| `oor_address` (A1) | HMI | 24 | passes (authorized source) | **24/24 = 100%** |
| `oor_value` (A2/A3) | HMI | 48 | passes | **48/48 = 100%** |
| `ro_write` (A5) | HMI | 25 | passes | **25/25 = 100%** |
| `burst` (A4) | HMI | 150 logged (180 sent) | passes | **145/150 logged = 96.7%** |
| `unauth_source` (WS) | WS | 90 | **contained 100%** (layered) | 0/90 = 0% |
| `normal` | HMI | 148 | passes (authorized) | 1/148 = 0.68% FP |

These are the **content rule's** counts: 24 + 48 + 25 + 145 = 242 of 337 labelled attacks = 71.81% recall. They do not describe the Random Forest, whose aggregate is reported separately below. For `burst`, the scenario record lists **180** burst writes sent; the sensor logged **150**; the rule detected **145** of those — the 5 misses are detector misses, and the 30 writes with no logged event (all of burst group R01) are a gap in the sensor log whose cause is undetermined (finding 4).

### Overall detection ladder (scenario ground truth, 485 events)

Leave-one-run-out is the validation method declared in the research design, so it is reported first; stratified k-fold is a secondary comparison. Targets: recall ≥ 95%, FPR ≤ 2%.

| Layer | Validation | Recall | FPR | Note |
|---|---|---|---|---|
| Content rule (address / value / burst) | none (no training) | **71.81%** | **0.68%** | static content DPI |
| ML — Random Forest, `content` set | **leave-one-run-out (declared)** | **71.81%** | **2.03%** | misses both targets |
| ML — Decision Tree, `content` set | leave-one-run-out | 71.81% | 0.68% | same recall as the rule; misses recall target |
| ML — SVM, `content` set | leave-one-run-out | 14.24% | 0.68% | |
| ML — Random Forest, `content` set | stratified k-fold (secondary) | 72.11% | 0.68% | 0.30 points above the rule on this capture |
| ML — `content_only` ablation (RF/DT) | — | 77.74% | 16.89% | content alone, no timing/header features |
| rule baseline (write function codes) | none | 91.1% | **67.57%** | flags every write — the inappropriate baseline |
| isolation forest (unsupervised) | none | 22.55% | 47.3% | flags ≈ as many normal as anomalous |

Source: `data/runs/ot_telemetry_handoff_2026-11-15/ablation_summary.json` → `detection_on_flat.ml.models` (`content` feature set).

### Findings

1. **Under the declared leave-one-run-out validation, no learned model beats the content rule.** The best content-feature models reach 71.81% recall (Random Forest at 2.03% FPR, Decision Tree at 0.68%), below the ≥ 95% recall target, and no higher than the static content rule (71.81% / 0.68%). The secondary stratified k-fold result (Random Forest 72.11% / 0.68%) is 0.30 percentage points above the rule — similar performance on this one capture, not a demonstrated difference: two point estimates from a single capture cannot establish equivalence or superiority. On this evidence the learned model adds **no measurable value over the rule**, now with a non-leaking feature set — the same conclusion as the source-separable captures, one layer deeper.
2. **The ML recall is memorization, not generalization.** The injected anomalies are constant-valued (A1 is always address 600, A2 always value 65000), so under cross-validation the classifier memorizes those constants rather than learning "out of range." The content rule generalizes to any out-of-range value and needs no training, so it is the honest comparator; the function-code baseline's 91.1% recall at **67.57% FPR** shows what "flag every write" costs.
3. **The firewall and the content layer play complementary roles — with residual risk.** The firewall contained 100% of the source-only unauthorized commands (0/90 reached the PLC) and none of the insider anomalies, which originate at an authorized source. The content rule did the reverse: it detected the insider classes it could observe (24/24, 48/48, 25/25, and 145/150 logged burst writes) and 0/90 source-only commands. Each layer catches activity the other misses, but together they do **not** give complete coverage: 5 logged burst writes were missed by the detector, and 30 of the 180 burst writes sent have no Modbus event in the sensor log (finding 4). This is the layered-defense result the three source-separable captures only motivated.
4. **Capture-quality notes — detector misses vs gaps in the sensor log.** Of 180 burst writes sent, the sensor logged 150 and the rule detected 145. The 5 missed `burst` events are the *first* write of each burst (large inter-arrival from the preceding case, so the rate rule correctly does not yet see a burst). Separately, 30 of the 180 burst writes sent have no Modbus event in `eve.json`: they are all of burst group R01. The first scenario action of the capture was sent at 2026-11-14T23:59:24Z, but the first record of any type in `eve.json` is dated 2026-11-15T00:00:27.86Z, 63.8 s later; 89 of the 90 actions sent before it have no Modbus event, and 30 of those 89 are R01. The other five burst groups (R02–R06), sent at the same 20 ms spacing, were logged 30 of 30 each, so the earlier explanation that Suricata dropped packets at 20 ms spacing is **not supported** by the archived data. The cause of the missing first minute is undetermined: the exported `eve.json` holds no `stats` records, so the sensor's packet-drop counters cannot be checked: the deployed configuration writes no statistics (`infrastructure/suricata/README.md`). Source-based rate limiting at the enforcement host would limit bursts without depending on the IDS seeing every packet; it has not been implemented or tested.

**Reproduced by:** `analyze_ablation.py 2026-11-15` (containment + the two labelled ground truths) and the per-class join over `ml_detector.py`'s `content` / `content_only` feature sets and `content_rule_baseline`.

## Secondary findings / caveats

1. **No Suricata alerts in the layered phase** — the firewall drops WS packets before DPI inspects them, so the IDS has no visibility into contained traffic. (Reinforces why detection is evaluated on the flat case.)
2. **Edge-collector `LOCAL_ALERT` fires on 120/180 authorized commands** — a noisy local heuristic, not part of the layered controls; exclude from Tier results.
3. **Phase-split caveat** — the baseline/layered split uses the first firewall drop as the boundary. Because the layered-policy HMI run precedes the layered WS run, authorized events from both policies group under "baseline." This does not affect the unauthorized containment/detection numbers (read from unauthorized rows, which split correctly) but means authorized-side per-policy FPR is not separated by this method.
4. **Scenario matching** — the 11-14 capture labels 270/270 reachable actions (only firewall-contained WS commands are excluded, correctly), a cleaner match than 11-04 (216). Containment is computed from DB `MODBUS_DPI`-by-source counts, independent of the scenario join.

## Reproducibility and regeneration (2026-12-11)

- **All four `ablation_summary.json` files now agree with the `3-ml_detector.log` of their run**, which `tests/test_ablation_summary.py` checks without a database. The three earlier files (2026-11-04, -07, -14; generated 2026-11-14) came from an earlier version of the ML step — 18 stored model results per capture instead of 30 — and differed from the committed logs for **13 of their 84** stored model results, by at most 4.42 points (12 in the legacy `report1_all_six` feature set, one in the `request_time_without_function_code` SVM under stratified k-fold on 2026-11-14). Their firewall recall field also read 101.1, 103.3 and 101.1, because the raw drop-log lines (91, 93, 91) were divided by 90 without the cap the script now applies; it reads 100.0.
- The three files were regenerated with `analyze_ablation.py <date> --matrix-from data/runs/<handoff>/ablation_summary.json`. That option re-derives the ML block and every percentage from the current log and reuses the PostgreSQL count matrix (`raw_matrix`) stored in the file; **the SQL query itself was not re-run**, and each regenerated file says so in `matrix_source`. Running the script without the option queries PostgreSQL as before.
- Re-running the pipeline from the four committed archives reproduces every committed `ml_evaluation_results.json` number exactly, both with the library versions pinned for the Docker image (`deploy/requirements/ml.txt`: numpy 2.1.3, pandas 2.2.3, scikit-learn 1.5.2) and with newer ones (numpy 2.5.3, pandas 3.0.5, scikit-learn 1.9.1). The version ranges in the top-level `requirements.txt` are looser than those pins; use the pins to match the committed results.
- The top-level `data/` result files and `data/runs/<handoff>/` were regenerated by `deploy/pipeline/run_pipeline.py --rerun` for the four archives, oldest first, so `data/` describes the newest handoff (2026-11-15). The run was made on Linux (2 logical CPUs, Python 3.13) with the library versions pinned in `deploy/requirements/ml.txt`, outside Docker and with the repository at `/repo`, so the step logs show the container paths; the timings and hardware recorded in each `ml_evaluation_results.json` are those of that machine. The regenerated results are numerically identical to the previously committed ones; the files differ in the scenario-record provenance (now showing the confirmation), the validator's P3 text, timings and timestamps.

## Related

- Step 9 read-back verification (`readback-verification.md`) confirms authorized writes change PLC state, so the 100% containment result is measured against a system where writes genuinely take effect.