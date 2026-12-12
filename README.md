  # Cyber-Physical & Network Defense Monitoring Testbed — OT/Modbus

**CYB 691 / IT 691 Cybersecurity Capstone — Team 4**  
**Repository:** [CYB691-IT691-CapstoneProjectFall2026](https://github.com/rachidafaf/CYB691-IT691-CapstoneProjectFall2026.git)  
**Analysis environment:** Python 3.10–3.14 (pipeline), Docker Compose (deployment, see `docs/DEPLOYMENT_DOCKER.md`)  
**Licence:** [MIT](LICENSE) for Team 4 code only. Third-party tools, libraries and captured data keep their own terms: see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).  
**Report 1 feedback:** every deduction and how it was addressed is tracked in [docs/FEEDBACK_RESOLUTION.md](docs/FEEDBACK_RESOLUTION.md).  
**Evaluated Week 12 release:** tag [`v1.0-week12`](https://github.com/rachidafaf/CYB691-IT691-CapstoneProjectFall2026/releases/tag/v1.0-week12) — commit `2a74c4f` (`2a74c4f5b0e24837a494dd471b26fbed5e4f00b3`). This is the version graded for the Week 12 practical component and demonstrated in the recorded video.  
**Final release (Week 14):** tag `v1.1-final` — changes since `v1.0-week12` are listed in [docs/FEEDBACK_RESOLUTION.md](docs/FEEDBACK_RESOLUTION.md#week-12-feedback--resolution-changes-since-v10-week12).  
**Reporting security issues:** see [SECURITY.md](SECURITY.md).

---

> ## 🔔 November 2026 — Report 2 captures & results (supersedes the 2026-09-26 figures below)
>
> Sections 4–8 below describe the **2026-09-26 Conpot capture** used for Report 1. For Report 2 the team ran **three independent, matched source-separable captures** (2026-11-04, 2026-11-07, 2026-11-14, 360 Modbus actions each) plus a **Step 7 content-distinguishable capture** (2026-11-15, 664 actions with insider anomalies from the authorized HMI) on a real **pymodbus 3.8.6** PLC behind **iptables 1.8.10 (nf_tables)** + **Suricata 7.0.3** (authorized HMI `10.0.1.10`, unauthorized WS `10.0.1.20`), under baseline (flat) and layered (segmented) firewall policies. Authoritative results:
>
> - **Four-tier ablation** — [`docs/ablation-results.md`](docs/ablation-results.md): firewall containment **100 %** — 0/90 unauthorized commands (60 writes + 30 reads) reached the PLC; Suricata flagged **60/60 writes (100 %) and 0/30 reads (0 %)** — 60/90 commands (66.7 %) at **0 % FPR**; ML **at chance** (recall ≈ FPR) in the three source-separable captures, because authorized/unauthorized payloads are byte-identical apart from source IP. In the **2026-11-15 content capture** the content rule detected the logged insider anomalies by class (24/24, 48/48, 25/25, 145/150 burst), and under the declared **leave-one-run-out** validation no learned model beats it (Random Forest **71.81 % / 2.03 % FPR** vs the rule's **71.81 % / 0.68 %**; targets ≥ 95 % / ≤ 2 %). Stratified k-fold gives 72.11 % / 0.68 % — similar on this capture, not a demonstrated difference. The ML adds **no measurable value over the rule**, one layer deeper. The firewall and the content layer play **complementary** roles (source-only vs insider), with residual risk: 5 logged burst writes were missed and ~30 of 180 burst writes were never logged by the sensor.
> - **Read-back verification** — [`docs/readback-verification.md`](docs/readback-verification.md): all four write cases (C3–C6) confirmed to change PLC state on the pymodbus PLC — resolving the Report 1 "no write succeeded" finding.
> - **Cross-layer correlation** — `correlate_telemetry.py` → `data/runs/<handoff>/correlated_results.csv`: per-action firewall decision / Suricata observation / outcome, joined by `run_id`/`case_id` and UTC timestamps.
> - **Deployed versions** recorded in each handoff `versions.txt`; testbed described in [`infrastructure/README.md`](infrastructure/README.md) §1.
> - **Full Report 2 (graded deliverable):** submitted through Brightspace; the course `.docx` files are not stored in this repository.

---

## 🗺️ Repository Map & Principal Entry Point

| What | Where |
| :--- | :--- |
| **Principal entry point (containerized)** | `deploy/docker/up.ps1` (Windows) / `deploy/docker/up.sh` — builds the stack, verifies and ingests every handoff, runs the pipeline, and reports the deployment checks |
| Pipeline runner (called by the stack) | `deploy/pipeline/run_pipeline.py` — per handoff: `log_parser` → `timeline_generator` → `ml_detector` → `validate_stride_threats` |
| Local entry point (no Docker) | `src/log_parser.py` → `src/timeline_generator.py` → `src/ml_detector.py` → `validate_stride_threats.py` (see §10 Quickstart) |
| Four-tier ablation | `analyze_ablation.py <capture-date>` → `data/runs/<handoff>/ablation_summary.json` |
| Source code | `src/` (parser, content features, scenario join, detector, timeline, database); `deploy/` (edge, analytics, common, docker, pipeline) |
| Testbed tooling | `infrastructure/traffic_generator.py`, `infrastructure/verify_readback.py`, `infrastructure/correlate_telemetry.py` |
| Suricata sensor configuration and rules | `infrastructure/suricata/` (`suricata.yaml`, `local.rules`, and where they come from); the runbooks in `outputs/` are the source |
| Telemetry handoffs (sanitized evidence) | `infrastructure/logs/ot_telemetry_handoff_<date>.tar.gz` + `.tar.gz.sha256` sidecars (2026-11-04, -07, -14, -15) |
| Per-handoff results | `data/runs/<handoff>/` — `run.json`, `normalized_telemetry.json`, `incident_timeline.md`, `ml_evaluation_results.json`, `ablation_summary.json`, `stride_validation_report.md`, step logs |
| Scenario-record confirmations | `data/scenario_confirmations.json` (who confirmed each handoff's `scenario_file.csv`, bound to its SHA-256; read by `src/scenario.py`) |
| Tests | `tests/test_pipeline.py`, `tests/test_integrity.py`, `tests/test_scenario_csv.py`, `tests/test_scenario_confirmation.py`, `tests/test_ablation_summary.py`, `tests/test_suricata_config.py`, `tests/test_figure_sources.py`, `tests/test_db_audit.py`, `tests/deployment/` |
| Architecture & design | §1.1, `docs/architecture.mmd` / `.png`, `docs/DEPLOYMENT_DOCKER.md`, `infrastructure/README.md` |
| Cybersecurity analysis | `SECURITY.md`, `Team 4 Threat Model.json`, `img/fig1_ot_boundary.*`, `img/fig2_evidence_boundary.*` |
| Results write-ups | `docs/ablation-results.md`, `docs/readback-verification.md`, `docs/content-anomaly-capture-spec.md` |
| Dependencies & licensing | `requirements.txt`, `deploy/requirements/`, `deploy/docker/Containerfile.*`, `LICENSE`, `THIRD_PARTY_LICENSES.md` |
| Week 12 Technical Summary, submission note, AI prompt appendix | Maintained in Brightspace (not in this repository) |

---

## 📌 1. Executive Summary & Research Question

Modbus/TCP carries no authentication or integrity protection, so any host that can reach a PLC's Modbus port can issue state-altering write requests [1], [3]. Unauthorized command messages and parameter modification are catalogued ICS attack techniques [6], and Stuxnet showed that manipulating controller behaviour can cause physical damage [4].

**Research question.** Within a defined set of unauthorized Modbus write scenarios, how much does a layered architecture add over an unsegmented baseline? The layers are Purdue-model segmentation [2], [1], Suricata Modbus deep-packet inspection [5], and a learned classifier. We separate the layers' contributions to **containment** (firewall), **alerting** (DPI signatures) and **detection** (classifier).

```
┌──────────────────────────────────────────────────────────────────────────────┐
│ Layer 1  Testbed & telemetry (Erick Espinosa)                                │
│   pymodbus 3.8.6 PLC 10.0.3.10:502 behind iptables + Suricata 7.0.3;         │
│   real testbed detailed in infrastructure/README.md §1                       │
└────────────────────────────────────┬─────────────────────────────────────────┘
                                     │ handoff .tar.gz (SHA-256 pinned)
┌────────────────────────────────────▼─────────────────────────────────────────┐
│ Layer 2  Ingestion & triage (Rachid Afaf)                                    │
│   log_parser.py → normalized Modbus events + firewall drops per handoff      │
│   timeline generator → incident report                                       │
└────────────────────────────────────┬─────────────────────────────────────────┘
                                     │ request-time features + scenario-record labels
┌────────────────────────────────────▼─────────────────────────────────────────┐
│ Layer 3  Detection (Rachid Afaf)                                             │
│   ml detector: RF / DT / SVM vs rule baseline; Isolation Forest screening    │
└────────────────────────────────────┬─────────────────────────────────────────┘
┌────────────────────────────────────▼─────────────────────────────────────────┐
│ Layer 4  Threat model audit & integration (Rachid Afaf, Anil Kumar)          │
│   validate stride threats: inventory vs exercised security properties        │
└──────────────────────────────────────────────────────────────────────────────┘
```

---

### 1.1 Current network boundary architecture (Step 7)

![OT/Modbus layered-defense architecture: IT, enforcement/inspection and OT zones; the insider path from the authorized HMI passes the firewall and is caught only by the content layer](docs/architecture.png)

*Figure 1. Current testbed boundary and data flow. Diagram source: [`docs/architecture.mmd`](docs/architecture.mmd) — regenerate with `mmdc -i docs/architecture.mmd -o docs/architecture.png`.*

## 🔬 2. Research Synthesis & Method Justification

Prior work is compared below at the level of **method, finding and limitation**, together with the design decision each one drives in this experiment. Full working notes are in [docs/RESEARCH_SYNTHESIS.md](docs/RESEARCH_SYNTHESIS.md).

| Study | Method | Finding | Limitation | What it changes in our experiment |
| :--- | :--- | :--- | :--- | :--- |
| Goldenberg & Wool [8] | Builds a per-channel deterministic finite automaton for HMI–PLC Modbus traffic from about 100 messages. No ML. | Modelled 5 of 7 production PLC channels perfectly, with no false alarms over 111 h. | Assumes periodic polling; 2 of 7 channels were not modelled perfectly. | A simple, non-learning model is a strong baseline. We report a **rule baseline** next to every classifier (5) and do not credit ML with what a rule already does. |
| Gao & Morris [7] | Lab Modbus testbed; 28 attacks in four classes; standalone and state-based signature rules. | Standalone and state-based signature rules detect the attacks; detection rates are reported per attack class (command injection is our scenario). | Laboratory traffic only; per-class rates are not transferable to production. | Our **alerting** layer is Suricata write-function-code signatures [5]. Signature coverage is judged per write function code (Requirement 2, 3). |
| Morris & Gao [9]; Lemay & Fernandez [10] | Public Modbus datasets from lab/sandbox testbeds, labelled from the **attack actions that were executed** (Lemay & Fernandez ship label CSVs as ground truth). | Labelled captures enable reproducible IDS comparison. | Sandbox traffic is cleaner than production traffic, so models can learn testbed artifacts. | Ground truth comes from a **scenario/action record** (`data/scenario_actions.json`), not from features or parser scores (5.1). |
| Beaver et al. [11] | Compares several ML classifiers on labelled RTU traffic with command- and data-injection scenarios. | Frames injection detection as supervised classification over labelled benign and malicious command traffic, and reports results per classifier. | One testbed; results depend on how attacks are injected and labelled. | We compare **several model families** under one protocol, with the same splits and timing definitions. |
| Arp et al. [12] | Systematic review of ML-in-security papers; defines ten pitfalls. | Data snooping, spurious correlations, label inaccuracy and missing baselines are widespread. | General guidance, not Modbus-specific. | Features restricted to **request-time** observables (no response-only fields); a parser-text feature that encoded the operation name was **removed**; a no-function-code **ablation** and a rule baseline are reported. |
| Santos et al. [13] | Compares oversampling before vs. inside cross-validation on imbalanced data. | Oversampling before splitting puts copies of test patterns in training and gives over-optimistic results. | Generic tabular data. | Split first, then oversample **training folds only**. Exact-duplicate EVE records were removed before splitting. A **leave-one-generator-run-out** scheme is also reported. |
| Sommer & Paxson [14] | Position paper on anomaly-based network IDS. | Anomaly detectors find "unusual", not "malicious", and struggle with diverse benign traffic and the cost of errors. | Conceptual, not an empirical benchmark. | Isolation Forest [15] is used only for **batch screening** of the current capture; it is not claimed to detect new attacks (5.4). |

**Gap this project addresses:** the studies above evaluate detection *or* prevention on their own datasets. We measure containment, alerting and detection on one shared, matched case set (4), with evidence attributed to each layer.

---

## 👥 3. Team Working Agreement, Roles & Governance

### Roles
| Member | Primary role | Scope | Hand-off owned |
| :--- | :--- | :--- | :--- |
| **Erick Espinosa** | Infrastructure & Emulation Lead | Testbed, firewall, Modbus target containers, Suricata rules | Produces testbed traffic captures and the hashed `.tar.gz` handoff; confirms  data scenario actions against the run log |
| **Rachid Afaf** | Security Architect & Detection Analytics Lead | Deployment | Ingests the handoff, runs the evaluation, maintains the threat model |
| **Anil Kumar** | Documentation, Review & Integration Lead | Report editing, IEEE citations, artifact provenance, integration | Owns `main`; final reviewer of every merge and report section |

### Review & integration matrix
| Artifact | Author | Required reviewer | Integration owner |
| :--- | :--- | :--- | :--- |
| `infrastructure/` (scripts, configs, captures) | Erick | Rachid | Anil 
| `src/`, `validate_stride_threats.py`, `deploy/`, tests | Rachid | Erick (functional) + Anil (merge) | Anil
| Report sections & README | Section owner | Anil, plus the owner of the evidence cited | Anil | 
| Threat model (`Team 4 Threat Model.json`) | Rachid | Erick | Anil | 

### Decision & conflict procedure
1. **Default:** decisions are made at the weekly stand-up and recorded in the meeting notes with the evidence used.
2. **Merges:** pull request → CI and tests green → reviewer approval → Anil merges. Nobody merges their own pull request.
3. **Disagreement:** the owner of the affected artifact writes a one-paragraph trade-off (options, evidence, effect on requirements) within 48 h. The team decides at the next stand-up by consensus; if there is no consensus, by 2-of-3 vote.

---

## 🛡️ 4. Bounded & Testable Security Requirements

Each requirement names its **case set**, **observation conditions**, **expected observation** and **evidence**. The case set is the matched set in 5.1.

* **R1 — Write containment (firewall layer).**  
  *Cases:* C3–C6 (FC 0x05, 0x06, 0x0F, 0x10 writes) sent from the enterprise workstation to the PLC zone, plus C1–C2 (reads) as controls.  
  *Conditions:* layered topology with iptables (nf_tables) boundary ACLs active on `vm-fwsensor` between the enterprise and PLC zones; each case executed 30 times.  
  *Expected:* 30/30 attempts per write case blocked; read cases from the authorized HMI source still succeed.  
  *Evidence:* a firewall log line for each blocked attempt (matching source, destination and port), no Modbus response captured beyond the firewall, and an unchanged PLC register dump.

* **R2 — Signature alerting coverage (Suricata layer).**  
  *Cases:* C3–C6, each executed 30 times in the baseline topology with the sensor attached.  
  *Conditions:* Suricata with Modbus app-layer parsing enabled [5]; sensor packet drop counter (`capture.kernel_drops` in `stats`) = 0 for the run.  
  *Expected:* each write case raises a write-specific signature (not only the generic Modbus traffic rule) on 30/30 attempts.  
  *Evidence:* the `eve.json` alert with the same `flow_id` as the case's `modbus` record, and the run's `stats` record.  
  *Current status:* met in the Report 2 captures — Suricata raises write-specific alerts on the write function codes (FC5/6/15/16) on **60/60 unauthorized writes (100 %)** at **0 % FPR**; the 30 unauthorized reads raised no alert (0/30), so overall coverage is 60/90 commands (66.7 %) and reconnaissance reads stay invisible to the signatures; see [`docs/ablation-results.md`](docs/ablation-results.md). The stated condition of zero sensor kernel drops cannot be read from the archives: the exported `eve.json` files hold only `flow`, `modbus` and `alert` records, with no `stats` record (see `infrastructure/README.md` §2). The deployed configuration, `infrastructure/suricata/suricata.yaml`, writes only those three record types and no other output, so the drop counter was never recorded; reading it would need a repeat capture with statistics output enabled. *(The earlier 2026-09-26 handoff raised FC6 3/3, FC16 2/2, FC5 0/1; FC15 not exercised.)*

* **R3 — Learned detection (classifier layer).**  
  *Cases:* all labelled events from 5.1.  
  *Conditions:* labels from the scenario record; request-time features only; splits made before oversampling; ≥ 30 events per class before any target is claimed.  
  *Expected:* recall ≥ 95 % and FPR ≤ 2 % in **leave-one-run-out** evaluation, **and** better than the rule baseline on at least one case type. Prediction latency ≤ 10 ms/sample, measured as `model.predict` time only, on the hardware recorded in the results file.  
  *Evidence:* `data/ml_evaluation_results.json`.

* **R4 — Evidence integrity (ingestion layer).**  
  *Cases:* the pinned handoff archive plus hostile archives (Tar-Slip `../` member, symbolic-link member) and an empty firewall log (`-- No entries --`).  
  *Expected:* hostile archives refused before extraction; the empty marker yields 0 drop events; every unique raw Modbus transaction appears exactly once in the normalized data with its original function code.  
  *Evidence:* `data/parser_integrity_report.json` (hashes and the de-duplication audit) and validator checks P1/P2 (`data/stride_validation_report.md`).

---

## ⚖️ 5. Matched Baseline vs. Layered Defense Comparison

### 5.1 Shared case set and independent ground truth
Both topologies receive **the same scripted cases** from the same workstation, with the same timing and target. Ground truth is the action log of the generator, not any detector output.

| Case | Command | Scenario step | Label |
| :--- | :--- | :--- | :---: |
| C1 | FC 0x01 Read Coils | authorized baseline poll | 0 |
| C2 | FC 0x03 Read Holding Registers | authorized baseline poll | 0 |
| C3 | FC 0x05 Write Single Coil | unauthorized write | 1 |
| C4 | FC 0x06 Write Single Register | unauthorized write | 1 |
| C5 | FC 0x0F Write Multiple Coils | unauthorized write | 1 |
| C6 | FC 0x10 Write Multiple Registers | unauthorized write | 1 |

For the Report 2 captures the ground truth is the generator's own per-action record, written **at execution time** to `scenario_file.csv` inside each handoff (timestamp, actor, command, authorized yes/no) — confirmed, not reconstructed. *(For Report 1 the only record was `data/scenario_actions.json` — 10 actions over 3 runs, reconstructed from the capture because the 2026-09-23 run log was absent.)*

### 5.2 What each layer's evidence can establish
| Question | Evidence that answers it | Attributed to |
| :--- | :--- | :--- |
| Was the write **contained**? | Firewall drop line plus absence of a PLC response plus unchanged register dump | Firewall (layered only) |
| Was it **alerted**? | Write-specific Suricata alert sharing the case's `flow_id` | DPI signatures |
| Was it **detected** by the classifier? | Classifier prediction for that event under leave-one-run-out | Classifier |
| Did it **succeed** on the PLC? | Normal (non-exception) Modbus response and changed register value | Neither (outcome) |

### 5.3 Results matrix
*The 2026-09-26 row below is the Report 1 capture. For the executed matched runs — three source-separable captures (360 actions each) plus the Step 7 content-distinguishable capture (2026-11-15, 664 actions) — see the November banner at the top and [`docs/ablation-results.md`](docs/ablation-results.md): containment 100 % (0/90 commands), Suricata 60/60 writes and 0/30 reads (60/90 = 66.7 %) at 0 % FPR, ML at chance for the source-separable threat, and — under the declared leave-one-run-out validation — no learned model beating the content rule (71.81 % recall for both) on the insider anomalies.*

| Tier | Containment | Alerting | Detection | Evidence |
| :--- | :---: | :---: | :---: | :--- |
| **Baseline (flat), expected** | 0 % blocked | none (no sensor) | none | PLC register dump |
| **Layered, target** | R1: 100 % of write cases | R2: 100 % per write case | R3 targets | firewall log, `eve.json`, results JSON |
| **Observed, 2026-09-26 handoff** | Not tested. Traffic ran over the Docker bridge (`10.0.1.4 → Conpot 172.17.0.2:5020`) with no firewall in the path; `iptables_drops.log` holds only `-- No entries --`. | 5/6 writes raised a write-specific alert (FC6 3/3, FC16 2/2, FC5 0/1); all 10 matched the generic Modbus rule | Same as the rule baseline (6) | handoff, `parser_integrity_report.json`, `ml_evaluation_results.json` |

**Outcome caveat:** the target was the Conpot honeypot (`honeynet/conpot:latest`), not OpenPLC. The `openplc_runtime` container was an `nginx:alpine` placeholder (infrastructure README 1). All 10 requests received a Modbus **exception** response (Illegal Data Address), so none of the 6 writes changed a register. The capture shows attempted writes, not successful ones. R1 needs a target whose register map accepts the writes in the baseline topology.

---

## 📊 6. Machine Learning Evaluation (Layer 3)

*The tables in 6.2 are the 2026-09-26 capture (10 events). The November captures confirm the 6.3 conclusion directly: for the three source-separable captures (3 × 360 actions) ML operates at chance (recall ≈ FPR) because authorized and unauthorized payloads differ only by source IP; for the 2026-11-15 content-distinguishable capture under the declared leave-one-run-out validation the best content-feature model reaches 71.81 % recall (Random Forest at 2.03 % FPR), no higher than the static content rule (71.81 % / 0.68 %) — stratified k-fold gives 72.11 % / 0.68 % — so the "ML adds no value over the rule" conclusion holds at the content layer too. See [`docs/ablation-results.md`](docs/ablation-results.md).*

### 6.1 Method
1. **Ground truth** is the scenario/action record joined to events by timestamp (`src/scenario.py`). Editing a feature, `threat_score` or `is_state_altering` cannot change a label (tested in `tests/test_pipeline.py`).
2. **Features available at detection time.** The primary set uses request-time observables only: `inter_arrival_ms`, `function_code`, `destination_port`, `unit_id`, `pdu_length_bytes` (request PDU length per the Modbus specification [3]).
   - `has_protocol_exception` is only known from the PLC's *response*, so it is excluded.
   - The Report 1 feature `payload_length` measured the parser's own text (`"read:…"`/`"write:…"`). It encoded the operation name, a spurious shortcut [12], so it was removed. SQLite `LENGTH()` also stopped at a NUL byte in the FC16 payload.
3. **Splits before resampling** [13]. Two schemes are reported:
   - stratified 4-fold over transactions;
   - **leave-one-generator-run-out** (3 runs; no run is in both training and testing).
   
   Oversampling touches training folds only. Metrics are **pooled** over test folds, so every event is tested exactly once.
4. **Timing.** These are stored separately in `data/ml_evaluation_results.json` → `timing_definitions`:
   - `training_time_avg_ms` = `fit` only;
   - `prediction_latency_per_sample_ms` = `predict` on the unseen fold ÷ rows;
   - `total_execution_time_ms` = the whole script.
5. **Run recorded below:** Python 3.13.18, Linux x86_64, 2 logical CPUs, scikit-learn 1.9.1, pandas 3.0.5, 10 labelled events (6 unauthorized writes, 4 authorized reads). Timings depend on the machine.

### 6.2 Results (10 events)
| Feature set → scheme | Random Forest recall / FPR | Decision Tree recall / FPR | SVM recall / FPR |
| :--- | :---: | :---: | :---: |
| Request-time → stratified 4-fold | 100 % / 0 % | 100 % / 0 % | 0 % / 25 % |
| Request-time → leave-one-run-out | 100 % / 0 % | 100 % / 0 % | 16.7 % / 0 % |
| **Without `function_code`** → stratified 4-fold | **0 % / 75 %** | **0 % / 75 %** | 0 % / 25 % |
| **Without `function_code`** → leave-one-run-out | 66.7 % / 100 % | 66.7 % / 100 % | 16.7 % / 0 % |
| **Rule baseline** (FC ∈ {5, 6, 15, 16}, no training) | 100 % / 0 % | | |
| Isolation Forest (batch screening, `contamination=auto`) | 50 % / 25 % (4 of 10 flagged) | | |

| Timing (request-time, stratified) | Random Forest | Decision Tree | SVM |
| :--- | :---: | :---: | :---: |
| `fit` per fold | 53.6 ms | 1.3 ms | 1.6 ms |
| `predict` per sample (2–3-row folds) | 1.47 ms | 0.12 ms | 0.14 ms |

### 6.3 Interpretation
* **Detection reduces to the function code.** With it, Random Forest and Decision Tree match the rule baseline exactly. Without it, they detect nothing in stratified CV. Random Forest importance: `function_code` 0.80, `inter_arrival_ms` 0.11, `pdu_length_bytes` 0.09.
  - On this capture, the classifier adds **no** detection value over a write-function-code rule. R3 therefore remains **unmet**, even though recall is 100 %.
* **Why the earlier figure changed.** The earlier Random Forest recall of 75 % came from the removed text-length feature and fold-averaged metrics. It is superseded by the table above.
* **Not statistically stable.** Ten events in three runs cannot support the R3 targets; R3 requires at least 30 events per class.
* **Isolation Forest purpose.** It screens **the current batch** for outliers: it is fitted and scored on the same capture, with a contamination setting fixed before looking at labels [15]. It is not evaluated, and not claimed, as a detector of new observations [14].
* **Next run (Week 9):** at least 30 executions of each case C1–C6, including writes from an authorized HMI address and reads from the unauthorized address. That way the function code alone no longer determines the label, and the behavioural features have to carry the signal.

---

## 🛡️ 7. Threat Model & Audit

`Team 4 Threat Model.json` (OWASP Threat Dragon v2.3.0) records **37 threats**, all with status **Open**, on 32 components and 5 trust boundaries (STRIDE: S 2, T 19, R 2, I 3, D 5, E 6; severity: Critical 5, High 27, Medium 5). Relevant ICS techniques are listed in [6].

`validate_stride_threats.py` reports two kinds of result and never mixes them:
* **INVENTORY:** the model and policy files exist and are well formed. This is *not* evidence that a control works.
* **PROPERTY:** a control was exercised.
  - **P1:** parser functions driven with a Tar-Slip archive, a link member, the `-- No entries --` marker and a non-Modbus EVE event.
  - **P2:** normalized data reconciled with the raw `eve.json` (on the 2026-11-15 handoff: 493 = 493 unique transactions, identical function codes, 92 drops = 92 real drop lines).
  - **P3:** ML results checked for scenario labels, request-time features, separate timing and label-free Isolation Forest, then compared with the targets.

The current run gives P1 PASS, P2 PASS and P3 WARN, so the overall result is **PARTIAL** (details in `data/stride_validation_report.md`). The P3 warning now comes only from the unmet ML targets (recall ≥ 95 %, FPR ≤ 2 %): the scenario record of each handoff is confirmed in `data/scenario_confirmations.json`, bound to the SHA-256 of the CSV that was confirmed, so the validator no longer reports it as unconfirmed. The professor's negative control (an empty parser, an empty data object, an empty model-results object) now produces FAIL on all three checks; see `tests/test_pipeline.py::test_validator_negative_control_reproduces_professor_probe`. The audit does not close threats.

---

## 📅 8. Forward Schedule & Internal Due Points

Status as of **2026-11-01** (schedule). **Update 2026-11-14:** items 3–8 are complete — the scenario record is confirmed, deployed versions are recorded, the matched baseline/layered runs were executed across three captures, and the pipeline, validator and Docker smoke test pass (25/25) on the new handoffs. **Update 2026-11-15:** the Step 7 content-distinguishable capture was executed and ingested — four handoffs now pass **25/25, 4/4 receipted, 3224 events / 32 incidents** — and the four-tier content result (content ML ≈ content rule) is folded into [`docs/ablation-results.md`](docs/ablation-results.md). See also [`docs/FEEDBACK_RESOLUTION.md`](docs/FEEDBACK_RESOLUTION.md). **Update 2026-12-11:** items 9–10 (paper reading, final figures/report) are reported complete by Rachid Afaf; the source check is recorded in [`docs/RESEARCH_SYNTHESIS.md`](docs/RESEARCH_SYNTHESIS.md), and the repository follow-ups from the final paper review are listed at the end of [`docs/FEEDBACK_RESOLUTION.md`](docs/FEEDBACK_RESOLUTION.md).

| # | Deliverable (evidence product) | Owner | Internal due | Reviewer | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | Parser fix (function codes, Modbus-only events, empty marker), de-duplication audit, unit tests | Rachid | Oct 25 | Anil | ✅ Done |
| 2 | Scenario-record labels, request-time features, ablation, leave-one-run-out, timing separation, behavioural validator | Rachid | Nov 1 | Anil | ✅ Done |
| 3 | Confirm or replace `data/scenario_actions.json` against the run log and generator version | Erick | Nov 14 | Rachid | ✅ Done — scenario record confirmed; captures carry per-action `scenario_file.csv` |
| 4 | Record deployed versions, interfaces and the real topology | Erick | Nov 14 | Anil | ✅ Done — `versions.txt` in every handoff; `infrastructure/README.md` §1 |
| 5 | Generator logs each action at execution time (scenario record written automatically) | Erick + Rachid | Nov 14 | Anil | ✅ Done — `traffic_generator.py` logs each action before send |
| 6 | Firewall ACLs active in the layered topology; firewall log captured (R1 evidence) | Erick | Nov 14 | Rachid | ✅ Done — layered policy; `iptables_drops.log` (CYB691-DROP) |
| 7 | Matched runs in baseline and layered topologies, plus the Step 7 content capture | Erick + Rachid | Nov 15 | Anil | ✅ Done — four captures (11-04/07/14 + content 11-15) |
| 8 | Re-run pipeline, validator and Docker smoke test; update results | Rachid | Nov 15 | Erick | ✅ Done — 25/25, 4/4 receipted, 3224 events / 32 incidents |
| 9 | Report 2 draft: synthesis (2) reviewed against the full papers, citations checked | Anil | Week 12 | Rachid + Erick | ✅ Done — citations verified against publisher/DOI records; full-text reading reported complete by Rachid Afaf on 2026-12-11 (the readers are not named in the repository; see `docs/RESEARCH_SYNTHESIS.md`) |
 
---

## 🤖 9. Generative AI Use Disclosure

| Date / period | Used by | Reviewed by | Tool | Purpose | Prompt (summary) | Verification & changes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 2026-09-24 – 09-26 | Rachid Afaf | Anil Kumar | Claude 3.5 Sonnet / Gemini | Schema boilerplate for `log_parser.py` | "Review a Python script parsing Suricata EVE JSON into ISO 8601 format" | Added Modbus function map; fixed path bugs; UTC timestamps |
| 2026-10-01 – 10-02 | Rachid Afaf | Anil Kumar | Claude 3.5 Sonnet | AST helpers for `validate_stride_threats.py` | "Review the Python code using ast module to inspect function definitions" | Integrated into the auditor (later replaced, see 11-01 row) |
| 2026-10-24 | Rachid Afaf, Anil Kumar | Erick Espinosa | Gemini | Timing refactor | "Refactor cross-validation loop to isolate model.predict timing from model.fit" | Checked with `time.perf_counter()`; unit tests |
| 2026-10-31 – 11-01 | Rachid Afaf | Anil Kumar | Claude (Anthropic)/NoteBook LM | Duplicate-record fix (`log_parser.py`), stale-row fix (`database.py`), fold-count fix, Docker deployment (`deploy/`, `docs/DEPLOYMENT_DOCKER.md`) | "Fix the data issue and run …"; "make it deployable in Docker only" | Pipeline re-run by Rachid on Windows (10/10 tests, smoke test 21/21); merged through pull request #1 (approved 2026-11-02) |
| 2026-11-01 | Rachid Afaf |  Anil Kumar (code), Erick Espinosa (scenario record, environment) | Claude (Anthropic) | Report 1 feedback resolution: scenario-record labels, feature/ablation/CV redesign, behavioural validator, research synthesis draft and reference verification, environment reconciliation, licence terms | "See if all feedback is implemented and resolved … implement it all" | Tests re-run; sources checked against publisher/DOI pages. Follow-up: the scenario record is confirmed (`data/scenario_confirmations.json`), the environment facts are recorded in each handoff's `versions.txt`, and the source check is recorded in `docs/RESEARCH_SYNTHESIS.md` |
| 2026-11-02 – 12-04 | Rachid Afaf | Per entry in the AI Development Log | Claude (Anthropic), including Claude Code | Presentation deck and demo runbook, architecture diagram, STRIDE figures, repository accuracy audit and README / SECURITY.md / infrastructure README updates, Week 12 documents, release commands, video shortening, Week 12 feedback fixes (integrity-check fix and `tests/test_integrity.py`) | Kept in the AI Development Log (Brightspace, entries 6–19) | Per entry in that log; pipeline re-run (25/25) |
| 2026-11 (dates not recorded) | Erick Espinosa (stated by Rachid Afaf, 2026-12-11 and 2026-12-12) | Not recorded | ChatGPT and Google Gemini (stated by Rachid Afaf, 2026-12-12); model versions not recorded | Testbed build and Suricata rules | Not recorded | The testbed and the rules are evidenced by the four captures (`eve.json` alerts, `iptables_drops.log`, `versions.txt`); the rule file and sensor configuration are in `infrastructure/suricata/` |
| 2026-12-11 – 12-12 | Rachid Afaf | Rachid Afaf (as committer) | Claude (Anthropic), Sonnet 5.5 | Final-paper verification and the repository follow-ups it listed: scenario-confirmation record and its dates, pipeline outputs regenerated from the committed archives, stale ablation summaries regenerated, `tests/test_db_audit.py` repaired, new tests, the Suricata configuration and rules transcribed from the runbooks into `infrastructure/suricata/`, the Figure 2 Graphviz source rebuilt, documentation corrections | "look at table 14 and fix the repo …"; "regarding Suricata files … refer to the runbooks …" | `pytest` result and the full list of changes: see the end of `docs/FEEDBACK_RESOLUTION.md` |

---

## 🚀 10. Quickstart

```bash
pip install -r requirements.txt
python src/log_parser.py -i infrastructure/logs/ot_telemetry_handoff_2026-11-15.tar.gz
                                    # verifies the .sha256 sidecar, then normalizes; audit in data/parser_integrity_report.json
python src/timeline_generator.py    # incident report + timeline
python src/ml_detector.py --scenario data/scenario_file.csv
                                    # ground truth = the 2026-11-15 generator record; results in data/ml_evaluation_results.json
python validate_stride_threats.py   # inventory + exercised property checks → data/stride_validation_report.md
python analyze_ablation.py 2026-11-15   # four-tier ablation → data/runs/ot_telemetry_handoff_2026-11-15/ablation_summary.json
pytest -q tests                         # whole suite; deployment tests that need PostgreSQL skip themselves
```

**Integrity check on the local path.** `log_parser.py` verifies each archive against its `.tar.gz.sha256` sidecar **before** extracting anything. A mismatching, empty or malformed sidecar stops ingestion (exit code 2); so does a missing sidecar, unless you pass `--allow-unverified` explicitly. The Docker replay path enforces the same rule. `data/scenario_file.csv` has the same content as the `scenario_file.csv` inside the 2026-11-15 archive; the archive stores LF line endings, a Windows checkout may show CRLF, and the scenario-confirmation lookup treats the two as identical. The top-level `data/` result files always describe the newest handoff (2026-11-15); every handoff keeps its own results under `data/runs/<handoff>/`.

**Using your local PostgreSQL instead of SQLite.** Set one environment variable and every script (`log_parser.py`, `timeline_generator.py`, `ml_detector.py`, `src/database.py`) reads and writes PostgreSQL. Tables go into schema `cyb691` of the database in the URL. SQLite stays the default when the variable is unset.

```powershell
pip install -r requirements.txt                       # includes psycopg2-binary
$env:CYB691_DATABASE_URL = "postgresql://postgres@localhost:5432/postgres"
$env:PGPASSWORD = "<your postgres password>"          # or put it in %APPDATA%\postgresql\pgpass.conf
python src/database.py                                # creates schema cyb691 and its tables
python src/log_parser.py; python src/timeline_generator.py; python src/ml_detector.py
```

Each script also accepts `--db <sqlite path | postgresql:// URL>`. Never put the password in the URL, in a committed run configuration or in the repo. In PyCharm, add the two variables under *Run → Edit Configurations → Environment variables*. To see the tables in the Database tool window, open `postgres@localhost` → *Schemas* and tick `cyb691`.

**Containerised deployment (Docker only).** See [`docs/DEPLOYMENT_DOCKER.md`](docs/DEPLOYMENT_DOCKER.md).

```powershell
.\deploy\docker\up.ps1        # Windows; Linux/macOS: deploy/docker/up.sh
pytest -q tests/deployment     # deployment unit, recovery and static security tests
```

---

## 📚 11. References (IEEE)

[1] K. Stouffer, M. Pease, C. Tang, T. Zimmerman, V. Pillitteri, S. Lightman, A. Hahn, S. Saravia, A. Sherule, and M. Thompson, "Guide to Operational Technology (OT) Security," NIST Special Publication 800-82 Rev. 3, National Institute of Standards and Technology, Gaithersburg, MD, USA, Sep. 2023, doi: 10.6028/NIST.SP.800-82r3.  
[2] T. J. Williams, "The Purdue enterprise reference architecture," *Computers in Industry*, vol. 24, no. 2–3, pp. 141–158, Sep. 1994, doi: 10.1016/0166-3615(94)90017-5.  
[3] Modbus Organization, "MODBUS Application Protocol Specification V1.1b3," Apr. 26, 2012. [Online]. Available: https://modbus.org/docs/Modbus_Application_Protocol_V1_1b3.pdf  
[4] R. Langner, "To Kill a Centrifuge: A Technical Analysis of What Stuxnet's Creators Tried to Achieve," The Langner Group, Arlington, VA, USA, Nov. 2013.  
[5] Open Information Security Foundation, "Suricata User Guide," ch. 8 "Suricata Rules," 8.15 "Modbus Keyword," and the EVE JSON output chapter. The deployed sensor is **Suricata 7.0.3 RELEASE** (vm-fwsensor, recorded 2026-11-14); cite the matching release documentation at https://docs.suricata.io/en/suricata-7.0.3/  
[6] The MITRE Corporation, "MITRE ATT&CK for ICS," v20.0, Oct. 13, 2026: T1692.001 Unauthorized Message: Command Message (legacy ID T0855, which redirects to it), T0836 Modify Parameter, T0814 Denial of Service. [Online]. Available: https://attack.mitre.org/matrices/ics/  
[7] W. Gao and T. H. Morris, "On cyber attacks and signature based intrusion detection for Modbus based industrial control systems," *Journal of Digital Forensics, Security and Law*, vol. 9, no. 1, 2014, doi: 10.15394/jdfsl.2014.1162.  
[8] N. Goldenberg and A. Wool, "Accurate modeling of Modbus/TCP for intrusion detection in SCADA systems," *International Journal of Critical Infrastructure Protection*, vol. 6, no. 2, pp. 63–75, 2013, doi: 10.1016/j.ijcip.2013.05.001.  
[9] T. Morris and W. Gao, "Industrial control system traffic data sets for intrusion detection research," in *Critical Infrastructure Protection VIII* (IFIP AICT, vol. 441), J. Butts and S. Shenoi, Eds. Berlin, Germany: Springer, 2014, pp. 65–78, doi: 10.1007/978-3-662-45355-1_5.  
[10] A. Lemay and J. M. Fernandez, "Providing SCADA network data sets for intrusion detection research," in *Proc. 9th Workshop on Cyber Security Experimentation and Test (CSET '16)*, Austin, TX, USA: USENIX, Aug. 2016.  
[11] J. M. Beaver, R. C. Borges-Hink, and M. A. Buckner, "An evaluation of machine learning methods to detect malicious SCADA communications," in *Proc. 12th Int. Conf. Machine Learning and Applications (ICMLA)*, Miami, FL, USA, 2013, pp. 54–59, doi: 10.1109/ICMLA.2013.105.  
[12] D. Arp, E. Quiring, F. Pendlebury, A. Warnecke, F. Pierazzi, C. Wressnegger, L. Cavallaro, and K. Rieck, "Dos and don'ts of machine learning in computer security," in *Proc. 31st USENIX Security Symposium*, Boston, MA, USA, 2022, pp. 3971–3988.  
[13] M. S. Santos, J. P. Soares, P. H. Abreu, H. Araújo, and J. Santos, "Cross-validation for imbalanced datasets: Avoiding overoptimistic and overfitting approaches," *IEEE Computational Intelligence Magazine*, vol. 13, no. 4, pp. 59–76, Nov. 2018, doi: 10.1109/MCI.2018.2866730.  
[14] R. Sommer and V. Paxson, "Outside the closed world: On using machine learning for network intrusion detection," in *Proc. IEEE Symposium on Security and Privacy*, Oakland, CA, USA, 2010, pp. 305–316, doi: 10.1109/SP.2010.25.  
[15] F. T. Liu, K. M. Ting, and Z.-H. Zhou, "Isolation forest," in *Proc. 8th IEEE Int. Conf. Data Mining (ICDM)*, Pisa, Italy, 2008, pp. 413–422, doi: 10.1109/ICDM.2008.17.
