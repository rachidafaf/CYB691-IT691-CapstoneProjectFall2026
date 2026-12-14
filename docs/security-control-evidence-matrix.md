# Security Control Evidence Matrix
**Project:** CYB 691 / IT 691 — Team 4, Cyber-Physical & Network Defense Monitoring in OT  
**Evidence baseline:** Public repository release `v1.3-final`  
**Commit:** `3f29f04a31d58b3ef730c5249eeb17b9ae230438`  
**Prepared:** December 13, 2026  
**Purpose:** Map security objectives and control claims to implemented mechanisms, test evidence, measured outcomes, limitations, and reproducible repository artifacts.

> **Evidence rule:** This matrix distinguishes design intent, implemented configuration, observed test results, and residual risk. A planned control is not treated as implemented merely because it appears in an earlier design document. Results are specific to the isolated academic testbed and the captures identified below; they are not a production OT certification.

## 1. Environment and scope

The final evaluated testbed uses four virtual machines across three Azure virtual-network subnets:

| Asset | Address / zone | Role and relevant implementation |
|---|---|---|
| `vm-hmi` | `10.0.1.10`, IT zone `10.0.1.0/24` | Authorized operator/HMI; Python traffic generator; allowed to communicate with the PLC on TCP/502 |
| `vm-ws` | `10.0.1.20`, IT zone `10.0.1.0/24` | Simulated unauthorized workstation; same generator with unauthorized profile |
| `vm-fwsensor` | `10.0.2.4`, enforcement zone `10.0.2.0/24` | Linux enforcement host; `iptables 1.8.10 (nf_tables)` and Suricata `7.0.3` |
| `vm-plc` | `10.0.3.10`, OT zone `10.0.3.0/24` | Simulated PLC using `pymodbus 3.8.6`; listens on TCP/502 |
| Analysis host | Off-box / Docker | Telemetry parsing, normalization, scenario correlation, validation, and detector analysis; loopback-only API/database ports |

**Important implementation distinction:** The final paper documents Linux `iptables` on `vm-fwsensor` as the tested enforcement mechanism. Earlier planning material described a proposed pfSense ACL matrix and used different example addresses. This matrix reports the final paper's tested `iptables` environment and does not claim that pfSense was deployed or validated.

The project compares a flat baseline (forwarding policy accepts traffic) with a layered configuration (default-deny forwarding, explicit HMI-to-PLC exception, logging and dropping of other PLC-bound traffic, plus Suricata inspection and off-box analysis).

## 2. Evidence status definitions

- **Demonstrated:** The final paper reports a completed test and an observed result.
- **Demonstrated with scope limitation:** The result is measured, but only for the specified source, test case, capture, or environment.
- **Partial / warning:** Some validation passed, but a criterion or prerequisite remains unmet or unverified.
- **Not met:** The measured result failed the stated acceptance target.
- **Design / residual risk:** A control objective or risk is identified, but the final evidence does not demonstrate that it has been fully mitigated.

## 3. Security control evidence matrix

| ID | Security objective / control | Implementation in final testbed | Validation evidence and observed result | Status / limitation |
|---|---|---|---|---|
| SC-01 | Network segmentation and OT boundary protection | Three-subnet Azure testbed separates IT/HMI, enforcement/sensor, and OT/PLC roles. `vm-fwsensor` is the forwarding/enforcement boundary. | Four-host architecture and subnet/host configuration documented in the final paper, Table 1 and `docs/architecture.mmd`. | **Demonstrated as a testbed architecture.** Does not establish production network segmentation effectiveness. |
| SC-02 | Least-privilege PLC access | Layered `iptables` policy sets forwarding default to DROP, accepts established traffic, permits the authorized HMI-to-PLC TCP/502 path, and logs/drops other PLC-bound traffic. | Matched flat-versus-layered tests: 0/90 unauthorized commands reached the PLC in each of four captures; in the flat baseline, 90/90 reached the PLC. Authorized HMI traffic continued; on Nov. 15, four HMI writes changed PLC state through the layered path. | **Demonstrated for the tested source-defined threats.** The policy relies on source/network identity and does not protect against misuse of the authorized HMI. |
| SC-03 | Unauthorized Modbus access containment | Unauthorized workstation traffic is forwarded in the flat baseline and blocked by the layered firewall policy. Drop events are logged with `CYB691-DROP` prefix. | 0/90 unauthorized commands reached the PLC in each layered capture; flat baseline allowed 90/90. PLC read-back confirmed accepted write behavior for the tested write cases on Nov. 14 and Nov. 15. | **Demonstrated for the tested workstation and TCP/502 cases.** Does not prove resistance to spoofing, compromised enforcement, or untested paths. |
| SC-04 | Firewall event logging and audit trail | Layered `iptables` policy logs other PLC-bound traffic before dropping it. | Four handoffs contain drop logs: 91 lines (Nov. 4), 93 (Nov. 7), 91 (Nov. 14), and 92 (Nov. 15). The paper notes these lines are bare SYN packets from the workstation, not completed Modbus transactions. | **Demonstrated as observed logging.** Drop-line counts must not be represented as counts of blocked Modbus application transactions. |
| SC-05 | Modbus write signature detection | Suricata 7.0.3 uses four custom signatures, SIDs `9100005`, `9100006`, `9100015`, and `9100016`, for write function codes 5, 6, 15, and 16 from non-HMI sources. | Per capture: 60/60 unauthorized writes alerted; 0/30 unauthorized reads alerted. On Nov. 15, 0/403 HMI events alerted. Alerts are alert-only (`allowed`); during layered blocking, no handshake completed and no Modbus payload existed for Suricata to inspect. | **Demonstrated for the tested unauthorized write signatures.** The broader requirement that each write case alert under the layered blocked condition has a precondition limitation: no completed session/payload in that phase. Do not describe alerts as blocking actions. |
| SC-06 | Detection of unauthorized reads and non-write activity | Suricata signatures are specifically write-function signatures. | 0/30 unauthorized reads alerted in each source-separable capture; write alerts were 60/60. | **Not covered by the write signatures.** Reads are not detected by these four write rules; other controls or additional rules would be needed. |
| SC-07 | Detection of insider / authorized-host anomalies | Content-profile rule checks writes against the legitimate profile: unmapped addresses, register values outside 0–1000, and inter-arrival times under 200 ms. | On Nov. 15, sensor logged 247 of 300 generated insider commands; the content rule flagged 242/247 logged anomalies (98.0%; 80.7% of 300 sent). It missed five burst-first writes; 53 sent commands fell in the pre-log window. | **Demonstrated for logged anomalies in this capture.** All 247 logged insider writes were still forwarded because the firewall trusts the authorized source. Detection is not containment. |
| SC-08 | Benign-traffic false-positive control | Content-profile rule is evaluated against labelled normal HMI traffic. | 1/148 labelled benign HMI events was flagged (0.68% FPR); Suricata produced 0/403 HMI alerts on Nov. 15. | **Measured, capture-specific.** The sample of 148 labelled benign events is too small to establish a universal low false-positive rate. |
| SC-09 | Learned anomaly detection | Random Forest, Decision Tree, RBF-SVM and Isolation Forest are evaluated using documented feature sets. Leave-one-run-out (LORO) is the primary supervised validation; stratified five-fold is secondary. | Best content-feature LORO result: Decision Tree 71.81% recall / 0.68% FPR; Random Forest 71.81% / 2.03%; RBF-SVM 14.24% / 0.68%. Request-time models achieved 43–66% recall at 1.35–30.4% FPR. Isolation Forest was scored on its own batch, not cross-validated. | **Not met.** Target was recall ≥95% and FPR ≤2%; no learned model met it or beat the transparent content-profile rule under LORO. This negative result is an important project finding, not a pass. |
| SC-10 | Evidence integrity and provenance | Four telemetry handoff archives have SHA-256 sidecars; `log_parser.py` verifies hashes before extraction. Integrity tests cover the local processing path. | Final paper reports 11 integrity tests passing. Validator P1 and P2 passed; 493 normalized events matched 493 unique raw transactions, and 92 drop lines matched for the Nov. 15 handoff. | **Demonstrated for the tested archives and pipeline.** Integrity verification supports provenance; it does not prove that the original sensor or host was uncompromised before collection. |
| SC-11 | Scenario-ground-truth traceability | Generator records scenario actions; scenario confirmation records are correlated with raw telemetry and normalized events. | Four scenario records confirmed in `data/scenario_confirmations.json`; P1/P2 passed in the STRIDE validator. | **Demonstrated for the recorded scenarios.** Conclusions remain limited to the scenario set and available sensor records. |
| SC-12 | STRIDE threat modeling and control validation | Threat Dragon model covers 32 components and 37 STRIDE threats across OT and analysis/evidence trust boundaries. | Threat inventory: 5 Critical, 27 High, 5 Medium. Validator result: P1 PASS; P2 PASS; P3 WARN because Random Forest recall was 70.33% and FPR 26.35% against targets of 95% and 2%; overall PARTIAL. | **Partial.** The validator audits control evidence; it does not close threats. The paper reports all 37 threats remain open in the model. |
| SC-13 | Analysis pipeline isolation | Containerized analysis stack uses loopback-only database/API ports (`127.0.0.1:5433` and `:8080`); edge collector has no network; no analysis service publishes or targets TCP/502. | Docker deployment configuration and smoke-test evidence; team-reported 25/25 checks passed. | **Demonstrated by configuration and team-reported smoke test.** Docker smoke test was not repeated during the final paper's verification pass. |
| SC-14 | Reproducibility and regression validation | Repository stores handoffs, per-capture summaries, detector outputs, tests, and reproduction commands. | Final paper reports `pytest -q tests`: 176 passed, 13 skipped. Pipeline re-run reproduced committed model results; differences were timing/hardware fields. Docker smoke test 25/25 was not repeated. | **Demonstrated with stated skips.** 13 tests were skipped; some require PostgreSQL or local evidence inputs. Do not state that every test or deployment check was rerun. |
| SC-15 | PLC process-state verification | PLC read-back snapshots compare pre-, post-, and read-back state for controlled write cases. | Read-back passed for all four write cases on Nov. 14 and Nov. 15; a malformed FC15 payload was found and subsequently fixed. | **Demonstrated for the listed write cases and captures.** Not a physical-process safety validation. |
| SC-16 | Secure Modbus protocol properties | Modbus/TCP is used on TCP/502 in a controlled software testbed. | The project explicitly recognizes that Modbus/TCP does not provide request authentication, authorization, or integrity protection. | **Residual protocol risk.** Network access control and monitoring compensate for some exposure but do not add cryptographic authentication or message integrity to Modbus itself. |

## 4. STRIDE threat-to-control traceability

The Threat Dragon model contains 37 threats across 32 components (5 Critical, 27 High, 5 Medium). The final paper identifies two principal trust boundaries: (1) the OT network boundary between IT, enforcement, and OT; and (2) the analysis/evidence boundary between sensor output, hashed handoff, and containerized analysis.

| STRIDE category | Representative project threat | Related controls / evidence | Residual risk |
|---|---|---|---|
| Spoofing | An attacker impersonates an authorized source or compromises the identity represented by the HMI source address. | SC-02, SC-03; source-based firewall policy and source-separable test cases. | Source-IP policy is not cryptographic identity. Spoofing and compromised enforcement are explicitly outside the evaluated threat set. |
| Tampering | Unauthorized or compromised host issues state-changing Modbus writes; telemetry or evidence is altered. | SC-05, SC-07, SC-10, SC-15; write signatures, content rule, SHA-256 handoffs, and PLC read-back. | Authorized-source malicious writes can pass the firewall. Content rule misses some logged anomalies and does not block. Hashes protect handoff integrity after capture, not the sensor before capture. |
| Repudiation | A participant or system disputes whether an action occurred or whether a record represents a unique transaction. | SC-04, SC-10, SC-11; firewall logs, generator ground truth, hash verification, unique-transaction checks. | Completeness depends on sensor coverage, log retention, time correlation, and integrity of the originating systems. |
| Information Disclosure | OT traffic or analysis data is exposed beyond intended components. | SC-01, SC-13; segmented testbed, loopback-only analysis services, isolated edge collector. | The paper does not establish confidentiality for every network path or encrypted Modbus; encrypted Modbus is out of scope. |
| Denial of Service | Excessive or unauthorized traffic affects PLC availability or monitoring components. | SC-02, SC-03, SC-04; default-deny forwarding and logged drops. | No full availability, throughput, resource-exhaustion, or performance-overhead evaluation; physical devices are out of scope. |
| Elevation of Privilege | Unauthorized enterprise workstation obtains PLC control reachability, or an authorized HMI is misused. | SC-02, SC-03, SC-05, SC-07; least-privilege forwarding, write signatures, content-profile analytics. | Unauthorized workstation path was contained in the test; authorized-host misuse remains possible and is not contained by source-based firewall rules. |

**Threat-model status caution:** A passing validator check is not equivalent to closing a STRIDE threat. The final report explicitly leaves the threats open; the validator checks evidence for selected requirements and scenarios. P3 remains a warning because the learned detector did not meet its target.

## 5. Quantitative evidence summary

### 5.1 Capture-level evidence

| Capture date | Capture type | Generator actions | Modbus events | Suricata alerts | Firewall drop-log lines | Labelled events |
|---|---:|---:|---:|---:|---:|---:|
| 2026-11-04 | Source-separable | 360 | 270 | 60 | 91 | 216 (68 unauthenticated, 148 authenticated) |
| 2026-11-07 | Source-separable | 360 | 270 | 60 | 93 | 197 (64, 133) |
| 2026-11-14 | Source-separable | 360 | 270 | 60 | 91 | 270 (90, 180) |
| 2026-11-15 | Content-distinguishable | 664 | 493 | 60 | 92 | 485 (337 attack, 148 benign) |

The paper attributes these counts to team-created handoff and analysis artifacts at `v1.3-final`. Labelled-event counts are not interchangeable with generator-action counts or drop-log lines.

### 5.2 Requirement scorecard

| Requirement | Acceptance criterion | Observed result | Final status |
|---|---|---|---|
| R1 — Write containment (L1) | No unauthorized command reaches PLC; authorized traffic unaffected | 0/90 in each of four captures (flat baseline: 90/90); authorized HMI traffic continued | **Met for source-defined threats** |
| R2 — Signature alerting (L2) | Each write case alerts; no alerts on authorized traffic | 60/60 writes; 0/30 reads; 0/403 HMI alerts on Nov. 15 | **Met for writes; precondition unverifiable** |
| R3 — Learned detection (L3) | LORO recall ≥95%, FPR ≤2%, and better than the rule on one case type | Best content Decision Tree: 71.81% recall / 0.68% FPR; Random Forest: 71.81% / 2.03%; rule: 71.81% / 0.68% | **Not met** |
| R4 — Evidence integrity | Hostile archives refused; each unique raw transaction appears once | 11 integrity tests pass; P1/P2 pass; 493 normalized events equal 493 unique raw transactions; P3 warns due to R3 | **Met for integrity checks; overall validator PARTIAL** |

## 6. NIST control alignment

This is a project-level mapping, not a formal NIST assessment or authorization. NIST SP 800-82 Rev. 3 is the OT-security guidance used to contextualize the architecture. NIST SP 800-53 Rev. 5 identifiers are used as a complementary control vocabulary.

| NIST SP 800-53 control | Control concept | Project implementation / evidence | Assessment note |
|---|---|---|---|
| SC-7 — Boundary Protection | Monitor and control communications at external and key internal boundaries. | Segmented testbed and layered `iptables` forwarding policy; SC-01 to SC-04. | Demonstrated in the isolated testbed for the tested paths; not a production boundary assessment. |
| AC-4 — Information Flow Enforcement | Enforce approved information flows between network zones. | Explicit HMI-to-PLC TCP/502 exception and default-deny forwarding; SC-02 and SC-03. | Demonstrated for tested source/destination/port combinations. |
| AC-6 — Least Privilege | Restrict access to the minimum required. | Only the authorized HMI source is allowed to use the tested PLC Modbus path; SC-02. | Source-based least privilege; does not establish user-level or cryptographic identity. |
| SI-4 — System Monitoring | Monitor systems and communications for attack indicators. | Suricata signatures, firewall logs, normalized telemetry, content-profile rule, and ML analysis; SC-04 to SC-09. | Layered monitoring demonstrated, but detector performance and coverage limitations remain. |
| AU-2 — Event Logging | Identify events to be logged for monitoring and investigation. | Firewall drop logs, Suricata EVE JSON, generator records, and normalized events; SC-04, SC-05, SC-10, SC-11. | Evidence exists for selected events; logging completeness and retention beyond the experiment are not established. |
| SI-7 — Software, Firmware, and Information Integrity (supporting mapping) | Detect unauthorized changes to information and software. | SHA-256 sidecars and integrity validation for telemetry handoffs; SC-10. | Supports integrity of collected archives and processing input; not a claim of endpoint or sensor integrity. |
| CM-6 — Configuration Settings (supporting mapping) | Establish and monitor secure configuration settings. | Versioned firewall rules, Suricata configuration/rules, deployment configuration, and regression tests; SC-02, SC-05, SC-13, SC-14. | Configuration artifacts are present; this matrix does not claim a formal baseline-management program. |

**Alignment statement suitable for project documentation:**  
“The architecture is designed in alignment with NIST SP 800-82 Rev. 3 principles for OT segmentation, boundary protection, controlled communication, monitoring, and defense-in-depth. The test results demonstrate selected controls in the isolated virtual testbed; they do not constitute a formal NIST compliance determination.”

## 7. Residual risks and evidence gaps

1. **Authorized-host compromise:** The firewall identifies permitted sources, not the intent of commands from an authorized HMI. In the Nov. 15 capture, all 247 logged insider writes were forwarded even though the content rule flagged 242.
2. **Detection is not prevention:** Suricata alerts are alert-only. The content-profile rule and ML outputs do not block commands.
3. **Signature scope:** The four Suricata rules target write function codes 5, 6, 15, and 16. The measured unauthorized reads did not alert.
4. **Learned detector target not achieved:** No evaluated learned model met the 95% recall / 2% FPR target under the primary LORO method.
5. **Modbus protocol limitations:** Modbus/TCP does not supply authentication or message integrity. Encrypted Modbus and physical devices were outside the experiment.
6. **Source identity and spoofing:** Source-based filtering does not establish cryptographic identity. Spoofing, on-path attackers, enforcement-host compromise, cloud management-plane compromise, and physical access were outside the evaluated scope.
7. **Availability and performance:** The project did not measure production throughput, latency overhead, resource exhaustion, or physical-process safety.
8. **Evidence coverage:** The Nov. 15 sensor logged 247 of 300 generated insider commands; 53 fell in the pre-log window. Do not use the 242/247 result as if it covered every command generated.
9. **Test-suite scope:** The final paper reports 176 passed and 13 skipped. The Docker smoke test passed 25/25 in the team's run but was not repeated during final verification.
10. **STRIDE closure:** All 37 threats remain open in the Threat Dragon model; P1/P2 pass and P3 warns. Validation status must not be presented as closure of all threats.

## 8. Repository evidence and reproduction references

All paths below are relative to the repository root and refer to `v1.3-final` (`3f29f04a31d58b3ef730c5249eeb17b9ae230438`).

| Evidence claim | Repository artifact(s) |
|---|---|
| Raw capture provenance | `infrastructure/logs/ot_telemetry_handoff_<date>.tar.gz` and matching `.sha256` sidecars |
| Per-capture firewall and detector results | `data/runs/ot_telemetry_handoff_<date>/ablation_summary.json` |
| Firewall policy and drop evidence | `iptables-baseline.rules`, `iptables-layered.rules`, `iptables_drops.log` inside each handoff |
| Suricata rules and configuration | `infrastructure/suricata/suricata.yaml`, `infrastructure/suricata/local.rules`, `eve.json` inside each handoff |
| Content-rule and learned detector implementation | `src/content_features.py`, `src/ml_detector.py`, `data/scenario_file.csv`, `ml_evaluation_results.json` |
| Integrity verification | `src/log_parser.py`, `tests/test_integrity.py`, `.tar.gz.sha256` sidecars |
| STRIDE model and validation | `Team 4 Threat Model.json`, `validate_stride_threats.py`, `data/runs/ot_telemetry_handoff_2026-11-15/stride_validation_report.md` |
| Scenario confirmation | `data/scenario_confirmations.json`, `src/scenario.py`, `tests/test_scenario_confirmation.py` |
| PLC read-back | `pre-`, `post-`, and `readback_verification.json` in Nov. 14 and Nov. 15 handoffs; `infrastructure/verify_readback.py`; `docs/readback-verification.md` |
| Container deployment | `deploy/docker/docker-compose.yml`, `deploy/docker/up.ps1`, `docs/DEPLOYMENT_DOCKER.md`, `tests/deployment/` |
| Architecture | `docs/architecture.mmd` |

Commands listed in the final paper's evidence traceability appendix include:

```bash
# Test suite
pytest -q tests

# Integrity checks
pytest -v tests/test_integrity.py

# Suricata configuration checks
pytest -q tests/test_suricata_config.py

# Scenario confirmation checks
pytest -q tests/test_scenario_confirmation.py

# Re-run pipeline against the archived handoffs
python deploy/pipeline/run_pipeline.py --rerun

# Validate STRIDE evidence
python validate_stride_threats.py
```

For per-capture analysis, the paper identifies `python analyze_ablation.py <date>`; where PostgreSQL is unavailable, it documents using `--matrix-from <that-capture-ablation_summary.json>`. Confirm the exact command-line options against the checked-out release README before running commands.

**Repository:** https://github.com/rachidafaf/CYB691-IT691-CapstoneProjectFall2026  
**Evidence release:** `v1.3-final`

## 9. Recommended wording for reports and presentations

Use evidence-bounded statements such as:

- “The layered firewall contained all 90 tested unauthorized commands in each capture; the flat baseline allowed all 90 to reach the PLC.”
- “Suricata alerted on all 60 tested unauthorized writes and none of the 30 reads; alerts were alert-only.”
- “The content-profile rule flagged 242 of 247 logged insider anomalies (98.0%) in the Nov. 15 capture, with one false positive among 148 labelled benign events.”
- “No learned detector met the project's LORO target of at least 95% recall and at most 2% false-positive rate.”
- “The evidence validator passed provenance and de-duplication checks but returned PARTIAL overall because the learned-detection criterion remained unmet.”
- “The controls demonstrate selected defensive behaviors in a controlled virtual testbed; they do not establish that a production OT environment is secure.”

Avoid claims such as “the system is fully secure,” “all STRIDE threats are mitigated,” “Suricata blocked the traffic,” “the ML detector achieved 95% recall,” or “pfSense was deployed,” because those claims are not supported by the final evaluated evidence.
