# Suricata sensor configuration and rules (vm-fwsensor)

These two files are the Suricata 7.0.3 configuration and the local rule file that ran on `vm-fwsensor` in the four captures in `../logs/`.

| File | Deployed as | Lines | SHA-256 |
| :--- | :--- | ---: | :--- |
| `suricata.yaml` | `/etc/suricata/suricata.yaml` (the whole file) | 27 | `aac2cdc3ec183f6a06b7136e7f3916d17fcf4f00d30e79c3a59ee0dcc21f181f` |
| `local.rules` | `/etc/suricata/rules/local.rules` | 4 | `79c2de90305d6008314002a4404bf636feec50c8099861eed1d85abfec233d2d` |

## Where they come from

They are transcribed from Step 6 of `outputs/Lab_set_up_runbook_v3.docx` and `outputs/Lab_set_up_runbook_v4.docx`. In that step the script writes the YAML with `cat << 'EOF' | sudo tee /etc/suricata/suricata.yaml` and the rules with four `echo '…' | sudo tee -a /etc/suricata/rules/local.rules` commands, then validates with `suricata -T` and restarts the service. Both runbooks contain identical text for the two files. The copies here are that text with nothing added, changed or re-indented, except that the `\"` escaping around the rule messages (needed inside the quoted `az` script) is removed, as the shell removes it.

Rachid Afaf stated on 2026-12-12 that the runbooks are exactly what was used as `suricata.yaml`. They are not exports from the VM: the handoff archives do not carry them (`versions.txt`, `iptables-*.rules`, `eve.json`, `iptables_drops.log` and `scenario_file.csv` do).

`tests/test_suricata_config.py` checks the copies against both runbooks and against the alerts in all four `eve.json` exports. In every capture the 60 alerts carry exactly the four signature IDs, messages and revision of `local.rules` (15 each), come only from the workstation `10.0.1.20` to `10.0.3.10:502` on `eth0`, and the export holds only `alert`, `flow` and `modbus` records.

## What the configuration does

- **Rules.** Each rule matches a Modbus request with one write function code (5, 6, 15 or 16) sent to the PLC `10.0.3.10:502` from any source other than the HMI `10.0.1.10`. So the sensor alerts on every write from the workstation (60 of 60), never on reads (0 of 30: no rule covers function codes 1 or 3), and never on a write from the HMI's own address, which includes the insider anomalies A1–A5. The rules look at source and function code only, not at addresses or values; value-level detection is the job of the content rule and the learned detectors in `src/`.
- **Outputs.** `eve-log` is the only output, and its `types` are `alert`, `flow` and `modbus`. No `stats` type and no other output is configured, so Suricata wrote no statistics for these captures: the kernel packet-drop counter that requirement R2 names was never recorded, and the zero-drop condition cannot be checked from the archives (`../README.md` §2). Reading it would need a repeat capture with statistics output enabled.
- **Whole file.** The script replaces the entire file, so the deployed `suricata.yaml` consisted only of these 27 lines, and Suricata used its built-in defaults for everything else. The sentence in the runbooks that says to "merge" the keys into the existing sections describes the settings; it is not what the script does.

The runbooks also hold other material (see the final section of `../../docs/FEEDBACK_RESOLUTION.md`); they are unchanged.
