"""Suricata sensor configuration and rules (infrastructure/suricata/).

The two files are transcribed from Step 6 of the Word runbooks in outputs/ (the script that built the
sensor on vm-fwsensor). These tests tie the copies to both runbooks and to the alerts actually
recorded in the four committed handoff archives, so the rules a reader sees are the rules that produced
the alerts. They also pin what the configuration cannot do: it writes no statistics, so the sensor's
packet-drop counters were never recorded.
"""
import glob
import json
import os
import re
import tarfile
import zipfile
from xml.etree import ElementTree as ET

import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SURICATA = os.path.join(REPO, "infrastructure", "suricata")
RUNBOOKS = [os.path.join(REPO, "outputs", f"Lab_set_up_runbook_{v}.docx") for v in ("v3", "v4")]
ARCHIVES = sorted(glob.glob(os.path.join(REPO, "infrastructure", "logs", "ot_telemetry_handoff_*.tar.gz")))
W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
HMI, PLC, WORKSTATION = "10.0.1.10", "10.0.3.10", "10.0.1.20"
RULE = re.compile(r'^alert modbus !(?P<hmi>[\d.]+) any -> (?P<plc>[\d.]+) 502 \(msg:\s*"(?P<msg>[^"]+)"; '
                  r"modbus: function (?P<fc>\d+); sid:(?P<sid>\d+); rev:(?P<rev>\d+);\)$")


def _text(name):
    with open(os.path.join(SURICATA, name), encoding="utf-8", newline="") as f:
        return f.read().replace("\r\n", "\n")


def _rules():
    return [RULE.match(line).groupdict() for line in _text("local.rules").splitlines() if line.strip()]


def _runbook_script_lines(path):
    """Every line of every paragraph of the runbook, in order (line breaks inside a paragraph kept)."""
    with zipfile.ZipFile(path) as z:
        root = ET.fromstring(z.read("word/document.xml"))
    lines = []
    for p in root.iter(W + "p"):
        text = ""
        for el in p.iter():
            if el.tag == W + "t":
                text += el.text or ""
            elif el.tag in (W + "br", W + "cr"):
                text += "\n"
        lines.extend(text.split("\n"))
    return lines


def _runbook_yaml(path):
    lines = _runbook_script_lines(path)
    start = next(i for i, l in enumerate(lines) if "tee /etc/suricata/suricata.yaml" in l)
    end = next(i for i in range(start, len(lines)) if lines[i].strip() == "EOF")
    return "\n".join(lines[start + 1:end]) + "\n"


def _runbook_rules(path):
    out = []
    for line in _runbook_script_lines(path):
        m = re.match(r"""\s*echo '(alert modbus .*)' \| sudo tee -a /etc/suricata/rules/local\.rules\s*$""", line)
        if m:
            out.append(m.group(1).replace('\\"', '"'))
    return out


def test_files_are_plain_text_with_expected_shape():
    yaml_text, rules = _text("suricata.yaml"), _rules()
    assert yaml_text.startswith("%YAML 1.1\n---\n")
    assert "\t" not in yaml_text
    assert [(r["fc"], r["sid"]) for r in rules] == [("5", "9100005"), ("6", "9100006"), ("15", "9100015"),
                                                    ("16", "9100016")]
    assert all(r["hmi"] == HMI and r["plc"] == PLC and r["rev"] == "1" for r in rules)
    assert [r["msg"] for r in rules] == [f"CYB691 Modbus write FC{r['fc']} from non-HMI" for r in rules]


@pytest.mark.parametrize("runbook", RUNBOOKS, ids=lambda p: os.path.basename(p))
def test_copies_equal_the_runbook_step_6_text(runbook):
    if not os.path.exists(runbook):
        pytest.skip("runbook not present")
    assert _runbook_yaml(runbook) == _text("suricata.yaml")
    assert _runbook_rules(runbook) == _text("local.rules").splitlines()


def test_configuration_writes_only_alert_flow_and_modbus():
    yaml_text = _text("suricata.yaml")
    types = re.search(r"types:\n((?:\s+- \w+\n)+)", yaml_text).group(1)
    assert re.findall(r"- (\w+)", types) == ["alert", "flow", "modbus"]
    assert yaml_text.count("- eve-log:") == 1
    assert not re.search(r"^\s*-?\s*stats", yaml_text, re.M)      # no stats output, no stats section
    assert re.search(r"modbus:\n\s+enabled: yes\n\s+detection-ports:\n\s+dp: 502", yaml_text)


@pytest.mark.parametrize("archive", ARCHIVES, ids=lambda p: re.search(r"\d{4}-\d{2}-\d{2}", os.path.basename(p)).group(0))
def test_archived_alerts_come_from_these_rules(archive):
    expected = {int(r["sid"]): (r["msg"], int(r["rev"])) for r in _rules()}
    with tarfile.open(archive) as tar:
        member = next(n for n in tar.getnames() if n.endswith("eve.json"))
        events = [json.loads(line) for line in tar.extractfile(member) if line.strip()]
    kinds = {e.get("event_type") for e in events}
    assert kinds <= {"alert", "flow", "modbus"}, kinds       # nothing else was configured, so no stats records
    alerts = [e for e in events if e.get("event_type") == "alert"]
    assert len(alerts) == 60
    per_sid = {}
    for a in alerts:
        sig = a["alert"]
        assert (sig["signature"], sig["rev"]) == expected[sig["signature_id"]]
        assert (a["src_ip"], a["dest_ip"], a["dest_port"], a["in_iface"]) == (WORKSTATION, PLC, 502, "eth0")
        per_sid[sig["signature_id"]] = per_sid.get(sig["signature_id"], 0) + 1
    assert per_sid == {sid: 15 for sid in expected}
