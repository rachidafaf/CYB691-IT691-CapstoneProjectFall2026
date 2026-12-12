"""Scenario-record confirmation (src/scenario.py, data/scenario_confirmations.json).

The validator's P3 check warns while a scenario record is "as delivered". A confirmation clears that
only for the exact file that was confirmed: it is bound to the SHA-256 of the CSV's content with CRLF
read as LF, so editing the CSV withdraws it. These tests also tie the committed confirmations to the
committed handoff archives and to the top-level data/scenario_file.csv.
"""
import glob
import hashlib
import json
import os
import re
import sys
import tarfile

import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(REPO, "src"))
sys.path.insert(0, REPO)

import scenario  # noqa: E402

HEADER = "timestamp_utc,run_id,topology,case_id,source_ip,dest_ip,function_code,authorized\n"
ROWS = [
    "2026-11-15T00:00:00.000000Z,R01,baseline,C1,10.0.1.10,10.0.3.10,1,1\n",
    "2026-11-15T00:00:01.000000Z,R01,baseline,C3,10.0.1.20,10.0.3.10,5,0\n",
]


def _write_csv(path, rows=ROWS, newline="\n"):
    text = (HEADER + "".join(rows)).replace("\n", newline)
    path.write_bytes(text.encode("utf-8"))
    return path


def _confirmations(tmp_path, csv_path, who="Erick Espinosa", on="2026-11-14"):
    sha = scenario.csv_content_sha256(csv_path.read_bytes())
    doc = {"schema": "cyb691-scenario-confirmations/1.0",
           "confirmations": [{"scenario_csv_sha256_lf": sha, "confirmed_by": who, "confirmed_on": on,
                              "basis": "test", "recorded_by": "tester", "recorded_on": "2026-12-11"}]}
    out = tmp_path / "confirmations.json"
    out.write_text(json.dumps(doc), encoding="utf-8")
    return out


def test_an_unlisted_csv_stays_as_delivered(tmp_path, monkeypatch):
    csv_path = _write_csv(tmp_path / "scenario_file.csv")
    monkeypatch.setenv("CYB691_SCENARIO_CONFIRMATIONS", str(tmp_path / "does-not-exist.json"))
    prov = scenario.provenance_summary(scenario.load_scenario(str(csv_path)), str(csv_path))
    assert prov["status"] == scenario.AS_DELIVERED
    assert prov["confirmed_by"] is None


def test_a_listed_csv_is_confirmed_with_who_and_when(tmp_path, monkeypatch):
    csv_path = _write_csv(tmp_path / "scenario_file.csv")
    monkeypatch.setenv("CYB691_SCENARIO_CONFIRMATIONS", str(_confirmations(tmp_path, csv_path)))
    prov = scenario.provenance_summary(scenario.load_scenario(str(csv_path)), str(csv_path))
    assert prov["status"] == scenario.CONFIRMED
    assert (prov["confirmed_by"], prov["confirmed_on"]) == ("Erick Espinosa", "2026-11-14")


def test_editing_the_csv_withdraws_the_confirmation(tmp_path, monkeypatch):
    csv_path = _write_csv(tmp_path / "scenario_file.csv")
    monkeypatch.setenv("CYB691_SCENARIO_CONFIRMATIONS", str(_confirmations(tmp_path, csv_path)))
    _write_csv(csv_path, rows=[ROWS[0], ROWS[1].replace(",0\n", ",1\n")])      # flip one label
    prov = scenario.provenance_summary(scenario.load_scenario(str(csv_path)), str(csv_path))
    assert prov["confirmed_by"] is None and prov["status"] == scenario.AS_DELIVERED


def test_crlf_and_lf_forms_of_one_file_share_a_confirmation(tmp_path, monkeypatch):
    lf = _write_csv(tmp_path / "lf.csv", newline="\n")
    crlf = _write_csv(tmp_path / "crlf.csv", newline="\r\n")
    assert lf.read_bytes() != crlf.read_bytes()
    monkeypatch.setenv("CYB691_SCENARIO_CONFIRMATIONS", str(_confirmations(tmp_path, lf)))
    for p in (lf, crlf):
        assert scenario.provenance_summary(scenario.load_scenario(str(p)), str(p))["confirmed_by"] == "Erick Espinosa"


def test_an_entry_without_a_name_confirms_nothing(tmp_path, monkeypatch):
    csv_path = _write_csv(tmp_path / "scenario_file.csv")
    monkeypatch.setenv("CYB691_SCENARIO_CONFIRMATIONS", str(_confirmations(tmp_path, csv_path, who=None)))
    assert scenario.provenance_summary(scenario.load_scenario(str(csv_path)), str(csv_path))["confirmed_by"] is None


def test_a_corrupt_confirmations_file_confirms_nothing(tmp_path, monkeypatch):
    csv_path = _write_csv(tmp_path / "scenario_file.csv")
    bad = tmp_path / "confirmations.json"
    bad.write_text("{not json", encoding="utf-8")
    monkeypatch.setenv("CYB691_SCENARIO_CONFIRMATIONS", str(bad))
    assert scenario.provenance_summary(scenario.load_scenario(str(csv_path)), str(csv_path))["confirmed_by"] is None


def _archive_csv_bytes(archive):
    with tarfile.open(archive) as t:
        member = next(m for m in t.getmembers() if os.path.basename(m.name) == "scenario_file.csv")
        return t.extractfile(member).read()


def _archives():
    found = sorted(glob.glob(os.path.join(REPO, "infrastructure", "logs", "ot_telemetry_handoff_*.tar.gz")))
    assert found, "no handoff archives under infrastructure/logs"
    return found


def test_every_committed_handoff_has_a_confirmation_bound_to_its_csv():
    with open(os.path.join(REPO, "data", "scenario_confirmations.json"), encoding="utf-8") as f:
        doc = json.load(f)
    by_hash = {c["scenario_csv_sha256_lf"]: c for c in doc["confirmations"]}
    for archive in _archives():
        name = os.path.basename(archive)[: -len(".tar.gz")]
        entry = by_hash.get(scenario.csv_content_sha256(_archive_csv_bytes(archive)))
        assert entry is not None, f"{name}: its scenario_file.csv is not listed in data/scenario_confirmations.json"
        assert entry["handoff"] == name
        assert entry["confirmed_by"], f"{name}: the entry names nobody"
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", entry.get("confirmed_on") or ""), f"{name}: no confirmation date"


def test_confirmed_actions_equal_the_rows_of_the_archived_csv():
    with open(os.path.join(REPO, "data", "scenario_confirmations.json"), encoding="utf-8") as f:
        entries = {c["handoff"]: c for c in json.load(f)["confirmations"]}
    for archive in _archives():
        name = os.path.basename(archive)[: -len(".tar.gz")]
        rows = _archive_csv_bytes(archive).decode("utf-8-sig").strip().splitlines()
        assert entries[name]["actions"] == len(rows) - 1


def test_top_level_scenario_file_is_the_newest_archives_csv_up_to_line_endings():
    newest = _archives()[-1]
    top = open(os.path.join(REPO, "data", "scenario_file.csv"), "rb").read()
    assert scenario.csv_content_sha256(top) == scenario.csv_content_sha256(_archive_csv_bytes(newest)), (
        f"data/scenario_file.csv is not the scenario_file.csv of {os.path.basename(newest)}")


def test_archives_match_their_sha256_sidecars():
    for archive in _archives():
        first = open(archive + ".sha256", encoding="utf-8").readline().split()[0]
        assert hashlib.sha256(open(archive, "rb").read()).hexdigest() == first, os.path.basename(archive)
