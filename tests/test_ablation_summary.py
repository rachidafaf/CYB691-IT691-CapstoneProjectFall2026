"""Committed ablation summaries (data/runs/<handoff>/ablation_summary.json) against their sources.

`analyze_ablation.py` builds each summary from two inputs: a PostgreSQL count matrix (stored in the
summary as `raw_matrix`) and the run's `3-ml_detector.log`. These tests need neither a database nor
Docker. They check that every committed summary still agrees with the committed log it was built from,
that its percentages follow from its own matrix, and that the stored-matrix path reproduces a summary.
"""
import glob
import json
import os
import subprocess
import sys

import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO)

import analyze_ablation as aa  # noqa: E402

RUN_DIRS = sorted(glob.glob(os.path.join(REPO, "data", "runs", "ot_telemetry_handoff_*")))


def _summary(run_dir):
    with open(os.path.join(run_dir, "ablation_summary.json"), encoding="utf-8") as f:
        return json.load(f)


def test_runs_are_present():
    assert len(RUN_DIRS) >= 4


@pytest.mark.parametrize("run_dir", RUN_DIRS, ids=os.path.basename)
def test_ml_block_matches_the_run_log(run_dir):
    """The ML block is a pure parse of 3-ml_detector.log; a mismatch means the summary is stale."""
    assert _summary(run_dir)["detection_on_flat"]["ml"] == aa.parse_ml_log(__import__("pathlib").Path(run_dir))


@pytest.mark.parametrize("run_dir", RUN_DIRS, ids=os.path.basename)
def test_percentages_follow_from_the_stored_matrix(run_dir):
    s = _summary(run_dir)
    m = {tuple(k.split("|")): v for k, v in s["raw_matrix"].items()}
    flat = m.get(("baseline", "unauth", "MODBUS_DPI"), 0)
    enforced = m.get(("layered", "unauth", "MODBUS_DPI"), 0)
    drops = m.get(("layered", "unauth", "FIREWALL_DROP"), 0)
    assert s["containment"]["unauth_reached_plc_flat"] == flat
    assert s["containment"]["unauth_reached_plc_enforced"] == enforced
    assert s["containment"]["firewall_drops"] == drops
    assert s["containment"]["contained_pct"] == aa.pct(flat - enforced, flat)
    fw = s["detection_on_flat"]["firewall_source"]
    assert fw["raw_drop_lines"] == drops
    assert fw["recall_pct"] == min(aa.pct(drops, flat), 100.0)
    assert fw["recall_pct"] <= 100.0, "raw drop-lines include TCP retransmits; recall is capped"


def test_load_matrix_round_trips_a_committed_summary():
    path = os.path.join(RUN_DIRS[-1], "ablation_summary.json")
    matrix, stored_at = aa.load_matrix(__import__("pathlib").Path(path))
    assert {"|".join(k): v for k, v in sorted(matrix.items())} == _summary(RUN_DIRS[-1])["raw_matrix"]
    assert stored_at == _summary(RUN_DIRS[-1])["generated_at_utc"]


def test_matrix_from_reproduces_a_summary(tmp_path):
    """Re-running the analysis on a stored matrix gives the committed numbers and says where they came from."""
    src = RUN_DIRS[-1]
    name = os.path.basename(src)
    work = tmp_path / "repo"
    (work / "data" / "runs" / name).mkdir(parents=True)
    for fname in ("ablation_summary.json", "3-ml_detector.log"):
        (work / "data" / "runs" / name / fname).write_bytes(open(os.path.join(src, fname), "rb").read())
    script = work / "analyze_ablation.py"
    script.write_bytes(open(os.path.join(REPO, "analyze_ablation.py"), "rb").read())
    stored = work / "data" / "runs" / name / "ablation_summary.json"
    done = subprocess.run([sys.executable, str(script), name, "--matrix-from", str(stored)],
                          capture_output=True, text=True, cwd=str(work))
    assert done.returncode == 0, done.stderr
    fresh = json.loads(stored.read_text(encoding="utf-8"))
    old = _summary(src)
    assert fresh["matrix_source"]["kind"].startswith("stored raw_matrix")
    for key in ("handoff", "capture_date", "ground_truth", "containment", "detection_on_flat",
                "raw_matrix", "findings"):
        assert fresh[key] == old[key], key
