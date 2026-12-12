"""SQLite store audit.

Under pytest this builds a throw-away database from the outputs the pipeline last wrote to data/
(normalized telemetry, incident report, ML evaluation) and the matching scenario CSV, then checks
that the three tables exist and agree with those files. It no longer reads data/telemetry.db, which
is generated at run time and is not committed, so it can be collected on a fresh clone.

To look at the tables of a database the pipeline has already written, run it directly:

    python tests/test_db_audit.py [path/to/telemetry.db]
"""
import json
import os
import sqlite3
import sys

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(REPO, "src"))
sys.path.insert(0, REPO)

DATA = os.path.join(REPO, "data")
TABLES = {"telemetry_events", "incident_metrics", "ml_benchmarks"}


def print_audit(db_path):
    """Prints every table of the database at db_path (the original command-line audit)."""
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    names = [r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;")]
    print("=== TABLES ===")
    for n in names:
        print(" -", n)
    if "telemetry_events" in names:
        row = conn.execute("SELECT COUNT(*) AS total, "
                           "SUM(ground_truth_label = 1) AS attacks, SUM(ground_truth_label = 0) AS benign, "
                           "SUM(ground_truth_label = -1) AS unlabelled FROM telemetry_events;").fetchone()
        print(f"\n=== telemetry_events: {row['total']} rows | attacks={row['attacks']} "
              f"benign={row['benign']} unlabelled={row['unlabelled']} ===")
        for c in conn.execute("SELECT category, COUNT(*) AS cnt FROM telemetry_events GROUP BY category;"):
            print(f"  category={c['category']}  count={c['cnt']}")
    if "incident_metrics" in names:
        rows = conn.execute("SELECT report_id, generated_at, total_events FROM incident_metrics;").fetchall()
        print(f"\n=== incident_metrics: {len(rows)} report(s) ===")
        for r in rows:
            print(f"  {r['report_id']} | events={r['total_events']} | at={r['generated_at']}")
    if "ml_benchmarks" in names:
        rows = conn.execute("SELECT model_name, model_type, accuracy, recall, false_positive_rate "
                            "FROM ml_benchmarks ORDER BY benchmark_id;").fetchall()
        print(f"\n=== ml_benchmarks: {len(rows)} row(s) ===")
        for b in rows:
            print(f"  {b['model_name']} ({b['model_type']})  acc={b['accuracy']}%  "
                  f"recall={b['recall']}%  fpr={b['false_positive_rate']}%")
    conn.close()


if __name__ == "__main__":
    print_audit(sys.argv[1] if len(sys.argv) > 1 else os.path.join(DATA, "telemetry.db"))
    sys.exit(0)

import pytest  # noqa: E402

import database  # noqa: E402


def _load(name):
    with open(os.path.join(DATA, name), encoding="utf-8") as f:
        return json.load(f)


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    db = str(tmp_path_factory.mktemp("audit") / "telemetry.db")
    records = _load("normalized_telemetry.json")
    records = records if isinstance(records, list) else records["records"]
    inserted = database.insert_telemetry_records(records, db_path=db, scenario_path=os.path.join(DATA, "scenario_file.csv"))
    database.save_incident_metrics_to_db(_load("incident_report.json")["metrics"], db_path=db)
    database.save_ml_benchmarks_to_db(_load("ml_evaluation_results.json"), db_path=db)
    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    yield {"conn": conn, "records": records, "inserted": inserted}
    conn.close()


def test_the_three_tables_exist(built):
    names = {r["name"] for r in built["conn"].execute("SELECT name FROM sqlite_master WHERE type='table';")}
    assert TABLES <= names


def test_every_normalized_event_is_stored_once(built):
    total = built["conn"].execute("SELECT COUNT(*) FROM telemetry_events;").fetchone()[0]
    assert built["inserted"] == len(built["records"]) == total
    ids = built["conn"].execute("SELECT COUNT(DISTINCT event_id) FROM telemetry_events;").fetchone()[0]
    assert ids == total


def test_stored_labels_match_the_ml_evaluation(built):
    ds = _load("ml_evaluation_results.json")["dataset_summary"]
    c = built["conn"]
    attacks = c.execute("SELECT COUNT(*) FROM telemetry_events WHERE ground_truth_label = 1;").fetchone()[0]
    benign = c.execute("SELECT COUNT(*) FROM telemetry_events WHERE ground_truth_label = 0;").fetchone()[0]
    assert (attacks, benign) == (ds["attack_samples_count"], ds["benign_samples_count"])


def test_incident_metrics_row_matches_the_report(built):
    rows = built["conn"].execute("SELECT total_events FROM incident_metrics;").fetchall()
    assert len(rows) == 1
    assert rows[0]["total_events"] == _load("incident_report.json")["metrics"].get("total_telemetry_events", 0)


def test_benchmarks_match_the_ml_evaluation(built):
    ml = _load("ml_evaluation_results.json")
    rows = built["conn"].execute("SELECT model_name, model_type, recall FROM ml_benchmarks;").fetchall()
    assert len(rows) == len(ml["supervised_models"]) + (1 if ml.get("unsupervised_models") else 0)
    stored = {r["model_name"]: r["recall"] for r in rows if r["model_type"] == "SUPERVISED"}
    for name, m in ml["supervised_models"].items():
        assert stored[name] == pytest.approx(float(m["recall"]))
