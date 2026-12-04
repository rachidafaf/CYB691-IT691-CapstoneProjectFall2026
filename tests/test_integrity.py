"""SHA-256 sidecar enforcement on the supported local path (src/log_parser.py).

The sidecar hash is the integrity control at the evidence boundary: a handoff archive
that does not match its sidecar must stop ingestion BEFORE anything is extracted.
These tests mirror tests/deployment/test_handoff_layouts.py::test_wrong_hash_still_refused_for_new_layout
for the deployment replay path.
"""
import hashlib
import io
import os
import subprocess
import sys
import tarfile

import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(REPO, "src"))
sys.path.insert(0, REPO)

from log_parser import (  # noqa: E402
    IntegrityError,
    SecurityError,
    extract_tarball_if_needed,
    verify_sha256_sidecar,
)

EVE_LINE = b'{"timestamp":"2026-11-15T00:00:00.000000+0000","event_type":"flow"}\n'


def _make_handoff(tmp_path, name="ot_telemetry_handoff_9999-01-01.tar.gz"):
    """Tiny but real handoff archive containing one eve.json."""
    path = tmp_path / name
    with tarfile.open(path, "w:gz") as tar:
        info = tarfile.TarInfo("eve.json")
        info.size = len(EVE_LINE)
        tar.addfile(info, io.BytesIO(EVE_LINE))
    return path


def _write_sidecar(archive, digest):
    sidecar = archive.parent / (archive.name + ".sha256")
    sidecar.write_text(f"{digest}  {archive.name}\n", encoding="utf-8")
    return sidecar


def _sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _extracted_files(d):
    return [os.path.join(r, f) for r, _, fs in os.walk(d) for f in fs] if d.exists() else []


def test_matching_sidecar_verifies_and_extracts(tmp_path):
    archive = _make_handoff(tmp_path)
    _write_sidecar(archive, _sha256(archive))
    out = tmp_path / "out"
    assert verify_sha256_sidecar(str(archive)) is True
    assert extract_tarball_if_needed(str(archive), str(out)) == str(out)
    assert (out / "eve.json").read_bytes() == EVE_LINE


def test_mismatched_sidecar_stops_before_extraction(tmp_path):
    archive = _make_handoff(tmp_path)
    _write_sidecar(archive, "0" * 64)                     # wrong digest
    out = tmp_path / "out"
    assert verify_sha256_sidecar(str(archive)) is False
    with pytest.raises(IntegrityError, match="mismatch"):
        extract_tarball_if_needed(str(archive), str(out))
    assert _extracted_files(out) == []                    # nothing was written


def test_mismatch_cannot_be_overridden(tmp_path):
    """--allow-unverified covers a *missing* sidecar only, never a wrong one."""
    archive = _make_handoff(tmp_path)
    _write_sidecar(archive, "f" * 64)
    out = tmp_path / "out"
    with pytest.raises(IntegrityError):
        extract_tarball_if_needed(str(archive), str(out), allow_unverified=True)
    assert _extracted_files(out) == []


def test_missing_sidecar_is_refused_by_default(tmp_path):
    archive = _make_handoff(tmp_path)
    out = tmp_path / "out"
    assert verify_sha256_sidecar(str(archive)) is None
    with pytest.raises(IntegrityError, match="No .sha256 sidecar"):
        extract_tarball_if_needed(str(archive), str(out))
    assert _extracted_files(out) == []


def test_missing_sidecar_allowed_only_with_explicit_override(tmp_path):
    archive = _make_handoff(tmp_path)
    out = tmp_path / "out"
    extract_tarball_if_needed(str(archive), str(out), allow_unverified=True)
    assert (out / "eve.json").exists()


@pytest.mark.parametrize("content", ["", "   \n", "not-a-hash  file.tar.gz\n", "abc123\n"])
def test_empty_or_malformed_sidecar_is_a_mismatch_not_a_crash(tmp_path, content):
    archive = _make_handoff(tmp_path)
    (tmp_path / (archive.name + ".sha256")).write_text(content, encoding="utf-8")
    out = tmp_path / "out"
    assert verify_sha256_sidecar(str(archive)) is False
    with pytest.raises(IntegrityError):
        extract_tarball_if_needed(str(archive), str(out))
    assert _extracted_files(out) == []


def test_integrity_error_is_a_security_error():
    """main() catches SecurityError, so a mismatch takes the same clean stop as Tar-Slip."""
    assert issubclass(IntegrityError, SecurityError)


def test_cli_entry_point_exits_nonzero_and_extracts_nothing_on_mismatch(tmp_path):
    """End-to-end on the documented local command: python src/log_parser.py -i <archive>."""
    archive = _make_handoff(tmp_path, "ot_telemetry_handoff_9999-12-31.tar.gz")
    _write_sidecar(archive, "0" * 64)
    would_extract_to = os.path.join(REPO, "infrastructure", "extracted_handoff",
                                    "ot_telemetry_handoff_9999-12-31")
    proc = subprocess.run(
        [sys.executable, os.path.join(REPO, "src", "log_parser.py"), "-i", str(archive),
         "--db", str(tmp_path / "unused.db")],
        cwd=REPO, capture_output=True, text=True, timeout=120)
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert "Ingestion stopped before extraction" in proc.stdout
    assert not os.path.exists(would_extract_to)
