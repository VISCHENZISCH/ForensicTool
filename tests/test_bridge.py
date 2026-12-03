"""Pont JSON utilisé par la console Rust `ft` : protocole stable, stdout réservé au JSON."""

from __future__ import annotations

import json
import subprocess
import sys

ROOT = __file__.rsplit("/tests/", 1)[0]


def _bridge(*args: str, stdin: str = "") -> dict:
    proc = subprocess.run(  # nosec B603 - interpréteur du test, arguments fixes
        [sys.executable, "-m", "forensic_analyzer.bridge", *args], input=stdin, capture_output=True, text=True, cwd=ROOT, check=True
    )
    return json.loads(proc.stdout)  # un seul document JSON : aucun journal ne doit s'y mêler


def test_list_exposes_analyzers_with_their_flags():
    analyzers = {a["name"]: a for a in _bridge("list")["analyzers"]}
    assert {"evtx", "log_analyzer", "linux_artifacts", "strings"} <= analyzers.keys()
    assert analyzers["linux_artifacts"]["takes_directory"] is True
    assert analyzers["disk"]["heavy"] is True


def test_triage_reads_paths_from_stdin_and_keeps_stdout_clean(tmp_path):
    evidence = tmp_path / "preuves"
    evidence.mkdir()
    lines = [
        f"2026-11-04T09:14:{10 + i:02d}Z ACCESS user=nadia.k host=ws-07 share=Finance path=/r/f{i}.xlsx action=rename result=allow new_name=f{i}.xlsx.locked"
        for i in range(25)
    ]
    (evidence / "access.log").write_text("\n".join(lines) + "\n")
    answer = _bridge("--export-root", str(tmp_path / "affaire"), "triage", stdin=json.dumps([str(evidence)]))
    types = [f["type"] for f in answer["report"]["findings"]]
    assert answer["protocol"] == 1 and "log_analysis" in types


def test_report_recomputes_views_and_writes_the_file(tmp_path):
    report = {"total": 0, "findings": [], "case_id": "INC-1"}
    out = tmp_path / "r.json"
    answer = _bridge("report", "json", str(out), stdin=json.dumps(report))
    assert answer["path"] == str(out)
    assert json.loads(out.read_text())["case_id"] == "INC-1"
