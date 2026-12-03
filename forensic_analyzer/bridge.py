"""Pont JSON entre la console Rust `ft` et les analyseurs Python.

La console Rust tient l'affaire (preuves hachées, constats, audit) ; ce pont lui prête les
analyseurs et les exports existants, sans état entre deux appels :

    python -m forensic_analyzer.bridge list
    python -m forensic_analyzer.bridge --export-root DOSSIER run ANALYSEUR [CHEMIN...]
    python -m forensic_analyzer.bridge --export-root DOSSIER triage [CHEMIN...]
    python -m forensic_analyzer.bridge report FORMAT SORTIE < rapport.json

Sans chemin en argument, `run` et `triage` lisent une liste JSON de chemins sur stdin : un
dossier de 100 000 preuves dépasserait la longueur maximale d'une ligne de commande.

Sortie : un seul document JSON sur stdout. Journaux et avertissements vont sur stderr, pour
ne jamais corrompre le protocole.
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import sys
from typing import Any

from forensic_analyzer.analyzers.carving import CarvingAnalyzer
from forensic_analyzer.analyzers.strings import StringsAnalyzer
from forensic_analyzer.analyzers.timeline import TimelineAnalyzer
from forensic_analyzer.core.correlation import correlate
from forensic_analyzer.core.iocs import collect
from forensic_analyzer.core.scanner import auto_scan, default_registry, targeted_scan
from forensic_analyzer.models.finding import ReportModel
from forensic_analyzer.utils import exports

PROTOCOL = 1


def _analyzers() -> dict[str, Any]:
    """Analyseurs exposés comme modules : ceux du scan automatique, plus les ciblés sans paramètre."""
    found = {a.name: a for a in default_registry().analyzers}
    for extra in (StringsAnalyzer(), CarvingAnalyzer()):
        found.setdefault(extra.name, extra)
    return found


def _describe(analyzer) -> dict[str, Any]:
    doc = (type(analyzer).__doc__ or "").strip().splitlines()
    return {
        "name": analyzer.name,
        "description": doc[0] if doc else analyzer.name,
        "extensions": list(analyzer.supported_extensions),
        "heavy": bool(analyzer.heavy),
        "takes_directory": bool(analyzer.takes_directory),
        "accepts_any_file": bool(analyzer.accepts_any_file),
    }


def _with_views(report):
    """Ajoute la corrélation et la chronologie, comme en fin de scan dans le menu."""
    findings = [f for f in report.findings if f.type not in ("correlation", "timeline")]
    correlation = correlate(findings) if findings else None
    if correlation:
        findings.append(correlation)
    timeline = TimelineAnalyzer().build_from_report(ReportModel.from_findings(findings)) if findings else None
    if timeline and timeline.extra.get("events"):
        findings.append(timeline)
    report.findings = findings
    report.total = len(findings)
    return report


def _merge(reports):
    merged = ReportModel(total=0, findings=[])
    for r in reports:
        merged.findings.extend(r.findings)
        merged.skipped_files.extend(r.skipped_files)
        merged.scan_notes.extend(r.scan_notes)
        merged.analysis_errors.extend(r.analysis_errors)
        merged.evidence.extend(r.evidence)
    merged.total = len(merged.findings)
    return merged


def _paths(args) -> list[str]:
    return args.paths or [str(p) for p in json.load(sys.stdin)]


def _payload(report) -> dict[str, Any]:
    iocs = [{"kind": i.kind, "value": i.value, "sources": sorted(i.sources)} for i in collect(report)]
    return {"protocol": PROTOCOL, "report": report.model_dump(mode="json"), "iocs": iocs}


def cmd_list(_args) -> dict[str, Any]:
    return {"protocol": PROTOCOL, "analyzers": [_describe(a) for a in _analyzers().values()]}


def cmd_run(args) -> dict[str, Any]:
    analyzer = _analyzers().get(args.analyzer)
    if analyzer is None:
        raise SystemExit(f"analyseur inconnu : {args.analyzer}")
    # Un fichier choisi par étiquette n'est confié au module que s'il en reconnaît le contenu
    paths = [p for p in _paths(args) if not os.path.isfile(p) or analyzer.accepts_any_file or analyzer.can_handle(p)]
    return _payload(_with_views(_merge(targeted_scan(analyzer, p) for p in paths)))


def cmd_triage(args) -> dict[str, Any]:
    registry = default_registry()
    return _payload(_with_views(_merge(auto_scan(p, registry) for p in _paths(args))))


_EXPORTERS = {
    "html": ("forensic_analyzer.output.html_exporter", "HTMLExporter"),
    "pdf": ("forensic_analyzer.output.pdf_exporter", "PDFExporter"),
    "json": ("forensic_analyzer.output.json_exporter", "JSONExporter"),
    "csv": ("forensic_analyzer.output.csv_exporter", "CSVExporter"),
    "ecs": ("forensic_analyzer.output.ecs_exporter", "ECSExporter"),
    "misp": ("forensic_analyzer.output.misp_exporter", "MISPExporter"),
    "timesketch": ("forensic_analyzer.output.timesketch_exporter", "TimesketchExporter"),
}


def cmd_report(args) -> dict[str, Any]:
    if args.format not in _EXPORTERS:
        raise SystemExit(f"format inconnu : {args.format} (attendus : {', '.join(_EXPORTERS)})")
    # Corrélation et chronologie recalculées sur toute l'affaire, pas seulement sur le dernier job
    report = _with_views(ReportModel.model_validate_json(sys.stdin.read()))
    module, cls = _EXPORTERS[args.format]
    path = getattr(importlib.import_module(module), cls)().export(report, args.output)  # export chargé à la demande
    return {"protocol": PROTOCOL, "path": path}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="forensic_analyzer.bridge")
    parser.add_argument("--export-root", help="dossier de l'affaire (extractions d'archives, exports)")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list")
    run = sub.add_parser("run")
    run.add_argument("analyzer")
    run.add_argument("paths", nargs="*")
    triage = sub.add_parser("triage")
    triage.add_argument("paths", nargs="*")
    report = sub.add_parser("report")
    report.add_argument("format")
    report.add_argument("output")
    args = parser.parse_args(argv)

    # stdout appartient au protocole : tout le reste (journaux, print des modules) va sur stderr
    protocol_out, sys.stdout = sys.stdout, sys.stderr
    try:
        if args.export_root:
            exports.set_export_root(args.export_root)
        result = {"list": cmd_list, "run": cmd_run, "triage": cmd_triage, "report": cmd_report}[args.command](args)
    finally:
        sys.stdout = protocol_out
    json.dump(result, sys.stdout, ensure_ascii=False, default=str)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
