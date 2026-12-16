"""CLI tests for dpdp-rag-audit."""
import json

from dpdp_rag_audit.cli import main


def test_cli_scan_demo_json_and_output_file(tmp_path):
    out_file = tmp_path / "dpdp_report.json"
    rc = main(["scan", "--demo", "--format", "json", "-o", str(out_file)])
    assert rc == 1
    assert out_file.exists()
    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert data["status"] == "NON_COMPLIANT"
    assert data["violation_count"] >= 3


def test_cli_scan_clean_file_exits_zero(tmp_path, capsys):
    clean = tmp_path / "clean.md"
    clean.write_text("Traefik ingress routing documentation with no personal data.", encoding="utf-8")
    rc = main(["scan", str(clean), "--format", "markdown"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "COMPLIANT" in out


def test_cli_scan_missing_target_exits_two():
    rc = main(["scan", "/nonexistent/path/to/docs"])
    assert rc == 2


def test_cli_redact_to_output_file(tmp_path):
    src = tmp_path / "raw.txt"
    dst = tmp_path / "clean.txt"
    src.write_text("PAN: ABCDE1234F", encoding="utf-8")
    rc = main(["redact", str(src), "-o", str(dst)])
    assert rc == 0
    assert "ABCDE1234F" not in dst.read_text(encoding="utf-8")
