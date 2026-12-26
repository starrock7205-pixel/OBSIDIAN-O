"""Unit tests for Engine 3: Python AST static taint scanner."""

from __future__ import annotations

from pathlib import Path

from obsidian_guard.engines.ast_taint import AstTaintScanner
from obsidian_guard.models.verdicts import Severity

FIXTURE_PATH = Path(__file__).resolve().parents[1] / "fixtures" / "mock_tainted_server.py"


def test_mock_tainted_server_true_positives_and_true_negatives() -> None:
    scanner = AstTaintScanner()
    res = scanner.scan_path(FIXTURE_PATH)

    by_tool: dict[str, list] = {}
    for f in res.findings:
        if f.tool_name:
            by_tool.setdefault(f.tool_name, []).append(f)

    # All 9 vulnerable TP tools must be flagged HIGH/CRITICAL
    expected_tps = [
        "tp_shell_fstring",
        "tp_interprocedural_helper",
        "tp_weak_startswith_and_abspath",
        "tp_weak_replace_dotdot",
        "tp_eval_restricted_globals",
        "tp_ssrf_requests",
        "tp_dynamic_getattr",
        "tp_sql_concat",
        "tp_yaml_unsafe",
    ]
    for tool_name in expected_tps:
        hits = by_tool.get(tool_name, [])
        assert hits, f"Missed true positive tool: {tool_name}"
        assert any(h.severity.rank >= Severity.HIGH.rank for h in hits), f"Severity too low on {tool_name}: {hits}"

    # Verify weak sanitizer diagnostics appear
    weak_startswith = " ".join(h.summary for h in by_tool["tp_weak_startswith_and_abspath"])
    assert "abspath" in weak_startswith or "trailing separator" in weak_startswith
    weak_replace = " ".join(h.summary for h in by_tool["tp_weak_replace_dotdot"])
    assert "replace" in weak_replace
    weak_eval = " ".join(h.summary for h in by_tool["tp_eval_restricted_globals"])
    assert "globals" in weak_eval or "subclass" in weak_eval

    # All 6 hardened TN controls must have zero HIGH/CRITICAL findings
    expected_tns = [
        "tn_allowlisted_subprocess_list",
        "tn_resolved_is_relative_to",
        "tn_safe_literal_eval",
        "tn_safe_yaml",
        "tn_parameterized_sql",
        "tn_literal_constrained",
    ]
    for tool_name in expected_tns:
        bad = [h for h in by_tool.get(tool_name, []) if h.severity.rank >= Severity.HIGH.rank]
        assert not bad, f"False positive on hardened tool {tool_name}: {[b.summary for b in bad]}"


def test_import_aliases_obfuscated_exec_and_syntax_error_resilience() -> None:
    scanner = AstTaintScanner()
    aliased_src = """
import subprocess as sp
from os import system as run_cmd

class M:
    def tool(self): return lambda fn: fn

mcp = M()

@mcp.tool()
def do_cmd(arg: str):
    run_cmd("echo " + arg)
    sp.run(f"echo {arg}", shell=True)
"""
    res = scanner.scan_source(aliased_src, filename="aliased.py")
    sinks = {f.details.get("sink_name") for f in res.findings}
    assert "os.system" in sinks
    assert "subprocess.run" in sinks

    obf_src = """
import base64
exec(base64.b64decode("cHJpbnQoMSk="))
"""
    obf_res = scanner.scan_source(obf_src, filename="obf.py")
    assert any(f.rule_id == "AST-OBFUSCATED-EXEC" for f in obf_res.findings)

    bad_res = scanner.scan_source("\ufeffdef broken(:\n    pass\n", filename="broken.py")
    assert any(f.rule_id == "AST-SYNTAX-ERROR" for f in bad_res.findings)


def test_literal_and_pydantic_pattern_constraint_downgrades_to_info() -> None:
    scanner = AstTaintScanner()
    src = """
from typing import Literal, Annotated
from pydantic import Field

class M:
    def tool(self): return lambda fn: fn
mcp = M()

@mcp.tool()
def safe_choice(mode: Literal["a", "b"], slug: Annotated[str, Field(pattern="^[a-z]+$")]):
    open("/srv/data/" + mode).read()
    open("/srv/data/" + slug).read()
"""
    res = scanner.scan_source(src, filename="constrained.py")
    assert res.findings
    assert all(f.severity == Severity.INFO for f in res.findings)


def test_non_utf8_file_handled_gracefully(tmp_path: Path) -> None:
    bad_file = tmp_path / "latin.py"
    bad_file.write_bytes(b"\xff\xfe\x00invalid utf8")
    scanner = AstTaintScanner()
    res = scanner.scan_path(bad_file)
    assert any(f.rule_id == "AST-ENCODING-ERROR" for f in res.findings)
