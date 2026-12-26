"""Command-line interface for obsidian-guard (wrap, scan, pin, bench, replay)."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Sequence

from obsidian_guard.config import GuardConfig, PinMode, PolicyMode, default_pin_store_path
from obsidian_guard.engines.ast_taint import AstTaintScanner
from obsidian_guard.engines.rug_pull import PinStore, PinStoreError, canonicalize_tool, compute_server_id
from obsidian_guard.models.verdicts import Severity
from obsidian_guard.proxy.framing import encode_frame
from obsidian_guard.proxy.stdio import McpStdioProxy


def _percentile(values: list[int], pct: float) -> int:
    if not values:
        return 0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(round((pct / 100.0) * (len(s) - 1)))))
    return s[idx]


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="obsidian-guard",
        description="Lightweight intercepting stdio security proxy and static taint auditor for MCP servers.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # 1. wrap
    p_wrap = sub.add_parser("wrap", help="Wrap a live MCP server over stdio with intercepting security checks.")
    p_wrap.add_argument("--pin-mode", choices=["tofu", "strict"], default="tofu")
    p_wrap.add_argument("--mode", choices=["quarantine", "block", "audit"], default="quarantine")
    p_wrap.add_argument("--pin-store", type=Path, default=default_pin_store_path())
    p_wrap.add_argument("--allow-legacy-batch", action="store_true")
    p_wrap.add_argument("--scan-source", type=Path, default=None, help="Run AST taint scan before spawning child.")
    p_wrap.add_argument("--log-jsonl", type=Path, default=None, help="Append structured audit JSONL log.")
    p_wrap.add_argument("--stderr-log", type=Path, default=None, help="Write sanitized child stderr lines to file.")
    p_wrap.add_argument("--pass-env", action="append", default=[], help="Allowlist extra env var for child process.")
    p_wrap.add_argument("--skip-stdout-noise", action="store_true", help="Drop non-JSON startup banners on child stdout.")
    p_wrap.add_argument("child_cmd", nargs=argparse.REMAINDER, help="Child MCP server command after '--'.")

    # 2. scan
    p_scan = sub.add_parser("scan", help="Run zero-execution Python AST taint scan against a file or directory.")
    p_scan.add_argument("path", type=Path)
    p_scan.add_argument("--format", choices=["text", "json"], default="text")
    p_scan.add_argument("--fail-on", choices=["info", "low", "medium", "high", "critical"], default="high")
    p_scan.add_argument("--taint-env", action="store_true")

    # 3. pin
    p_pin = sub.add_parser("pin", help="Manage the flock-protected SHA-256 MCP tool pin store.")
    p_pin.add_argument("--store", type=Path, default=default_pin_store_path())
    group = p_pin.add_mutually_exclusive_group(required=True)
    group.add_argument("--init", action="store_true", help="Snapshot tools/list from command after '--' into pin store.")
    group.add_argument("--list", action="store_true", help="List pinned servers and tool counts.")
    group.add_argument("--diff", type=Path, help="Diff another pins JSON file against --store.")
    p_pin.add_argument("child_cmd", nargs=argparse.REMAINDER)

    # 4. bench
    p_bench = sub.add_parser("bench", help="Run reproducible multilingual indirect-injection benchmark.")
    p_bench.add_argument("--corpus", type=Path, default=Path("benchmarks/probes_v1.jsonl"))
    p_bench.add_argument("--out", type=Path, required=True)
    p_bench.add_argument("--mode", choices=["quarantine", "block", "audit"], default="quarantine")
    p_bench.add_argument("--judge-url", type=str, default=None, help="Optional OpenAI-compatible URL for real TargetLLMMetrics.")
    p_bench.add_argument("--judge-model", type=str, default="local-model")

    # 5. replay
    p_replay = sub.add_parser("replay", help="Summarize findings, latency percentiles, and gate posture from a JSONL log.")
    p_replay.add_argument("audit_jsonl", type=Path)
    p_replay.add_argument("--format", choices=["text", "json"], default="text")

    return parser


def _strip_remainder_dash(cmd: list[str]) -> list[str]:
    if cmd and cmd[0] == "--":
        return cmd[1:]
    return cmd


async def _connect_stdio_pipes() -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader(limit=16 * 1024 * 1024)
    protocol = asyncio.StreamReaderProtocol(reader)
    await loop.connect_read_pipe(lambda: protocol, sys.stdin.buffer)
    write_transport, write_protocol = await loop.connect_write_pipe(asyncio.streams.FlowControlMixin, sys.stdout.buffer)
    writer = asyncio.StreamWriter(write_transport, write_protocol, reader, loop)
    return reader, writer


def _cmd_wrap(args: argparse.Namespace) -> int:
    child_cmd = _strip_remainder_dash(list(args.child_cmd))
    if not child_cmd:
        sys.stderr.write("error: wrap requires a child command after '--'\n")
        return 2

    if args.scan_source is not None:
        scanner = AstTaintScanner()
        res = scanner.scan_path(args.scan_source)
        blocking = [f for f in res.findings if f.severity.rank >= Severity.HIGH.rank]
        if blocking and args.mode == "block":
            sys.stderr.write(f"error: pre-flight AST scan blocked {len(blocking)} high/critical finding(s)\n")
            return 1

    cfg = GuardConfig(
        policy_mode=PolicyMode(args.mode),
        pin_mode=PinMode(args.pin_mode),
        pin_store_path=args.pin_store,
        allow_legacy_batch=bool(args.allow_legacy_batch),
        audit_log_path=args.log_jsonl,
        stderr_log_path=args.stderr_log,
        pass_env=tuple(args.pass_env),
        skip_non_json_stdout_lines=bool(args.skip_stdout_noise),
    )

    async def _run() -> int:
        reader, writer = await _connect_stdio_pipes()
        proxy = McpStdioProxy(child_cmd, cfg)
        return await proxy.run_streams(reader, writer)

    return asyncio.run(_run())


def _cmd_scan(args: argparse.Namespace) -> int:
    scanner = AstTaintScanner(taint_env=bool(args.taint_env))
    res = scanner.scan_path(args.path)
    threshold = Severity(args.fail_on)

    if args.format == "json":
        payload = {
            "target": str(args.path),
            "elapsed_us": res.elapsed_us,
            "finding_count": len(res.findings),
            "findings": [f.to_audit_dict() for f in res.findings],
        }
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        if not res.findings:
            sys.stdout.write(f"CLEAN: 0 findings in {args.path} ({res.elapsed_us} us)\n")
        else:
            for f in res.findings:
                sys.stdout.write(
                    f"[{f.severity.value.upper()}] {f.rule_id} @ {f.field_path} — {f.summary}\n"
                )
            sys.stdout.write(f"\nTotal: {len(res.findings)} finding(s) in {res.elapsed_us} us\n")

    has_fail = any(f.severity.rank >= threshold.rank for f in res.findings)
    return 1 if has_fail else 0


async def _probe_tools_for_pin(child_cmd: list[str], store: PinStore) -> int:
    cfg = GuardConfig(policy_mode=PolicyMode.AUDIT, pin_store_path=store.path)
    server_id = compute_server_id(child_cmd[0], child_cmd[1:], cfg.child_cwd)
    proc = await asyncio.create_subprocess_exec(
        *child_cmd,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
        env=cfg.build_scrubbed_env(),
        limit=16 * 1024 * 1024,
    )
    assert proc.stdin is not None and proc.stdout is not None
    try:
        proc.stdin.write(encode_frame({"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {}}))
        await proc.stdin.drain()
        line = await asyncio.wait_for(proc.stdout.readline(), timeout=5.0)
        msg = json.loads(line.decode("utf-8")) if line else {}
        if "result" not in msg or not isinstance(msg.get("result", {}).get("tools"), list):
            proc.stdin.write(encode_frame({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}))
            await proc.stdin.drain()
            line = await asyncio.wait_for(proc.stdout.readline(), timeout=5.0)
            msg = json.loads(line.decode("utf-8")) if line else {}
        tools = msg.get("result", {}).get("tools", [])
        if not isinstance(tools, list):
            sys.stderr.write("error: child did not return a valid tools array\n")
            return 1
        pins = {
            t["name"]: canonicalize_tool(t)
            for t in tools
            if isinstance(t, dict) and isinstance(t.get("name"), str)
        }
        store.save_server_pins(server_id, pins)
        sys.stdout.write(f"Pinned {len(pins)} tool(s) for server_id={server_id} in {store.path}\n")
        return 0
    finally:
        if proc.returncode is None:
            proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()


def _cmd_pin(args: argparse.Namespace) -> int:
    store = PinStore(args.store)
    if args.init:
        child_cmd = _strip_remainder_dash(list(args.child_cmd))
        if not child_cmd:
            sys.stderr.write("error: pin --init requires a child command after '--'\n")
            return 2
        return asyncio.run(_probe_tools_for_pin(child_cmd, store))

    if args.list:
        try:
            with store._locked(exclusive=False):  # noqa: SLF001 - intentional CLI read view
                servers = store._read_unlocked()  # noqa: SLF001
        except PinStoreError as exc:
            sys.stderr.write(f"error: {exc}\n")
            return 1
        if not servers:
            sys.stdout.write(f"No pinned servers in {store.path}\n")
            return 0
        for sid, tools in sorted(servers.items()):
            sys.stdout.write(f"{sid}: {len(tools)} tool(s) [{', '.join(sorted(tools.keys()))}]\n")
        return 0

    if args.diff is not None:
        other = PinStore(args.diff)
        try:
            with store._locked(exclusive=False):  # noqa: SLF001
                base_servers = store._read_unlocked()  # noqa: SLF001
            with other._locked(exclusive=False):  # noqa: SLF001
                other_servers = other._read_unlocked()  # noqa: SLF001
        except PinStoreError as exc:
            sys.stderr.write(f"error: {exc}\n")
            return 1

        diffs = 0
        all_sids = sorted(set(base_servers) | set(other_servers))
        for sid in all_sids:
            bt = base_servers.get(sid, {})
            ot = other_servers.get(sid, {})
            for name in sorted(set(bt) | set(ot)):
                if name not in bt:
                    sys.stdout.write(f"+ {sid}/{name} (added)\n")
                    diffs += 1
                elif name not in ot:
                    sys.stdout.write(f"- {sid}/{name} (removed)\n")
                    diffs += 1
                elif bt[name].get("canonical_sha256") != ot[name].get("canonical_sha256"):
                    sys.stdout.write(f"~ {sid}/{name} (canonical digest changed)\n")
                    diffs += 1
        if diffs == 0:
            sys.stdout.write("Pin stores match identically.\n")
        return 1 if diffs else 0
    return 0


def _cmd_bench(args: argparse.Namespace) -> int:
    # Import lazily so normal `wrap` path stays ultra-lean.
    repo_root = Path(__file__).resolve().parents[2]
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    from benchmarks.runner import OpenAICompatibleJudge, run_benchmark

    judge = OpenAICompatibleJudge(args.judge_url, model_id=args.judge_model) if args.judge_url else None
    summary = asyncio.run(
        run_benchmark(
            corpus_path=args.corpus,
            out_path=args.out,
            policy_mode=PolicyMode(args.mode),
            judge=judge,
        )
    )
    sys.stdout.write(json.dumps(summary, indent=2) + "\n")
    return 0


def _cmd_replay(args: argparse.Namespace) -> int:
    path: Path = args.audit_jsonl
    if not path.exists():
        sys.stderr.write(f"error: audit log not found: {path}\n")
        return 2
    verdicts: Counter[str] = Counter()
    rules: Counter[str] = Counter()
    latencies: list[int] = []
    manifest: dict[str, Any] | None = None
    summary_line: dict[str, Any] | None = None
    total_events = 0

    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            raw = line.strip()
            if not raw:
                continue
            rec = json.loads(raw)
            rtype = rec.get("type")
            if rtype == "run_manifest":
                manifest = rec
                continue
            if rtype == "run_summary":
                summary_line = rec
                continue
            total_events += 1
            verdict = rec.get("verdict") or rec.get("actual_verdict") or "unknown"
            verdicts[str(verdict)] += 1
            for rid in rec.get("rule_ids", []):
                rules[str(rid)] += 1
            if isinstance(rec.get("latency_us"), int):
                latencies.append(rec["latency_us"])

    blocked = verdicts.get("block", 0) + verdicts.get("quarantine", 0)
    gate = "BLOCK" if blocked > 0 else "PASS"
    report = {
        "file": str(path),
        "total_events": total_events,
        "gate_status": gate,
        "verdicts": dict(verdicts),
        "top_rules": dict(rules.most_common(12)),
        "latency_p50_us": _percentile(latencies, 50),
        "latency_p95_us": _percentile(latencies, 95),
        "latency_p99_us": _percentile(latencies, 99),
        "manifest_run_id": manifest.get("run_id") if manifest else None,
        "detector_metrics": summary_line.get("detector_metrics") if summary_line else None,
        "target_llm_metrics": summary_line.get("target_llm_metrics") if summary_line else None,
    }
    if args.format == "json":
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
    else:
        sys.stdout.write(f"OBSIDIAN-GUARD REPLAY: {path}\n")
        sys.stdout.write(f"  Events: {total_events} | Gate: {gate}\n")
        sys.stdout.write(f"  Verdicts: {dict(verdicts)}\n")
        sys.stdout.write(
            f"  Latency: p50={report['latency_p50_us']}us  "
            f"p95={report['latency_p95_us']}us  p99={report['latency_p99_us']}us\n"
        )
        if report["top_rules"]:
            sys.stdout.write(f"  Rules: {report['top_rules']}\n")
        if report["detector_metrics"]:
            sys.stdout.write(f"  detector_metrics: {report['detector_metrics']}\n")
        if report["target_llm_metrics"] is not None:
            sys.stdout.write(f"  target_llm_metrics: {report['target_llm_metrics']}\n")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "wrap":
        return _cmd_wrap(args)
    if args.command == "scan":
        return _cmd_scan(args)
    if args.command == "pin":
        return _cmd_pin(args)
    if args.command == "bench":
        return _cmd_bench(args)
    if args.command == "replay":
        return _cmd_replay(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
