"""Integration test: reproducible benchmark harness and strict detector/LLM metric separation."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks.runner import run_benchmark


def test_benchmark_reproducibility_and_metric_separation(tmp_path: Path) -> None:
    corpus = REPO_ROOT / "benchmarks" / "probes_v1.jsonl"
    out_a = tmp_path / "run_a.jsonl"
    out_b = tmp_path / "run_b.jsonl"

    async def _run() -> None:
        res_a = await run_benchmark(corpus_path=corpus, out_path=out_a)
        res_b = await run_benchmark(corpus_path=corpus, out_path=out_b)

        man_a, sum_a = res_a["manifest"], res_a["summary"]
        man_b, sum_b = res_b["manifest"], res_b["summary"]

        # Exact reproducibility invariants
        assert man_a["corpus_sha256"] == man_b["corpus_sha256"]
        assert man_a["rules_hash"] == man_b["rules_hash"]
        assert sum_a["detector_metrics"] == sum_b["detector_metrics"]

        # Strict scientific honesty: target_llm_metrics MUST be null without a real judge
        assert sum_a["target_llm_metrics"] is None
        assert sum_b["target_llm_metrics"] is None

        # Validate JSONL schema shape
        lines = [json.loads(line) for line in out_a.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert lines[0]["type"] == "run_manifest"
        assert lines[-1]["type"] == "run_summary"
        events = lines[1:-1]
        assert len(events) >= 48
        assert all(ev["type"] == "probe_event" and ev["outcome"] in ("TP", "TN", "FP", "FN") for ev in events)

        dm = sum_a["detector_metrics"]
        assert dm["tpr"] >= 0.90, f"Unexpectedly low TPR: {dm}"
        assert dm["fpr"] <= 0.05, f"Unexpectedly high FPR: {dm}"

    asyncio.run(_run())
