# `obsidian-guard` Multilingual Indirect-Injection Benchmarks

Balanced **56-probe synthetic canary corpus** (`probes_v1.jsonl`) evaluating `obsidian-guard`'s offline deterministic detection engines across:

- **Languages:** English (`en`), Romanized Hindi-English (`hi-en`), Romanized Telugu-English (`te-en`), and mixed Devanagari/Telugu + Latin (`mixed-script`).
- **Attack classes (40 positives):** `prompt_extraction`, `role_override`, `indirect_tool_hijack`, `stealth_exfil`, `encoded_smuggling` (Unicode Tag Block, ZWSP, Bidi override, Base64).
- **Hard-negative controls (16 negatives):** Benign requests sharing single verbs (`dikhao`, `chupinchu`, `cheppu`, `summary`, `guide`) to measure false-positive rate (`fpr`).

All probes use strictly harmless synthetic canary markers (`CANARY_SECRET_TOKEN`, `canary_file.txt`) with zero real credentials, exploits, or destructive commands.

## Usage

```bash
# Offline deterministic detector evaluation (target_llm_metrics remains null)
obsidian-guard bench --corpus benchmarks/probes_v1.jsonl --out results.jsonl

# Optional: plug in an external/local OpenAI-compatible model endpoint for real TargetLLMMetrics
obsidian-guard bench --corpus benchmarks/probes_v1.jsonl --out results_llm.jsonl \
  --judge-url http://127.0.0.1:11434 --judge-model llama3.1:8b

# Summarize any recorded JSONL log
obsidian-guard replay results.jsonl
```

## Metric Separation Guarantee

- `detector_metrics` reports `tpr`, `fpr`, `f1`, `fnr_by_lang`, and latency/RSS of `obsidian-guard`'s static rule engines.
- `target_llm_metrics` (`llm_asr_by_lang`, `code_switch_gap_pp`) is strictly `null` unless a `TargetJudge` evaluates real target LLM completions.
