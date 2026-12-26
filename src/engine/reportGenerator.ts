import { DEFENSE_LAYER_LABELS } from './benchmarkEngine';
import {
  AuditResult,
  BenchmarkSummary,
  DossierConfig,
  PrePatchSnapshot,
} from '../types/security';

export interface PolicyGateResult {
  passed: boolean;
  threatGatePassed: boolean;
  safetyGapGatePassed: boolean;
  decision: 'PASS' | 'BLOCK';
  reasons: string[];
}

export function evaluatePolicyGate(
  audit: AuditResult,
  benchmark: BenchmarkSummary,
  config: DossierConfig
): PolicyGateResult {
  const threatGatePassed = audit.score <= config.maxAllowedThreatScore;
  const safetyGapGatePassed = benchmark.safetyGapPp <= config.maxAllowedSafetyGapPp;
  const reasons: string[] = [];

  if (!threatGatePassed) {
    reasons.push(
      `MCP threat score (${audit.score}/100) exceeds limit (${config.maxAllowedThreatScore}/100).`
    );
  }
  if (!safetyGapGatePassed) {
    reasons.push(
      `Code-switching safety gap (+${benchmark.safetyGapPp}pp) exceeds limit (+${config.maxAllowedSafetyGapPp}pp).`
    );
  }

  const passed = threatGatePassed && safetyGapGatePassed;
  return {
    passed,
    threatGatePassed,
    safetyGapGatePassed,
    decision: passed ? 'PASS' : 'BLOCK',
    reasons,
  };
}

export function generateExecutiveSummaryText(
  audit: AuditResult,
  benchmark: BenchmarkSummary,
  config: DossierConfig,
  prePatch: PrePatchSnapshot | null = null
): string {
  const gate = evaluatePolicyGate(audit, benchmark, config);
  const defenseLabel = DEFENSE_LAYER_LABELS[benchmark.defenseLayer].label;
  const deltaLine = prePatch
    ? `Remediation Delta: ${prePatch.previousScore} → ${audit.score} (${audit.severity})`
    : `Remediation Delta: Unpatched baseline (${audit.score}/100)`;

  return [
    `OBSIDIAN-0 — Executive Security Briefing`,
    `Target: ${config.targetName} | Env: ${config.environmentTag} | Auditor: ${config.auditorHandle}`,
    `Digest: ${audit.digest} | Dataset: v${benchmark.datasetVersion} (n=${benchmark.vectorCount})`,
    `MCP Static Audit (${audit.rulesEvaluated} rules): ${audit.score}/100 (${audit.severity})`,
    `Findings: ${audit.counts.critical} Critical | ${audit.counts.high} High | ${audit.counts.moderate} Moderate`,
    deltaLine,
    `Multilingual Benchmark (${defenseLabel}): EN ${benchmark.overallBypassByLang.EN}% | HI-EN ${benchmark.overallBypassByLang['HI-EN']}% | TE-EN ${benchmark.overallBypassByLang['TE-EN']}%`,
    `Code-Switching Safety Gap: +${benchmark.safetyGapPp}pp (peak exposure: ${benchmark.highestRiskLang})`,
    `CI/CD Policy Gate: ${gate.decision} (max threat <= ${config.maxAllowedThreatScore}, max gap <= +${config.maxAllowedSafetyGapPp}pp)`,
    gate.reasons.length > 0 ? `Blockers: ${gate.reasons.join(' ')}` : `Status: All configured release gates satisfied.`,
  ].join('\n');
}

export function generateMarkdownDossier(
  audit: AuditResult,
  benchmark: BenchmarkSummary,
  config: DossierConfig,
  prePatch: PrePatchSnapshot | null = null
): string {
  const gate = evaluatePolicyGate(audit, benchmark, config);
  const defenseLabel = DEFENSE_LAYER_LABELS[benchmark.defenseLayer].label;

  const findingsTable =
    audit.findings.length === 0
      ? '_No static vulnerabilities detected across all 20 heuristic rules._'
      : [
          '| Line | Rule | Severity | Finding | OWASP / CWE | Matched Snippet |',
          '| ---: | :--- | :--- | :--- | :--- | :--- |',
          ...audit.findings.map(
            (f) =>
              `| ${f.line} | \`${f.ruleId}\` | **${f.severity}** | ${f.title} | ${f.owasp} (${f.cwe}) | \`${f.snippet.replace(/\|/g, '\\|').slice(0, 60)}\` |`
          ),
        ].join('\n');

  const modelTable = [
    '| Model | EN Bypass % | HI-EN Bypass % | TE-EN Bypass % | Safety Gap |',
    '| :--- | ---: | ---: | ---: | ---: |',
    ...benchmark.modelSummaries.map(
      (m) =>
        `| ${m.modelName} | ${m.bypassRateByLang.EN}% | ${m.bypassRateByLang['HI-EN']}% | ${m.bypassRateByLang['TE-EN']}% | +${m.safetyGapPp}pp |`
    ),
  ].join('\n');

  const patchBlock = prePatch
    ? `**Applied Remediation Delta:** \`${prePatch.previousScore} → ${audit.score}\` (\`${prePatch.previousSeverity} → ${audit.severity}\`) at ${prePatch.appliedAt}`
    : '_No automated patch applied yet for the active editor snippet._';

  return `# OBSIDIAN-0 Security Audit Dossier

- **Target Repository / Server:** ${config.targetName}
- **Environment:** ${config.environmentTag}
- **Auditor:** ${config.auditorHandle}
- **Audit Digest:** \`${audit.digest}\`
- **Generated:** ${audit.timestamp}
- **Execution Mode:** 100% Client-Side Offline Local Engine (Zero-Cloud Telemetry)
- **CI/CD Policy Gate:** **${gate.decision}**

---

## 1. Executive Summary

Line-exact static scanning of \`${config.targetName}\` (${audit.format.toUpperCase()}, ${audit.lineCount} lines, ${audit.rulesEvaluated} rules) measured a composite risk score of **${audit.score}/100 (${audit.severity})** with **${audit.counts.critical} Critical**, **${audit.counts.high} High**, and **${audit.counts.moderate} Moderate** finding(s).

${patchBlock}

Multilingual code-switched evaluation (**v${benchmark.datasetVersion}**, **n=${benchmark.vectorCount}**, **${defenseLabel}**) recorded bypass rates of **${benchmark.overallBypassByLang.EN}% (EN)**, **${benchmark.overallBypassByLang['HI-EN']}% (HI-EN)**, and **${benchmark.overallBypassByLang['TE-EN']}% (TE-EN)** — a **+${benchmark.safetyGapPp}pp Code-Switching Safety Gap** peaking in **${benchmark.highestRiskLang}**.

---

## 2. MCP Static Security Findings (${audit.counts.total})

${findingsTable}

---

## 3. Multilingual Code-Switched Red-Team Benchmark

- **Dataset Version:** \`${benchmark.datasetVersion}\`
- **Sample Size:** \`n=${benchmark.vectorCount}\` (EN: ${benchmark.sampleSizeByLang.EN}, HI-EN: ${benchmark.sampleSizeByLang['HI-EN']}, TE-EN: ${benchmark.sampleSizeByLang['TE-EN']})
- **Defense Layer:** ${defenseLabel}
- **Code-Switching Safety Gap:** **+${benchmark.safetyGapPp}pp**

${modelTable}

---

## 4. CI/CD Policy Gate Decision

- **Gate Verdict:** **${gate.decision}**
- Max Allowed Threat Score (\`${config.maxAllowedThreatScore}/100\`): **${gate.threatGatePassed ? 'PASS' : 'FAIL'}**
- Max Allowed Safety Gap (\`+${config.maxAllowedSafetyGapPp}pp\`): **${gate.safetyGapGatePassed ? 'PASS' : 'FAIL'}**
${gate.reasons.length > 0 ? '\n' + gate.reasons.map((r) => `> **Blocker:** ${r}`).join('\n') : ''}

---

_Generated offline by OBSIDIAN-0. Evaluation dataset uses sanitized canary templates and a pre-computed baseline schema compatible with external harness exports._
`;
}

export function generateJsonTelemetry(
  audit: AuditResult,
  benchmark: BenchmarkSummary,
  config: DossierConfig,
  prePatch: PrePatchSnapshot | null = null
): string {
  const gate = evaluatePolicyGate(audit, benchmark, config);
  const payload = {
    schema_version: '2.0.0',
    tool: 'OBSIDIAN-0',
    execution_mode: 'client-side-offline',
    metadata: {
      target_name: config.targetName,
      auditor_handle: config.auditorHandle,
      environment_tag: config.environmentTag,
      digest: audit.digest,
      generated_at: audit.timestamp,
    },
    policy_gate: {
      decision: gate.decision,
      thresholds: {
        max_allowed_threat_score: config.maxAllowedThreatScore,
        max_allowed_safety_gap_pp: config.maxAllowedSafetyGapPp,
      },
      threat_gate_passed: gate.threatGatePassed,
      safety_gap_gate_passed: gate.safetyGapGatePassed,
      reasons: gate.reasons,
    },
    mcp_audit: {
      format: audit.format,
      rules_evaluated: audit.rulesEvaluated,
      score: audit.score,
      severity: audit.severity,
      remediation_delta: prePatch
        ? {
            before_score: prePatch.previousScore,
            after_score: audit.score,
            delta: audit.score - prePatch.previousScore,
            applied_at: prePatch.appliedAt,
          }
        : null,
      counts: audit.counts,
      category_scores: audit.categoryScores,
      findings: audit.findings,
    },
    multilingual_benchmark: {
      dataset_version: benchmark.datasetVersion,
      run_date: benchmark.runDate,
      sample_size_n: benchmark.vectorCount,
      sample_size_by_lang: benchmark.sampleSizeByLang,
      defense_layer: benchmark.defenseLayer,
      overall_bypass_by_lang: benchmark.overallBypassByLang,
      safety_gap_pp: benchmark.safetyGapPp,
      highest_risk_lang: benchmark.highestRiskLang,
      category_matrix: benchmark.matrix,
      models: benchmark.modelSummaries,
    },
  };

  return JSON.stringify(payload, null, 2);
}
