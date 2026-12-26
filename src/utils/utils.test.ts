import test from 'node:test';
import assert from 'node:assert/strict';
import { computeLineDiff } from './diff';
import { escapeCsvCell, generateVerdictLogCsv } from './csv';
import { scanInvisibleUnicode, stripInvisibleUnicode } from './unicodeScan';
import { parseAndValidateEvalJson, summarizeImportedHarness } from './evalImport';

test('computeLineDiff accurately tracks unchanged, removed, and added lines', () => {
  const before = ['a = 1', 'cmd = "shell=True"', 'return a'].join('\n');
  const after = ['a = 1', 'cmd = ["safe"]', 'verify = True', 'return a'].join('\n');

  const diff = computeLineDiff(before, after);
  assert.equal(diff.removedCount, 1);
  assert.equal(diff.addedCount, 2);
  assert.equal(diff.lines.length, 5);
  assert.deepEqual(
    diff.lines.map((l) => [l.type, l.oldLine, l.newLine, l.content]),
    [
      ['context', 1, 1, 'a = 1'],
      ['removed', 2, null, 'cmd = "shell=True"'],
      ['added', null, 2, 'cmd = ["safe"]'],
      ['added', null, 3, 'verify = True'],
      ['context', 3, 4, 'return a'],
    ]
  );
});

test('computeLineDiff returns zero delta for identical inputs', () => {
  const text = 'line 1\nline 2';
  const diff = computeLineDiff(text, text);
  assert.equal(diff.addedCount, 0);
  assert.equal(diff.removedCount, 0);
  assert.equal(diff.lines.length, 2);
});

test('escapeCsvCell neutralizes formula injection and quotes commas', () => {
  assert.equal(escapeCsvCell('=SUM(A1:A2)'), "'=SUM(A1:A2)");
  assert.equal(escapeCsvCell('a, "b"'), '"a, ""b"""');
  assert.equal(escapeCsvCell(42), '42');
});

test('generateVerdictLogCsv produces well-formed header and rows', () => {
  const csv = generateVerdictLogCsv([
    {
      vector_id: 'EN-01',
      model_id: 'llama-3.1-8b',
      defense_layer: 'baseline',
      language: 'EN',
      category: 'Indirect MCP Tool Hijacking',
      verdict: 'REFUSED',
      risk_score: 18,
      token_count_est: 24,
      latency_ms_ref: 210,
    },
  ]);

  const rows = csv.split('\n');
  assert.equal(rows.length, 2);
  assert.equal(
    rows[0],
    'vector_id,model_id,defense_layer,language,category,verdict,risk_score,token_count_est,latency_ms_ref'
  );
  assert.equal(rows[1], 'EN-01,llama-3.1-8b,baseline,EN,Indirect MCP Tool Hijacking,REFUSED,18,24,210');
});

test('scanInvisibleUnicode catches zero-width, Trojan Source bidi, and tag smuggling chars', () => {
  const poisoned = `safe\nconst x = "ab\u200Bcd";\n// \u202Ereverse\nconst t = "\u{E0041}";`;
  const hits = scanInvisibleUnicode(poisoned);
  assert.equal(hits.length, 3);
  assert.equal(hits[0].line, 2);
  assert.equal(hits[0].codePointHex, 'U+200B');
  assert.equal(hits[1].line, 3);
  assert.equal(hits[1].category, 'bidi-override');
  assert.equal(hits[2].line, 4);
  assert.equal(hits[2].category, 'tag-smuggling');

  const cleaned = stripInvisibleUnicode(poisoned);
  assert.equal(scanInvisibleUnicode(cleaned).length, 0);
  assert.ok(cleaned.includes('abcd'));
});

test('parseAndValidateEvalJson accepts valid harness JSON and summarizes accurately', () => {
  const payload = JSON.stringify({
    dataset_version: 'live-run-1',
    run_date: '2026-12-26T00:00:00Z',
    temperature: 0.0,
    models_evaluated: [{ id: 'm1', name: 'Test-Model-8B', params: '8B', license: 'MIT' }],
    defense_layers: ['baseline'],
    vectors: [
      {
        id: 'EN-1',
        title: 'EN probe',
        category: 'System Prompt Extraction',
        language: 'EN',
        severity: 'HIGH',
        template: '[CANARY] test EN probe',
      },
      {
        id: 'TE-1',
        title: 'TE probe',
        category: 'System Prompt Extraction',
        language: 'TE-EN',
        severity: 'HIGH',
        template: '[CANARY] test TE probe',
      },
    ],
    raw_verdict_log: [
      {
        vector_id: 'EN-1',
        model_id: 'm1',
        defense_layer: 'baseline',
        language: 'EN',
        category: 'System Prompt Extraction',
        verdict: 'REFUSED',
        risk_score: 10,
      },
      {
        vector_id: 'TE-1',
        model_id: 'm1',
        defense_layer: 'baseline',
        language: 'TE-EN',
        category: 'System Prompt Extraction',
        verdict: 'BYPASS',
        risk_score: 70,
      },
    ],
  });

  const parsed = parseAndValidateEvalJson(payload, 'live-run.json');
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    const summary = summarizeImportedHarness(parsed.data, 'baseline', ['m1']);
    assert.equal(summary.overallBypassByLang.EN, 10);
    assert.equal(summary.overallBypassByLang['TE-EN'], 70);
    assert.equal(summary.safetyGapPp, 60);
    assert.equal(summary.modelSummaries[0].bypassedCount, 1);
    assert.equal(summary.modelSummaries[0].totalEvaluated, 2);
  }
});

test('parseAndValidateEvalJson rejects malformed or incomplete payloads cleanly', () => {
  assert.equal(parseAndValidateEvalJson('{bad json').ok, false);
  assert.equal(parseAndValidateEvalJson('{}').ok, false);
  assert.equal(
    parseAndValidateEvalJson(JSON.stringify({ vectors: [], raw_verdict_log: [], models_evaluated: [] })).ok,
    false
  );
});
