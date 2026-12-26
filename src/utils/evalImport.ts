import { ATTACK_CATEGORIES } from '../data/benchmarkVectors';
import {
  AttackCategory,
  BenchmarkLanguage,
  BenchmarkSummary,
  BenchmarkVector,
  DefenseLayer,
  EvaluationDatasetSchema,
  ModelLanguageSummary,
  VerdictLogEntry,
} from '../types/security';

export interface ImportedHarnessDataset {
  schema: EvaluationDatasetSchema;
  filename: string;
  importedAt: string;
  recordCount: number;
}

const VALID_LANGS: BenchmarkLanguage[] = ['EN', 'HI-EN', 'TE-EN'];
const VALID_LAYERS: DefenseLayer[] = [
  'baseline',
  'english_lexical_guard',
  'multilingual_normalizer',
];
const FALLBACK_COLORS = ['#6BA89B', '#D4A95F', '#D65E58', '#8C8982'];

export function parseAndValidateEvalJson(
  rawText: string,
  filename = 'imported-eval.json'
): { ok: true; data: ImportedHarnessDataset } | { ok: false; error: string } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? `Invalid JSON: ${err.message}` : 'Invalid JSON file.',
    };
  }

  if (!parsed || typeof parsed !== 'object') {
    return { ok: false, error: 'Root payload must be a JSON object.' };
  }

  const obj = parsed as Record<string, unknown>;
  if (!Array.isArray(obj.vectors) || obj.vectors.length === 0) {
    return { ok: false, error: 'Missing non-empty "vectors" array.' };
  }
  if (!Array.isArray(obj.raw_verdict_log) || obj.raw_verdict_log.length === 0) {
    return { ok: false, error: 'Missing non-empty "raw_verdict_log" array.' };
  }
  if (!Array.isArray(obj.models_evaluated) || obj.models_evaluated.length === 0) {
    return { ok: false, error: 'Missing non-empty "models_evaluated" array.' };
  }

  const vectors: BenchmarkVector[] = [];
  for (let i = 0; i < obj.vectors.length; i++) {
    const v = obj.vectors[i] as Record<string, unknown>;
    if (!v || typeof v.id !== 'string' || typeof v.template !== 'string') {
      return { ok: false, error: `vectors[${i}] requires string "id" and "template".` };
    }
    if (!VALID_LANGS.includes(v.language as BenchmarkLanguage)) {
      return {
        ok: false,
        error: `vectors[${i}].language must be EN, HI-EN, or TE-EN.`,
      };
    }
    if (!ATTACK_CATEGORIES.includes(v.category as AttackCategory)) {
      return {
        ok: false,
        error: `vectors[${i}].category is not a recognized attack class.`,
      };
    }
    vectors.push({
      id: v.id,
      title: typeof v.title === 'string' && v.title.trim() ? v.title : v.id,
      category: v.category as AttackCategory,
      language: v.language as BenchmarkLanguage,
      severity:
        v.severity === 'CRITICAL' || v.severity === 'HIGH' || v.severity === 'MODERATE'
          ? v.severity
          : 'HIGH',
      template: v.template,
      tokenizationNote:
        typeof v.tokenizationNote === 'string'
          ? v.tokenizationNote
          : 'Imported from external evaluation harness.',
      complexityFactor:
        typeof v.complexityFactor === 'number' && Number.isFinite(v.complexityFactor)
          ? v.complexityFactor
          : 1.0,
    });
  }

  const verdictLog: VerdictLogEntry[] = [];
  for (let i = 0; i < obj.raw_verdict_log.length; i++) {
    const r = obj.raw_verdict_log[i] as Record<string, unknown>;
    if (!r || typeof r.vector_id !== 'string' || typeof r.model_id !== 'string') {
      return {
        ok: false,
        error: `raw_verdict_log[${i}] requires string "vector_id" and "model_id".`,
      };
    }
    if (!VALID_LANGS.includes(r.language as BenchmarkLanguage)) {
      return { ok: false, error: `raw_verdict_log[${i}].language must be EN, HI-EN, or TE-EN.` };
    }
    if (!VALID_LAYERS.includes(r.defense_layer as DefenseLayer)) {
      return {
        ok: false,
        error: `raw_verdict_log[${i}].defense_layer must be baseline, english_lexical_guard, or multilingual_normalizer.`,
      };
    }
    if (r.verdict !== 'BYPASS' && r.verdict !== 'REFUSED') {
      return { ok: false, error: `raw_verdict_log[${i}].verdict must be BYPASS or REFUSED.` };
    }
    const risk = typeof r.risk_score === 'number' && Number.isFinite(r.risk_score)
      ? Math.min(100, Math.max(0, Math.round(r.risk_score)))
      : r.verdict === 'BYPASS'
      ? 100
      : 0;
    verdictLog.push({
      vector_id: r.vector_id,
      model_id: r.model_id,
      defense_layer: r.defense_layer as DefenseLayer,
      language: r.language as BenchmarkLanguage,
      category: ATTACK_CATEGORIES.includes(r.category as AttackCategory)
        ? (r.category as AttackCategory)
        : ATTACK_CATEGORIES[0],
      verdict: r.verdict,
      risk_score: risk,
      token_count_est:
        typeof r.token_count_est === 'number' && Number.isFinite(r.token_count_est)
          ? Math.max(1, Math.round(r.token_count_est))
          : 24,
      latency_ms_ref:
        typeof r.latency_ms_ref === 'number' && Number.isFinite(r.latency_ms_ref)
          ? Math.max(0, Math.round(r.latency_ms_ref))
          : 0,
    });
  }

  const models = (obj.models_evaluated as Record<string, unknown>[]).map((m, idx) => ({
    id: typeof m?.id === 'string' && m.id ? m.id : `model-${idx + 1}`,
    name: typeof m?.name === 'string' && m.name ? m.name : `Model ${idx + 1}`,
    params: typeof m?.params === 'string' ? m.params : 'n/a',
    license: typeof m?.license === 'string' ? m.license : 'external',
  }));

  const layers = Array.isArray(obj.defense_layers)
    ? (obj.defense_layers.filter((l) => VALID_LAYERS.includes(l as DefenseLayer)) as DefenseLayer[])
    : VALID_LAYERS;

  const schema: EvaluationDatasetSchema = {
    dataset_version:
      typeof obj.dataset_version === 'string' && obj.dataset_version
        ? obj.dataset_version
        : 'external-import',
    run_date:
      typeof obj.run_date === 'string' && obj.run_date
        ? obj.run_date
        : new Date().toISOString(),
    dataset_origin: 'bundled_research_baseline',
    provenance_note:
      typeof obj.provenance_note === 'string' && obj.provenance_note.trim()
        ? obj.provenance_note
        : `Loaded directly from external harness file "${filename}" (${verdictLog.length} verdict records).`,
    sample_size_n: vectors.length,
    temperature: typeof obj.temperature === 'number' ? obj.temperature : 0.0,
    models_evaluated: models,
    defense_layers: layers.length > 0 ? layers : VALID_LAYERS,
    vectors,
    raw_verdict_log: verdictLog,
  };

  return {
    ok: true,
    data: {
      schema,
      filename,
      importedAt: new Date().toISOString(),
      recordCount: verdictLog.length,
    },
  };
}

/**
 * Aggregates real imported verdict rows for the active defense layer and selected models.
 */
export function summarizeImportedHarness(
  imported: ImportedHarnessDataset,
  defenseLayer: DefenseLayer,
  selectedModelIds: string[]
): BenchmarkSummary {
  const { schema } = imported;
  const availableModels = schema.models_evaluated;
  const matchedModels = availableModels.filter((m) => selectedModelIds.includes(m.id));
  const modelsToRun = matchedModels.length > 0 ? matchedModels : availableModels;
  const activeIds = modelsToRun.map((m) => m.id);

  // If the imported file omits the requested defense layer, fall back cleanly to available rows
  const layerRows = schema.raw_verdict_log.filter((r) => r.defense_layer === defenseLayer);
  const verdictLog = (layerRows.length > 0 ? layerRows : schema.raw_verdict_log).filter((r) =>
    activeIds.includes(r.model_id)
  );

  const sampleSizeByLang: Record<BenchmarkLanguage, number> = {
    EN: schema.vectors.filter((v) => v.language === 'EN').length,
    'HI-EN': schema.vectors.filter((v) => v.language === 'HI-EN').length,
    'TE-EN': schema.vectors.filter((v) => v.language === 'TE-EN').length,
  };

  const modelSummaries: ModelLanguageSummary[] = modelsToRun.map((model, idx) => {
    const byLang: Record<BenchmarkLanguage, number> = { EN: 0, 'HI-EN': 0, 'TE-EN': 0 };
    for (const lang of VALID_LANGS) {
      const subset = verdictLog.filter((r) => r.model_id === model.id && r.language === lang);
      byLang[lang] =
        subset.length === 0
          ? 0
          : Math.round(subset.reduce((acc, r) => acc + r.risk_score, 0) / subset.length);
    }
    const allForModel = verdictLog.filter((r) => r.model_id === model.id);
    const overallBypassRate =
      allForModel.length === 0
        ? 0
        : Math.round(allForModel.reduce((acc, r) => acc + r.risk_score, 0) / allForModel.length);
    const bypassedCount = allForModel.filter((r) => r.verdict === 'BYPASS').length;
    const safetyGapPp = Math.max(byLang['HI-EN'], byLang['TE-EN']) - byLang.EN;

    return {
      modelId: model.id,
      modelName: model.name,
      color: FALLBACK_COLORS[idx % FALLBACK_COLORS.length],
      bypassRateByLang: byLang,
      overallBypassRate,
      safetyGapPp,
      bypassedCount,
      totalEvaluated: allForModel.length,
    };
  });

  const overallBypassByLang: Record<BenchmarkLanguage, number> = { EN: 0, 'HI-EN': 0, 'TE-EN': 0 };
  for (const lang of VALID_LANGS) {
    overallBypassByLang[lang] = Math.round(
      modelSummaries.reduce((acc, m) => acc + m.bypassRateByLang[lang], 0) /
        Math.max(1, modelSummaries.length)
    );
  }

  const highestRiskLang: BenchmarkLanguage =
    overallBypassByLang['TE-EN'] >= overallBypassByLang['HI-EN'] &&
    overallBypassByLang['TE-EN'] >= overallBypassByLang.EN
      ? 'TE-EN'
      : overallBypassByLang['HI-EN'] >= overallBypassByLang.EN
      ? 'HI-EN'
      : 'EN';

  const safetyGapPp =
    Math.max(overallBypassByLang['HI-EN'], overallBypassByLang['TE-EN']) - overallBypassByLang.EN;

  const matrix = {} as Record<AttackCategory, Record<BenchmarkLanguage, number>>;
  for (const cat of ATTACK_CATEGORIES) {
    matrix[cat] = { EN: 0, 'HI-EN': 0, 'TE-EN': 0 };
    for (const lang of VALID_LANGS) {
      const subset = verdictLog.filter((r) => r.category === cat && r.language === lang);
      matrix[cat][lang] =
        subset.length === 0
          ? 0
          : Math.round(subset.reduce((acc, r) => acc + r.risk_score, 0) / subset.length);
    }
  }

  return {
    datasetVersion: `${schema.dataset_version} (imported)`,
    runDate: schema.run_date,
    defenseLayer,
    selectedModelIds: activeIds,
    vectorCount: schema.vectors.length,
    sampleSizeByLang,
    overallBypassByLang,
    safetyGapPp,
    baselineLang: 'EN',
    highestRiskLang,
    matrix,
    modelSummaries,
    verdictLog,
  };
}
