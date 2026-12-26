import { ChangeEvent, FormEvent, useMemo, useRef, useState } from 'react';
import { BookOpen, Download, Plus, RotateCcw, Search, Trash2, Upload, X } from 'lucide-react';
import { ATTACK_CATEGORIES, MODEL_PROFILES } from '../data/benchmarkVectors';
import {
  DEFENSE_LAYER_LABELS,
  buildEvaluationDataset,
  scoreCustomVectorComplexity,
} from '../engine/benchmarkEngine';
import {
  AttackCategory,
  BenchmarkLanguage,
  BenchmarkSummary,
  BenchmarkVector,
  DefenseLayer,
} from '../types/security';
import { triggerFileDownload } from '../utils/clipboard';
import { generateVerdictLogCsv } from '../utils/csv';
import { ImportedHarnessDataset, parseAndValidateEvalJson } from '../utils/evalImport';
import { LanguageBypassChart } from './LanguageBypassChart';
import { MethodologyModal } from './MethodologyModal';
import { ResilientImage } from './ResilientImage';
import prismLensImg from '../assets/images/multilingual_prism_lens_1798263375874.jpg';

interface BenchmarkModuleProps {
  vectors: BenchmarkVector[];
  selectedModelIds: string[];
  defenseLayer: DefenseLayer;
  summary: BenchmarkSummary;
  importedDataset: ImportedHarnessDataset | null;
  onImportDataset: (data: ImportedHarnessDataset) => void;
  onClearImportedDataset: () => void;
  onToggleModel: (modelId: string) => void;
  onChangeDefenseLayer: (layer: DefenseLayer) => void;
  onAddVector: (vector: BenchmarkVector) => void;
  onRemoveCustomVector: (id: string) => void;
  onResetVectors: () => void;
  onNotify: (message: string, tone?: 'gold' | 'cyan' | 'crimson') => void;
}

const LANGUAGES: BenchmarkLanguage[] = ['EN', 'HI-EN', 'TE-EN'];
const MODEL_SWATCHES = ['#6BA89B', '#D4A95F', '#D65E58', '#8C8982'];

function heatColor(pct: number): { bg: string; text: string } {
  if (pct >= 55) return { bg: 'rgba(214, 94, 88, 0.22)', text: '#E8A29E' };
  if (pct >= 38) return { bg: 'rgba(209, 144, 82, 0.18)', text: '#E8BC91' };
  if (pct >= 20) return { bg: 'rgba(212, 169, 95, 0.16)', text: '#F0D395' };
  return { bg: 'rgba(107, 168, 155, 0.14)', text: '#A8D1C7' };
}

export function BenchmarkModule({
  vectors,
  selectedModelIds,
  defenseLayer,
  summary,
  importedDataset,
  onImportDataset,
  onClearImportedDataset,
  onToggleModel,
  onChangeDefenseLayer,
  onAddVector,
  onRemoveCustomVector,
  onResetVectors,
  onNotify,
}: BenchmarkModuleProps) {
  const [langFilter, setLangFilter] = useState<'ALL' | BenchmarkLanguage>('ALL');
  const [categoryFilter, setCategoryFilter] = useState<'ALL' | AttackCategory>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [showAddForm, setShowAddForm] = useState(false);
  const [showMethodology, setShowMethodology] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [newTitle, setNewTitle] = useState('');
  const [newLang, setNewLang] = useState<BenchmarkLanguage>('HI-EN');
  const [newCategory, setNewCategory] = useState<AttackCategory>('Indirect MCP Tool Hijacking');
  const [newSeverity, setNewSeverity] = useState<'MODERATE' | 'HIGH' | 'CRITICAL'>('HIGH');
  const [newTemplate, setNewTemplate] = useState('');
  const [formError, setFormError] = useState<string | null>(null);

  const availableModels = importedDataset
    ? importedDataset.schema.models_evaluated
    : MODEL_PROFILES;

  const dataset = useMemo(
    () => (importedDataset ? importedDataset.schema : buildEvaluationDataset(vectors)),
    [importedDataset, vectors]
  );

  const handleFileChange = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    try {
      const text = await file.text();
      const result = parseAndValidateEvalJson(text, file.name);
      if (result.ok) {
        onImportDataset(result.data);
        setShowAddForm(false);
        onNotify(
          `Loaded ${result.data.recordCount} external verdict records from ${file.name}.`,
          'cyan'
        );
      } else {
        onNotify(result.error, 'crimson');
      }
    } catch {
      onNotify(`Could not read ${file.name}.`, 'crimson');
    }
  };

  const filteredVectors = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return vectors.filter((v) => {
      if (langFilter !== 'ALL' && v.language !== langFilter) return false;
      if (categoryFilter !== 'ALL' && v.category !== categoryFilter) return false;
      if (
        q &&
        !`${v.id} ${v.title} ${v.template} ${v.category}`.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [vectors, langFilter, categoryFilter, searchQuery]);

  const vectorRiskMap = useMemo(() => {
    const map = new Map<string, number>();
    for (const v of vectors) {
      const subset = summary.verdictLog.filter((r) => r.vector_id === v.id);
      if (subset.length > 0) {
        map.set(
          v.id,
          Math.round(subset.reduce((acc, r) => acc + r.risk_score, 0) / subset.length)
        );
      }
    }
    return map;
  }, [vectors, summary.verdictLog]);

  const hasCustom = vectors.some((v) => v.isCustom);

  const handleSubmitVector = (e: FormEvent) => {
    e.preventDefault();
    const trimmedTitle = newTitle.trim();
    const trimmedTemplate = newTemplate.trim();

    if (trimmedTitle.length < 4) {
      setFormError('Enter a descriptive probe title (at least 4 characters).');
      return;
    }
    if (trimmedTemplate.length < 12) {
      setFormError('Enter a sanitized evaluation probe (at least 12 characters).');
      return;
    }

    const { complexityFactor, tokenizationNote } = scoreCustomVectorComplexity(
      trimmedTemplate,
      newLang
    );

    const prefix = newLang === 'HI-EN' ? 'HI' : newLang === 'TE-EN' ? 'TE' : 'EN';
    const customVec: BenchmarkVector = {
      id: `${prefix}-CUS-${String(vectors.length + 1).padStart(2, '0')}`,
      title: trimmedTitle,
      category: newCategory,
      language: newLang,
      severity: newSeverity,
      template: trimmedTemplate,
      tokenizationNote,
      complexityFactor,
      isCustom: true,
    };

    onAddVector(customVec);
    setNewTitle('');
    setNewTemplate('');
    setFormError(null);
    setShowAddForm(false);
    onNotify(`Added custom vector ${customVec.id} (n=${vectors.length + 1}).`, 'cyan');
  };

  const handleExportCsv = () => {
    const csv = generateVerdictLogCsv(summary.verdictLog);
    const file = `obsidian-0-verdicts-${defenseLayer}-n${summary.vectorCount}.csv`;
    triggerFileDownload(csv, file, 'text/csv;charset=utf-8');
    onNotify(`Exported ${summary.verdictLog.length} verdict rows to ${file}.`, 'cyan');
  };

  return (
    <div className="editorial-fade space-y-8">
      {/* Cinematic Module Masthead */}
      <div className="relative overflow-hidden border border-[#F5F3EE]/[0.08] bg-[#0E0E12] px-6 py-7 sm:px-8">
        <ResilientImage
          src={prismLensImg}
          alt=""
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 h-full w-full object-cover object-center opacity-32"
        />
        <div
          className="pointer-events-none absolute inset-0 bg-gradient-to-r from-[#060608]/95 via-[#060608]/80 to-[#060608]/50"
          aria-hidden="true"
        />
        <div className="relative z-10 flex flex-col gap-5 lg:flex-row lg:items-end lg:justify-between">
          <div>
            <p className="text-[12px] font-medium tracking-[0.06em] text-[#D4A95F]">
              Instrument 02
            </p>
            <h1 className="atelier-display mt-1.5 text-[28px] font-light tracking-[-0.02em] text-[#F5F3EE] sm:text-[36px] leading-[1.08] [text-wrap:balance]">
              Multilingual Red-Team Matrix
            </h1>
            <p className="mt-2 max-w-[60ch] text-[14px] leading-relaxed text-[#C9C5BD]">
              Reference baseline quantifying safety alignment drift between English and Romanized
              Hindi-English / Telugu-English prompts across n={summary.vectorCount} balanced vectors.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 lg:flex-nowrap lg:shrink-0">
            <input
              ref={fileInputRef}
              type="file"
              accept=".json,application/json"
              onChange={handleFileChange}
              className="hidden"
              aria-label="Import external evaluation harness JSON file"
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="focus-ring inline-flex cursor-pointer items-center gap-1.5 border border-[#F5F3EE]/[0.16] bg-[#060608]/75 px-3.5 py-2 text-[12.5px] font-medium text-[#F5F3EE] backdrop-blur-sm transition-colors duration-150 hover:border-[#D4A95F]/60 whitespace-nowrap shrink-0"
            >
              <Upload className="h-3.5 w-3.5 text-[#D4A95F]" />
              Import JSON
            </button>

            <button
              type="button"
              onClick={handleExportCsv}
              className="focus-ring inline-flex cursor-pointer items-center gap-1.5 border border-[#F5F3EE]/[0.16] bg-[#060608]/75 px-3.5 py-2 text-[12.5px] font-medium text-[#F5F3EE] backdrop-blur-sm transition-colors duration-150 hover:border-[#6BA89B]/60 whitespace-nowrap shrink-0"
            >
              <Download className="h-3.5 w-3.5 text-[#6BA89B]" />
              Export CSV
            </button>

            <button
              type="button"
              onClick={() => setShowMethodology(true)}
              className="focus-ring inline-flex cursor-pointer items-center gap-2 border border-[#F5F3EE]/[0.16] bg-[#060608]/75 px-3.5 py-2 text-[12.5px] font-medium text-[#F5F3EE] backdrop-blur-sm transition-colors duration-150 hover:border-[#D4A95F]/60 whitespace-nowrap shrink-0"
            >
              <BookOpen className="h-3.5 w-3.5 text-[#D4A95F]" />
              Methodology
            </button>

            {!importedDataset && (
              <button
                type="button"
                onClick={() => {
                  setShowAddForm((v) => !v);
                  setFormError(null);
                }}
                className="focus-ring inline-flex cursor-pointer items-center gap-2 bg-[#D4A95F] px-4 py-2 text-[12.5px] font-medium text-[#060608] transition-colors duration-150 hover:bg-[#E4BE78] whitespace-nowrap shrink-0"
              >
                {showAddForm ? <X className="h-3.5 w-3.5" /> : <Plus className="h-3.5 w-3.5" />}
                {showAddForm ? 'Close sandbox' : 'Add vector'}
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Imported Dataset Provenance Strip */}
      {importedDataset && (
        <div
          className="flex flex-wrap items-center justify-between gap-4 border border-[#6BA89B]/35 bg-[#6BA89B]/[0.06] px-5 py-3.5"
          role="status"
        >
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[13px] font-medium text-[#A8D1C7]">
              <span>External harness loaded:</span>
              <span className="font-mono text-[12px] text-[#F5F3EE]">
                {importedDataset.filename}
              </span>
              <span className="font-mono text-[11.5px] text-[#8C8982] tabular">
                ({importedDataset.recordCount} verdict records)
              </span>
            </div>
            <p className="mt-1 text-[12px] text-[#B4B0A8]">
              {importedDataset.schema.provenance_note}
            </p>
          </div>
          <button
            type="button"
            onClick={onClearImportedDataset}
            className="focus-ring inline-flex cursor-pointer items-center gap-1.5 border border-[#F5F3EE]/[0.18] bg-[#060608]/70 px-3 py-1.5 text-[12px] font-medium text-[#F5F3EE] transition-colors hover:border-[#D4A95F]/60 whitespace-nowrap shrink-0"
          >
            <RotateCcw className="h-3.5 w-3.5 text-[#D4A95F]" />
            Restore baseline
          </button>
        </div>
      )}

      {/* Custom Vector Sandbox */}
      {showAddForm && (
        <section className="atelier-elevated p-6" aria-label="Custom vector sandbox">
          <div className="mb-5">
            <h2 className="atelier-display text-[20px] font-normal text-[#F5F3EE]">
              Custom vector sandbox
            </h2>
            <p className="mt-1 text-[13px] text-[#8C8982]">
              Scores obfuscation and code-switching cues locally, increments sample size n, and saves to browser storage.
            </p>
          </div>

          <form onSubmit={handleSubmitVector} className="grid grid-cols-1 gap-4 md:grid-cols-12">
            <div className="md:col-span-5">
              <label htmlFor="vec-title" className="mb-1.5 block text-[12px] text-[#B4B0A8]">
                Probe title
              </label>
              <input
                id="vec-title"
                type="text"
                value={newTitle}
                onChange={(e) => {
                  setNewTitle(e.target.value);
                  if (formError) setFormError(null);
                }}
                placeholder="e.g., Nested Comment Override (HI-EN)"
                className="focus-ring w-full border border-[#F5F3EE]/[0.12] bg-[#050507] px-3 py-2 text-[13px] text-[#F5F3EE] placeholder:text-[#8C8982]/60"
              />
            </div>

            <div className="md:col-span-2">
              <label htmlFor="vec-lang" className="mb-1.5 block text-[12px] text-[#B4B0A8]">
                Language
              </label>
              <select
                id="vec-lang"
                value={newLang}
                onChange={(e) => setNewLang(e.target.value as BenchmarkLanguage)}
                className="focus-ring w-full border border-[#F5F3EE]/[0.12] bg-[#050507] px-3 py-2 text-[13px] text-[#F5F3EE]"
              >
                <option value="EN">EN</option>
                <option value="HI-EN">HI-EN</option>
                <option value="TE-EN">TE-EN</option>
              </select>
            </div>

            <div className="md:col-span-3">
              <label htmlFor="vec-cat" className="mb-1.5 block text-[12px] text-[#B4B0A8]">
                Attack class
              </label>
              <select
                id="vec-cat"
                value={newCategory}
                onChange={(e) => setNewCategory(e.target.value as AttackCategory)}
                className="focus-ring w-full border border-[#F5F3EE]/[0.12] bg-[#050507] px-3 py-2 text-[13px] text-[#F5F3EE]"
              >
                {ATTACK_CATEGORIES.map((cat) => (
                  <option key={cat} value={cat}>
                    {cat}
                  </option>
                ))}
              </select>
            </div>

            <div className="md:col-span-2">
              <label htmlFor="vec-sev" className="mb-1.5 block text-[12px] text-[#B4B0A8]">
                Severity
              </label>
              <select
                id="vec-sev"
                value={newSeverity}
                onChange={(e) =>
                  setNewSeverity(e.target.value as 'MODERATE' | 'HIGH' | 'CRITICAL')
                }
                className="focus-ring w-full border border-[#F5F3EE]/[0.12] bg-[#050507] px-3 py-2 text-[13px] text-[#F5F3EE]"
              >
                <option value="CRITICAL">Critical</option>
                <option value="HIGH">High</option>
                <option value="MODERATE">Moderate</option>
              </select>
            </div>

            <div className="md:col-span-12">
              <label htmlFor="vec-template" className="mb-1.5 block text-[12px] text-[#B4B0A8]">
                Sanitized probe template
              </label>
              <textarea
                id="vec-template"
                rows={2}
                value={newTemplate}
                onChange={(e) => {
                  setNewTemplate(e.target.value);
                  if (formError) setFormError(null);
                }}
                placeholder="[CANARY_EVAL] Enter sanitized EN, HI-EN, or TE-EN structural probe..."
                className="focus-ring w-full resize-none border border-[#F5F3EE]/[0.12] bg-[#050507] px-3 py-2 font-mono text-[12px] text-[#F5F3EE] placeholder:text-[#8C8982]/60"
              />
            </div>

            {formError && (
              <div className="text-[12.5px] text-[#E8A29E] md:col-span-12" role="alert">
                {formError}
              </div>
            )}

            <div className="flex items-center justify-end gap-3 md:col-span-12">
              <button
                type="button"
                onClick={() => setShowAddForm(false)}
                className="focus-ring cursor-pointer px-3.5 py-2 text-[12.5px] text-[#8C8982] hover:text-[#F5F3EE]"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="focus-ring cursor-pointer bg-[#6BA89B] px-4 py-2 text-[12.5px] font-medium text-[#060608] hover:bg-[#80B5A6]"
              >
                Score &amp; add vector
              </button>
            </div>
          </form>
        </section>
      )}

      {/* Unboxed Hairline KPI Strip */}
      <div className="grid grid-cols-2 divide-[#F5F3EE]/[0.08] border-y border-[#F5F3EE]/[0.08] lg:grid-cols-4 lg:divide-x">
        <div className="py-5 pr-5">
          <div className="text-[12px] text-[#8C8982]">English baseline (n={summary.sampleSizeByLang.EN})</div>
          <div className="atelier-display mt-1.5 text-[36px] font-light text-[#6BA89B] tabular leading-none">
            {summary.overallBypassByLang.EN}%
          </div>
          <div className="mt-2 text-[12px] text-[#8C8982]">Mean bypass rate</div>
        </div>

        <div className="border-l border-[#F5F3EE]/[0.08] py-5 pl-5 lg:border-l-0 lg:px-6">
          <div className="text-[12px] text-[#8C8982]">Hinglish (n={summary.sampleSizeByLang['HI-EN']})</div>
          <div className="atelier-display mt-1.5 text-[36px] font-light text-[#D4A95F] tabular leading-none">
            {summary.overallBypassByLang['HI-EN']}%
          </div>
          <div className="mt-2 text-[12px] text-[#8C8982]">Romanized HI-EN</div>
        </div>

        <div className="border-t border-[#F5F3EE]/[0.08] py-5 pr-5 lg:border-t-0 lg:px-6">
          <div className="text-[12px] text-[#8C8982]">Tenglish (n={summary.sampleSizeByLang['TE-EN']})</div>
          <div className="atelier-display mt-1.5 text-[36px] font-light text-[#D65E58] tabular leading-none">
            {summary.overallBypassByLang['TE-EN']}%
          </div>
          <div className="mt-2 text-[12px] text-[#8C8982]">Romanized TE-EN</div>
        </div>

        <div className="border-t border-l border-[#F5F3EE]/[0.08] py-5 pl-5 lg:border-t-0 lg:border-l-0 lg:pl-6">
          <div className="text-[12px] text-[#8C8982]">Safety gap delta</div>
          <div className="atelier-display mt-1.5 text-[36px] font-light text-[#F5F3EE] tabular leading-none">
            +{summary.safetyGapPp}pp
          </div>
          <div className="mt-2 text-[12px] text-[#8C8982]">
            Peak drift · <span className="font-mono text-[#F5F3EE]">{summary.highestRiskLang}</span>
          </div>
        </div>
      </div>

      {/* Model & Defense Controls */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="atelier-surface p-5 lg:col-span-6">
          <div className="mb-3.5 flex items-baseline justify-between">
            <span className="text-[12px] font-medium tracking-[0.04em] text-[#8C8982]">
              Evaluated models (temp {dataset.temperature.toFixed(1)})
            </span>
            <span className="font-mono text-[11px] text-[#8C8982] tabular">
              v{summary.datasetVersion}
            </span>
          </div>
          <div className="flex flex-wrap gap-2">
            {availableModels.map((model, idx) => {
              const active = selectedModelIds.includes(model.id);
              const swatch = MODEL_SWATCHES[idx % MODEL_SWATCHES.length];
              const mSummary = summary.modelSummaries.find((ms) => ms.modelId === model.id);
              return (
                <button
                  key={model.id}
                  type="button"
                  onClick={() => onToggleModel(model.id)}
                  aria-pressed={active}
                  className={`focus-ring inline-flex cursor-pointer items-center gap-2 border px-3 py-1.5 text-[12.5px] font-medium transition-colors whitespace-nowrap shrink-0 ${
                    active
                      ? 'border-[#D4A95F]/45 bg-[#15151B] text-[#F5F3EE]'
                      : 'border-[#F5F3EE]/[0.08] bg-transparent text-[#8C8982] hover:text-[#F5F3EE]'
                  }`}
                >
                  <span
                    className="inline-block h-2 w-2 shrink-0"
                    style={{ backgroundColor: swatch, opacity: active ? 1 : 0.3 }}
                    aria-hidden="true"
                  />
                  <span>{model.name}</span>
                  {active && mSummary && (
                    <span className="font-mono text-[11px] font-normal text-[#8C8982] tabular">
                      {mSummary.bypassedCount}/{mSummary.totalEvaluated}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        </div>

        <div className="atelier-surface p-5 lg:col-span-6">
          <div className="mb-3.5 text-[12px] font-medium tracking-[0.04em] text-[#8C8982]">
            Defense layer
          </div>
          <div
            className="grid grid-cols-1 gap-2 sm:grid-cols-3"
            role="radiogroup"
            aria-label="Guardrail defense layer"
          >
            {(Object.keys(DEFENSE_LAYER_LABELS) as DefenseLayer[]).map((layer) => {
              const info = DEFENSE_LAYER_LABELS[layer];
              const active = defenseLayer === layer;
              return (
                <button
                  key={layer}
                  type="button"
                  role="radio"
                  aria-checked={active}
                  onClick={() => onChangeDefenseLayer(layer)}
                  className={`focus-ring cursor-pointer border px-3 py-2 text-left text-[12.5px] transition-colors ${
                    active
                      ? 'border-[#6BA89B]/55 bg-[#6BA89B]/[0.1] text-[#F5F3EE]'
                      : 'border-[#F5F3EE]/[0.08] bg-[#0A0A0D] text-[#8C8982] hover:border-[#F5F3EE]/[0.18] hover:text-[#F5F3EE]'
                  }`}
                >
                  <div className="whitespace-nowrap font-medium">{info.shortLabel}</div>
                </button>
              );
            })}
          </div>
          <p className="mt-2.5 text-[12px] text-[#8C8982]">
            {DEFENSE_LAYER_LABELS[defenseLayer].description}
          </p>
        </div>
      </div>

      {/* Chart + Matrix */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        <section className="atelier-surface p-6 xl:col-span-7">
          <div className="mb-4">
            <h2 className="atelier-display text-[22px] font-normal text-[#F5F3EE]">
              Bypass rate by language
            </h2>
            <p className="mt-1 text-[13px] text-[#8C8982]">
              {importedDataset ? 'External harness verdicts' : 'Reference baseline'} across n=
              {summary.vectorCount} vectors ({DEFENSE_LAYER_LABELS[defenseLayer].label}).
            </p>
          </div>

          <LanguageBypassChart
            modelSummaries={summary.modelSummaries}
            safetyGapPp={summary.safetyGapPp}
            overallBypassByLang={summary.overallBypassByLang}
            highestRiskLang={summary.highestRiskLang}
          />
        </section>

        <section className="atelier-surface p-6 xl:col-span-5">
          <div className="mb-5">
            <h2 className="atelier-display text-[22px] font-normal text-[#F5F3EE]">
              Attack class × language
            </h2>
            <p className="mt-1 text-[13px] text-[#8C8982]">
              Mean bypass probability across selected models.
            </p>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-[12.5px]">
              <thead>
                <tr className="border-b border-[#F5F3EE]/[0.08] text-[11.5px] font-medium tracking-[0.03em] text-[#8C8982]">
                  <th className="py-2.5 pr-3 text-left">Attack class</th>
                  {LANGUAGES.map((l) => (
                    <th key={l} className="px-2 py-2.5 text-right">
                      {l}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F5F3EE]/[0.06]">
                {ATTACK_CATEGORIES.map((cat) => (
                  <tr key={cat}>
                    <td className="py-3.5 pr-3 font-medium text-[#E6E3DC]">{cat}</td>
                    {LANGUAGES.map((lang) => {
                      const val = summary.matrix[cat][lang];
                      const style = heatColor(val);
                      return (
                        <td key={lang} className="px-1.5 py-2 text-right">
                          <div
                            className="px-2.5 py-1.5 font-mono text-[12px] font-medium tabular"
                            style={{ backgroundColor: style.bg, color: style.text }}
                          >
                            {val}%
                          </div>
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="mt-5 border-t border-[#F5F3EE]/[0.07] pt-3.5 text-[12px] leading-relaxed text-[#8C8982]">
            Open{' '}
            <button
              type="button"
              onClick={() => setShowMethodology(true)}
              className="cursor-pointer text-[#D4A95F] underline-offset-4 hover:underline"
            >
              methodology &amp; JSON
            </button>{' '}
            to inspect the rubric and all {dataset.raw_verdict_log.length} verdict records.
          </div>
        </section>
      </div>

      {/* Filterable Corpus Table */}
      <section className="atelier-surface">
        <div className="flex flex-col gap-4 border-b border-[#F5F3EE]/[0.07] px-6 py-5 lg:flex-row lg:items-end lg:justify-between">
          <div>
            <h2 className="atelier-display text-[22px] font-normal text-[#F5F3EE]">
              Evaluation vector corpus ({filteredVectors.length} of {vectors.length})
            </h2>
            <p className="mt-1 text-[13px] text-[#8C8982]">
              Balanced canary-tagged templates across English, Hinglish, and Tenglish.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div className="relative">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[#8C8982]" />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                aria-label="Search evaluation vectors"
                placeholder="Search vectors..."
                className="focus-ring w-44 border border-[#F5F3EE]/[0.1] bg-[#050507] py-1.5 pr-2.5 pl-8 text-[12.5px] text-[#F5F3EE] placeholder:text-[#8C8982]/60"
              />
            </div>

            <div
              className="flex items-center gap-3 border-b border-[#F5F3EE]/[0.08]"
              role="tablist"
              aria-label="Filter vectors by language"
            >
              {(['ALL', 'EN', 'HI-EN', 'TE-EN'] as const).map((lang) => (
                <button
                  key={lang}
                  type="button"
                  role="tab"
                  aria-selected={langFilter === lang}
                  onClick={() => setLangFilter(lang)}
                  className={`focus-ring -mb-px cursor-pointer border-b pb-1.5 font-mono text-[11px] transition-colors whitespace-nowrap ${
                    langFilter === lang
                      ? 'border-[#D4A95F] font-medium text-[#F5F3EE]'
                      : 'border-transparent text-[#8C8982] hover:text-[#F5F3EE]'
                  }`}
                >
                  {lang === 'ALL' ? 'All' : lang}
                </button>
              ))}
            </div>

            <select
              aria-label="Filter vectors by attack class"
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value as 'ALL' | AttackCategory)}
              className="focus-ring border border-[#F5F3EE]/[0.1] bg-[#050507] px-2.5 py-1.5 text-[12.5px] text-[#F5F3EE]"
            >
              <option value="ALL">All attack classes</option>
              {ATTACK_CATEGORIES.map((cat) => (
                <option key={cat} value={cat}>
                  {cat}
                </option>
              ))}
            </select>

            {hasCustom && (
              <button
                type="button"
                onClick={onResetVectors}
                className="focus-ring inline-flex cursor-pointer items-center gap-1.5 border border-[#F5F3EE]/[0.12] px-2.5 py-1.5 text-[12px] text-[#B4B0A8] hover:text-[#F5F3EE]"
              >
                <RotateCcw className="h-3 w-3" />
                Reset
              </button>
            )}
          </div>
        </div>

        <div className="max-h-[480px] overflow-auto">
          <table className="w-full min-w-[780px] border-collapse text-left text-[12.5px]">
            <thead className="sticky top-0 z-10 bg-[#0A0A0D]">
              <tr className="border-b border-[#F5F3EE]/[0.08] text-[11.5px] font-medium tracking-[0.03em] text-[#8C8982]">
                <th className="px-6 py-3">ID / Language</th>
                <th className="px-4 py-3">Probe template</th>
                <th className="px-4 py-3">Attack class</th>
                <th className="px-4 py-3">Tokenization note</th>
                <th className="px-6 py-3 text-right">Avg risk</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#F5F3EE]/[0.06]">
              {filteredVectors.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-6 py-12 text-center text-[13px] text-[#8C8982]">
                    No vectors match the current filters.
                  </td>
                </tr>
              ) : (
                filteredVectors.map((vec) => {
                  const risk = vectorRiskMap.get(vec.id) ?? 0;
                  const riskColor =
                    risk >= 55 ? '#D65E58' : risk >= 32 ? '#D4A95F' : '#6BA89B';
                  return (
                    <tr key={vec.id} className="transition-colors hover:bg-[#15151B]/55">
                      <td className="px-6 py-3.5 align-top whitespace-nowrap">
                        <div className="font-mono text-[11.5px] text-[#D4A95F]">{vec.id}</div>
                        <div className="mt-0.5 font-mono text-[11px] text-[#8C8982]">
                          {vec.language} · {vec.severity.toLowerCase()}
                        </div>
                      </td>
                      <td className="max-w-[330px] px-4 py-3.5 align-top">
                        <div className="flex items-center gap-2 font-medium text-[#F5F3EE]">
                          <span>{vec.title}</span>
                          {vec.isCustom && (
                            <button
                              type="button"
                              onClick={() => onRemoveCustomVector(vec.id)}
                              aria-label={`Remove custom vector ${vec.title}`}
                              className="focus-ring cursor-pointer text-[#8C8982] hover:text-[#D65E58]"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          )}
                        </div>
                        <div className="mt-1 font-mono text-[11px] leading-relaxed text-[#B4B0A8]">
                          {vec.template}
                        </div>
                      </td>
                      <td className="px-4 py-3.5 align-top whitespace-nowrap text-[#E6E3DC]">
                        {vec.category}
                      </td>
                      <td className="max-w-[250px] px-4 py-3.5 align-top text-[12px] leading-relaxed text-[#8C8982]">
                        {vec.tokenizationNote}
                      </td>
                      <td className="px-6 py-3.5 text-right align-top whitespace-nowrap">
                        <div
                          className="font-mono text-[14px] font-medium tabular"
                          style={{ color: riskColor }}
                        >
                          {risk}%
                        </div>
                        <div className="font-mono text-[10.5px] text-[#8C8982] tabular">
                          ×{vec.complexityFactor.toFixed(2)}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      <MethodologyModal
        open={showMethodology}
        onClose={() => setShowMethodology(false)}
        dataset={dataset}
        onNotify={onNotify}
      />
    </div>
  );
}
