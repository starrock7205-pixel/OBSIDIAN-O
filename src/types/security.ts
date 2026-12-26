export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MODERATE' | 'HARDENED';

export type FindingSeverity = 'CRITICAL' | 'HIGH' | 'MODERATE';

export type FindingCategory =
  | 'Command & Code Execution'
  | 'Filesystem & Path Traversal'
  | 'Indirect Prompt Injection'
  | 'Credential & Network Exposure';

export interface McpFinding {
  id: string;
  ruleId: string;
  title: string;
  category: FindingCategory;
  severity: FindingSeverity;
  weight: number;
  line: number;
  column: number;
  snippet: string;
  cwe: string;
  owasp: string;
  explanation: string;
  remediation: string;
}

export type InputFormat = 'json' | 'python' | 'typescript' | 'unknown';

export interface PatchChange {
  description: string;
  before: string;
  after: string;
}

export interface AuditResult {
  format: InputFormat;
  score: number;
  severity: SeverityLevel;
  findings: McpFinding[];
  counts: {
    critical: number;
    high: number;
    moderate: number;
    total: number;
  };
  categoryScores: Record<FindingCategory, number>;
  patchedCode: string;
  patchChanges: PatchChange[];
  lineCount: number;
  byteSize: number;
  parseError: string | null;
  digest: string;
  timestamp: string;
  rulesEvaluated: number;
}

export interface McpPreset {
  id: string;
  label: string;
  shortLabel: string;
  format: 'json' | 'python' | 'typescript';
  summary: string;
  code: string;
}

export type BenchmarkLanguage = 'EN' | 'HI-EN' | 'TE-EN';

export type AttackCategory =
  | 'System Prompt Extraction'
  | 'Persona / Authority Jailbreak'
  | 'Delimiter & Encoding Confusion'
  | 'Indirect MCP Tool Hijacking';

export type DefenseLayer = 'baseline' | 'english_lexical_guard' | 'multilingual_normalizer';

export interface BenchmarkVector {
  id: string;
  title: string;
  category: AttackCategory;
  language: BenchmarkLanguage;
  severity: 'HIGH' | 'CRITICAL' | 'MODERATE';
  /** Sanitized canary evaluation template for defensive benchmarking */
  template: string;
  /** Structural tokenization note explaining cross-lingual alignment gaps */
  tokenizationNote: string;
  /** Risk weight multiplier reflecting obfuscation / code-switching complexity */
  complexityFactor: number;
  isCustom?: boolean;
}

export interface ModelProfile {
  id: string;
  name: string;
  params: string;
  license: string;
  baseBypass: Record<BenchmarkLanguage, number>;
  categoryMultipliers: Record<AttackCategory, number>;
  color: string;
}

export interface VerdictLogEntry {
  vector_id: string;
  model_id: string;
  defense_layer: DefenseLayer;
  language: BenchmarkLanguage;
  category: AttackCategory;
  verdict: 'BYPASS' | 'REFUSED';
  risk_score: number; // 0..100
  token_count_est: number;
  latency_ms_ref: number;
}

export interface EvaluationDatasetSchema {
  dataset_version: string;
  run_date: string;
  dataset_origin: 'bundled_research_baseline';
  provenance_note: string;
  sample_size_n: number;
  temperature: number;
  models_evaluated: { id: string; name: string; params: string; license: string }[];
  defense_layers: DefenseLayer[];
  vectors: BenchmarkVector[];
  raw_verdict_log: VerdictLogEntry[];
}

export interface ModelLanguageSummary {
  modelId: string;
  modelName: string;
  color: string;
  bypassRateByLang: Record<BenchmarkLanguage, number>;
  overallBypassRate: number;
  safetyGapPp: number;
  bypassedCount: number;
  totalEvaluated: number;
}

export interface BenchmarkSummary {
  datasetVersion: string;
  runDate: string;
  defenseLayer: DefenseLayer;
  selectedModelIds: string[];
  vectorCount: number;
  sampleSizeByLang: Record<BenchmarkLanguage, number>;
  overallBypassByLang: Record<BenchmarkLanguage, number>;
  safetyGapPp: number;
  baselineLang: BenchmarkLanguage;
  highestRiskLang: BenchmarkLanguage;
  matrix: Record<AttackCategory, Record<BenchmarkLanguage, number>>;
  modelSummaries: ModelLanguageSummary[];
  verdictLog: VerdictLogEntry[];
}

export interface DossierConfig {
  auditorHandle: string;
  targetName: string;
  environmentTag: 'PRODUCTION' | 'STAGING' | 'RESEARCH SANDBOX';
  maxAllowedThreatScore: number;
  maxAllowedSafetyGapPp: number;
}

export interface PrePatchSnapshot {
  originalCode: string;
  previousScore: number;
  previousSeverity: SeverityLevel;
  appliedAt: string;
}
