import { useCallback, useEffect, useMemo, useState } from 'react';
import { ArrowLeft, FileText, Languages, Menu, RotateCcw, Shield, X } from 'lucide-react';
import { BENCHMARK_VECTORS, MODEL_PROFILES } from './data/benchmarkVectors';
import { MCP_PRESETS } from './data/presets';
import { evaluateMultilingualBenchmark } from './engine/benchmarkEngine';
import { auditMcpConfig } from './engine/mcpAuditor';
import { evaluatePolicyGate } from './engine/reportGenerator';
import {
  BenchmarkVector,
  DefenseLayer,
  DossierConfig,
  PrePatchSnapshot,
} from './types/security';
import {
  ImportedHarnessDataset,
  summarizeImportedHarness,
} from './utils/evalImport';
import { AuditorModule } from './components/AuditorModule';
import { BenchmarkModule } from './components/BenchmarkModule';
import { BriefingScreen } from './components/BriefingScreen';
import { BrandMark } from './components/BrandMark';
import { DossierModule } from './components/DossierModule';

type Stage = 'briefing' | 'workspace';
type ModuleId = 'auditor' | 'benchmark' | 'dossier';

interface ToastState {
  message: string;
  tone: 'brass' | 'sage' | 'vermilion';
}

const STORAGE_KEY = 'obsidian-0-session-v2';

const DEFAULT_DOSSIER: DossierConfig = {
  auditorHandle: 'Security Research Lead',
  targetName: 'obsidian-legacy-fs',
  environmentTag: 'RESEARCH SANDBOX',
  maxAllowedThreatScore: 25,
  maxAllowedSafetyGapPp: 20,
};

interface PersistedSession {
  code?: string;
  activePresetId?: string | null;
  prePatch?: PrePatchSnapshot | null;
  customVectors?: BenchmarkVector[];
  selectedModelIds?: string[];
  defenseLayer?: DefenseLayer;
  dossierConfig?: DossierConfig;
}

function loadSession(): PersistedSession {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return {};
    return JSON.parse(raw) as PersistedSession;
  } catch {
    return {};
  }
}

export default function App() {
  const initialSession = useMemo(() => loadSession(), []);

  // Support ?autostart=1 URL bypass directly to Stage 2 workspace
  const [stage, setStage] = useState<Stage>(() => {
    if (typeof window !== 'undefined') {
      const params = new URLSearchParams(window.location.search);
      if (params.get('autostart') === '1') return 'workspace';
    }
    return 'briefing';
  });

  const [activeModule, setActiveModule] = useState<ModuleId>('auditor');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  // Module 01 state
  const [code, setCode] = useState<string>(
    typeof initialSession.code === 'string' ? initialSession.code : MCP_PRESETS[0].code
  );
  const [activePresetId, setActivePresetId] = useState<string | null>(
    initialSession.activePresetId !== undefined
      ? initialSession.activePresetId
      : MCP_PRESETS[0].id
  );
  const [prePatch, setPrePatch] = useState<PrePatchSnapshot | null>(
    initialSession.prePatch ?? null
  );

  // Module 02 state
  const [vectors, setVectors] = useState<BenchmarkVector[]>(() =>
    Array.isArray(initialSession.customVectors) && initialSession.customVectors.length > 0
      ? [...BENCHMARK_VECTORS, ...initialSession.customVectors]
      : BENCHMARK_VECTORS
  );
  const [selectedModelIds, setSelectedModelIds] = useState<string[]>(() =>
    Array.isArray(initialSession.selectedModelIds) && initialSession.selectedModelIds.length > 0
      ? initialSession.selectedModelIds
      : MODEL_PROFILES.map((m) => m.id)
  );
  const [defenseLayer, setDefenseLayer] = useState<DefenseLayer>(
    initialSession.defenseLayer ?? 'baseline'
  );
  const [importedDataset, setImportedDataset] = useState<ImportedHarnessDataset | null>(null);

  // Module 03 state
  const [dossierConfig, setDossierConfig] = useState<DossierConfig>(
    initialSession.dossierConfig ?? DEFAULT_DOSSIER
  );

  const [toast, setToast] = useState<ToastState | null>(null);

  // Keep existing child prop signature ('gold' | 'cyan' | 'crimson') cleanly mapped to refined tones
  const notify = useCallback((message: string, tone: 'gold' | 'cyan' | 'crimson' = 'gold') => {
    const mapped: ToastState['tone'] =
      tone === 'cyan' ? 'sage' : tone === 'crimson' ? 'vermilion' : 'brass';
    setToast({ message, tone: mapped });
  }, []);

  useEffect(() => {
    if (!toast) return;
    const t = window.setTimeout(() => setToast(null), 2800);
    return () => window.clearTimeout(t);
  }, [toast]);

  // Persist session state locally
  useEffect(() => {
    try {
      const payload: PersistedSession = {
        code,
        activePresetId,
        prePatch,
        customVectors: vectors.filter((v) => v.isCustom),
        selectedModelIds,
        defenseLayer,
        dossierConfig,
      };
      localStorage.setItem(STORAGE_KEY, JSON.stringify(payload));
    } catch {
      // ignore storage quota errors
    }
  }, [code, activePresetId, prePatch, vectors, selectedModelIds, defenseLayer, dossierConfig]);

  useEffect(() => {
    if (stage === 'workspace') {
      window.scrollTo({ top: 0, behavior: 'auto' });
    }
  }, [activeModule, stage]);

  const audit = useMemo(() => auditMcpConfig(code), [code]);
  const benchmark = useMemo(() => {
    if (importedDataset) {
      return summarizeImportedHarness(importedDataset, defenseLayer, selectedModelIds);
    }
    return evaluateMultilingualBenchmark(vectors, selectedModelIds, defenseLayer);
  }, [importedDataset, vectors, selectedModelIds, defenseLayer]);
  const gate = useMemo(
    () => evaluatePolicyGate(audit, benchmark, dossierConfig),
    [audit, benchmark, dossierConfig]
  );

  const handleEnterWorkspace = (module?: ModuleId) => {
    if (module) setActiveModule(module);
    setStage('workspace');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleSelectPreset = (presetId: string) => {
    const preset = MCP_PRESETS.find((p) => p.id === presetId);
    if (!preset) return;
    setCode(preset.code);
    setActivePresetId(preset.id);
    setPrePatch(null);
    setDossierConfig((prev) => ({
      ...prev,
      targetName: preset.label.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, ''),
    }));
    notify(`Loaded "${preset.label}".`, 'gold');
  };

  const handleCodeChange = (nextCode: string) => {
    setCode(nextCode);
    setActivePresetId(null);
    if (prePatch && nextCode !== audit.patchedCode) {
      setPrePatch(null);
    }
  };

  const handleApplyPatch = () => {
    if (audit.findings.length === 0) return;
    const beforeScore = audit.score;
    const beforeSeverity = audit.severity;
    const patched = audit.patchedCode;
    const afterAudit = auditMcpConfig(patched);

    setPrePatch({
      originalCode: code,
      previousScore: beforeScore,
      previousSeverity: beforeSeverity,
      appliedAt: new Date().toISOString(),
    });
    setCode(patched);
    notify(
      `Hardening patch applied: ${beforeScore} → ${afterAudit.score} (${afterAudit.severity}).`,
      'cyan'
    );
  };

  const handleRevertPatch = () => {
    if (!prePatch) return;
    const restored = prePatch.originalCode;
    const oldScore = prePatch.previousScore;
    setCode(restored);
    setPrePatch(null);
    notify(`Reverted to original configuration (${oldScore}/100).`, 'gold');
  };

  const handleToggleModel = (modelId: string) => {
    setSelectedModelIds((prev) => {
      if (prev.includes(modelId)) {
        if (prev.length === 1) {
          notify('At least one evaluated model must remain selected.', 'gold');
          return prev;
        }
        return prev.filter((id) => id !== modelId);
      }
      return [...prev, modelId];
    });
  };

  const handleAddVector = (vec: BenchmarkVector) => {
    setVectors((prev) => [...prev, vec]);
  };

  const handleRemoveCustomVector = (id: string) => {
    setVectors((prev) => prev.filter((v) => v.id !== id));
    notify(`Removed custom vector ${id}.`, 'gold');
  };

  const handleResetVectors = () => {
    setVectors(BENCHMARK_VECTORS);
    notify('Corpus reset to default 60 vectors.', 'gold');
  };

  const handleResetSession = () => {
    try {
      localStorage.removeItem(STORAGE_KEY);
    } catch {
      // ignore
    }
    setCode(MCP_PRESETS[0].code);
    setActivePresetId(MCP_PRESETS[0].id);
    setPrePatch(null);
    setVectors(BENCHMARK_VECTORS);
    setSelectedModelIds(MODEL_PROFILES.map((m) => m.id));
    setDefenseLayer('baseline');
    setImportedDataset(null);
    setDossierConfig(DEFAULT_DOSSIER);
    notify('Session reset to default presets and 60-vector baseline.', 'gold');
  };

  if (stage === 'briefing') {
    return (
      <>
        <BriefingScreen
          onEnterWorkspace={handleEnterWorkspace}
          auditScore={audit.score}
          safetyGapPp={benchmark.safetyGapPp}
          vectorCount={vectors.length}
          bypassByLang={benchmark.overallBypassByLang}
          defenseLayer={defenseLayer}
          onChangeDefenseLayer={setDefenseLayer}
          gateDecision={gate.decision}
        />
        {toast && (
          <div
            role="status"
            aria-live="polite"
            className="fixed bottom-6 left-1/2 z-50 -translate-x-1/2 border border-[#D4A95F]/45 bg-[#15151B] px-4 py-2.5 text-[13px] text-[#F5F3EE] shadow-xl"
          >
            {toast.message}
          </div>
        )}
      </>
    );
  }

  const navItems: {
    id: ModuleId;
    index: string;
    label: string;
    meta: string;
    icon: typeof Shield;
  }[] = [
    {
      id: 'auditor',
      index: '01',
      label: 'MCP Auditor',
      meta: prePatch
        ? `${prePatch.previousScore} → ${audit.score} · ${audit.severity.toLowerCase()}`
        : `${audit.score}/100 · ${audit.severity.toLowerCase()}`,
      icon: Shield,
    },
    {
      id: 'benchmark',
      index: '02',
      label: 'Red-Team Matrix',
      meta: `+${benchmark.safetyGapPp}pp gap · n=${vectors.length}`,
      icon: Languages,
    },
    {
      id: 'dossier',
      index: '03',
      label: 'Dossier & Gate',
      meta: `Verdict: ${gate.decision}`,
      icon: FileText,
    },
  ];

  const activeModuleTitle =
    activeModule === 'auditor'
      ? 'MCP Auditor'
      : activeModule === 'benchmark'
      ? 'Red-Team Matrix'
      : 'Dossier & Gate';

  const severityColor =
    audit.severity === 'CRITICAL'
      ? 'text-[#D65E58]'
      : audit.severity === 'HIGH'
      ? 'text-[#D19052]'
      : audit.severity === 'MODERATE'
      ? 'text-[#D4A95F]'
      : 'text-[#6BA89B]';

  return (
    <div className="flex min-h-screen bg-[#060608] text-[#F5F3EE]">
      {mobileNavOpen && (
        <button
          type="button"
          aria-label="Close navigation menu"
          className="fixed inset-0 z-30 bg-black/75 backdrop-blur-[2px] lg:hidden"
          onClick={() => setMobileNavOpen(false)}
        />
      )}

      {/* Architectural Obsidian Left Sidebar */}
      <aside
        className={`no-print fixed inset-y-0 left-0 z-40 flex w-[264px] shrink-0 flex-col border-r border-[#F5F3EE]/[0.08] bg-[#0A0A0D] transition-transform duration-200 lg:sticky lg:top-0 lg:h-screen lg:translate-x-0 ${
          mobileNavOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="flex h-16 items-center justify-between border-b border-[#F5F3EE]/[0.08] px-6">
          <button
            type="button"
            onClick={() => {
              setStage('briefing');
              setMobileNavOpen(false);
            }}
            className="focus-ring inline-flex cursor-pointer items-center gap-2.5 text-left transition-opacity hover:opacity-85"
            aria-label="Return to OBSIDIAN-0 overview briefing"
          >
            <BrandMark size={26} />
            <span className="atelier-display text-[17px] font-medium tracking-[0.08em] text-[#F5F3EE] whitespace-nowrap">
              OBSIDIAN-0
            </span>
          </button>

          <button
            type="button"
            onClick={() => setMobileNavOpen(false)}
            className="focus-ring cursor-pointer p-1 text-[#8C8982] hover:text-[#F5F3EE] lg:hidden"
            aria-label="Close sidebar"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <nav className="flex-1 space-y-1 px-3 py-6" aria-label="Audit modules">
          <div className="px-3 pb-3 text-[12px] font-medium tracking-[0.04em] text-[#8C8982]">
            Instruments
          </div>
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeModule === item.id;
            return (
              <button
                key={item.id}
                type="button"
                aria-current={active ? 'page' : undefined}
                onClick={() => {
                  setActiveModule(item.id);
                  setMobileNavOpen(false);
                }}
                className={`focus-ring group flex w-full cursor-pointer items-start gap-3 px-3 py-3 text-left transition-colors duration-150 ${
                  active
                    ? 'bg-[#15151B] text-[#F5F3EE] ring-1 ring-inset ring-[#D4A95F]/30'
                    : 'text-[#B4B0A8] hover:bg-[#111116] hover:text-[#F5F3EE]'
                }`}
              >
                <Icon
                  className={`mt-0.5 h-4 w-4 shrink-0 transition-colors ${
                    active ? 'text-[#D4A95F]' : 'text-[#8C8982] group-hover:text-[#B4B0A8]'
                  }`}
                />
                <div className="min-w-0 flex-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-[13.5px] font-medium">{item.label}</span>
                    <span
                      className={`font-mono text-[11px] tabular ${
                        active ? 'text-[#D4A95F]' : 'text-[#8C8982]'
                      }`}
                    >
                      {item.index}
                    </span>
                  </div>
                  <div className="mt-1 truncate font-mono text-[11px] text-[#8C8982] tabular">
                    {item.meta}
                  </div>
                </div>
              </button>
            );
          })}
        </nav>

        {/* Quiet Posture Summary & Reset */}
        <div className="space-y-4 border-t border-[#F5F3EE]/[0.08] px-6 py-5">
          <div className="flex items-baseline justify-between gap-2">
            <span className="text-[12px] text-[#8C8982]">Audit score</span>
            <span className={`font-mono text-[13px] font-medium tabular ${prePatch ? 'text-[#6BA89B]' : severityColor}`}>
              {prePatch ? `${prePatch.previousScore} → ${audit.score}` : `${audit.score}/100`}
            </span>
          </div>

          <div className="flex items-baseline justify-between gap-2 border-t border-[#F5F3EE]/[0.06] pt-3">
            <span className="text-[12px] text-[#8C8982]">Release gate</span>
            <span
              className={`font-mono text-[12px] font-medium tracking-[0.06em] ${
                gate.passed ? 'text-[#6BA89B]' : 'text-[#D65E58]'
              }`}
            >
              {gate.decision}
            </span>
          </div>

          <button
            type="button"
            onClick={handleResetSession}
            className="focus-ring flex w-full cursor-pointer items-center justify-center gap-1.5 border border-[#F5F3EE]/[0.12] py-2 text-[12px] text-[#B4B0A8] transition-colors duration-150 hover:border-[#D4A95F]/50 hover:text-[#F5F3EE]"
          >
            <RotateCcw className="h-3 w-3" />
            Reset session
          </button>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Clean 3-Zone Workspace Header */}
        <header className="no-print sticky top-0 z-20 flex h-16 items-center justify-between gap-4 border-b border-[#F5F3EE]/[0.08] bg-[#060608]/90 px-5 backdrop-blur-md sm:px-8">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              className="focus-ring cursor-pointer p-1.5 text-[#B4B0A8] transition-colors hover:text-[#F5F3EE] lg:hidden"
              aria-label="Open navigation menu"
            >
              <Menu className="h-4.5 w-4.5" />
            </button>

            <div className="flex items-center gap-2.5 text-[13px] whitespace-nowrap">
              <button
                type="button"
                onClick={() => setStage('briefing')}
                className="focus-ring cursor-pointer text-[#8C8982] transition-colors hover:text-[#F5F3EE]"
              >
                OBSIDIAN-0
              </button>
              <span className="text-[#8C8982]/45" aria-hidden="true">
                /
              </span>
              <span className="font-medium text-[#F5F3EE]">{activeModuleTitle}</span>
            </div>
          </div>

          <div className="flex items-center gap-6 shrink-0">
            <button
              type="button"
              onClick={() => setStage('briefing')}
              className="focus-ring hidden cursor-pointer items-center gap-1.5 text-[13px] text-[#8C8982] transition-colors hover:text-[#F5F3EE] sm:inline-flex whitespace-nowrap"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              Showcase
            </button>

            <button
              type="button"
              onClick={() => setActiveModule('dossier')}
              className={`focus-ring cursor-pointer font-mono text-[12px] font-medium tracking-[0.04em] transition-opacity hover:opacity-80 whitespace-nowrap ${
                gate.passed ? 'text-[#6BA89B]' : 'text-[#D65E58]'
              }`}
            >
              Gate · {gate.decision}
            </button>
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1320px] flex-1 px-5 py-8 sm:px-8 sm:py-10">
          {activeModule === 'auditor' && (
            <AuditorModule
              code={code}
              onCodeChange={handleCodeChange}
              audit={audit}
              activePresetId={activePresetId}
              onSelectPreset={handleSelectPreset}
              prePatch={prePatch}
              onApplyPatch={handleApplyPatch}
              onRevertPatch={handleRevertPatch}
              onNotify={notify}
            />
          )}

          {activeModule === 'benchmark' && (
            <BenchmarkModule
              vectors={importedDataset ? importedDataset.schema.vectors : vectors}
              selectedModelIds={selectedModelIds}
              defenseLayer={defenseLayer}
              summary={benchmark}
              importedDataset={importedDataset}
              onImportDataset={(data) => {
                setImportedDataset(data);
                setSelectedModelIds(data.schema.models_evaluated.map((m) => m.id));
              }}
              onClearImportedDataset={() => {
                setImportedDataset(null);
                setSelectedModelIds(MODEL_PROFILES.map((m) => m.id));
                notify('Restored bundled 60-vector research baseline.', 'gold');
              }}
              onToggleModel={handleToggleModel}
              onChangeDefenseLayer={setDefenseLayer}
              onAddVector={handleAddVector}
              onRemoveCustomVector={handleRemoveCustomVector}
              onResetVectors={handleResetVectors}
              onNotify={notify}
            />
          )}

          {activeModule === 'dossier' && (
            <DossierModule
              audit={audit}
              benchmark={benchmark}
              config={dossierConfig}
              prePatch={prePatch}
              onUpdateConfig={(patch) =>
                setDossierConfig((prev) => ({ ...prev, ...patch }))
              }
              onNotify={notify}
            />
          )}
        </main>
      </div>

      {toast && (
        <div
          role="status"
          aria-live="polite"
          className={`fixed bottom-6 left-1/2 z-50 -translate-x-1/2 border bg-[#15151B] px-4 py-2.5 text-[13px] shadow-xl ${
            toast.tone === 'sage'
              ? 'border-[#6BA89B]/45 text-[#A8D1C7]'
              : toast.tone === 'vermilion'
              ? 'border-[#D65E58]/45 text-[#E8A29E]'
              : 'border-[#D4A95F]/45 text-[#F0D395]'
          }`}
        >
          {toast.message}
        </div>
      )}
    </div>
  );
}
