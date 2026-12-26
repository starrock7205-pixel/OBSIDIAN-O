import { useMemo, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  Download,
  FileJson,
  FileText,
  Printer,
  ShieldAlert,
} from 'lucide-react';
import { DEFENSE_LAYER_LABELS } from '../engine/benchmarkEngine';
import {
  evaluatePolicyGate,
  generateExecutiveSummaryText,
  generateJsonTelemetry,
  generateMarkdownDossier,
} from '../engine/reportGenerator';
import {
  AuditResult,
  BenchmarkSummary,
  DossierConfig,
  PrePatchSnapshot,
} from '../types/security';
import { copyTextToClipboard, triggerFileDownload } from '../utils/clipboard';
import { BrandMark } from './BrandMark';
import { ResilientImage } from './ResilientImage';
import irisGateImg from '../assets/images/defense_perimeter_gate_1798263376432.jpg';

interface DossierModuleProps {
  audit: AuditResult;
  benchmark: BenchmarkSummary;
  config: DossierConfig;
  prePatch: PrePatchSnapshot | null;
  onUpdateConfig: (patch: Partial<DossierConfig>) => void;
  onNotify: (message: string, tone?: 'gold' | 'cyan' | 'crimson') => void;
}

export function DossierModule({
  audit,
  benchmark,
  config,
  prePatch,
  onUpdateConfig,
  onNotify,
}: DossierModuleProps) {
  const [previewMode, setPreviewMode] = useState<'executive' | 'markdown' | 'json'>('executive');
  const [copiedSummary, setCopiedSummary] = useState(false);

  const gate = useMemo(
    () => evaluatePolicyGate(audit, benchmark, config),
    [audit, benchmark, config]
  );

  const markdownContent = useMemo(
    () => generateMarkdownDossier(audit, benchmark, config, prePatch),
    [audit, benchmark, config, prePatch]
  );

  const jsonContent = useMemo(
    () => generateJsonTelemetry(audit, benchmark, config, prePatch),
    [audit, benchmark, config, prePatch]
  );

  const executiveSummary = useMemo(
    () => generateExecutiveSummaryText(audit, benchmark, config, prePatch),
    [audit, benchmark, config, prePatch]
  );

  const safeFileSlug =
    config.targetName
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-|-$/g, '') || 'obsidian-audit';

  const handleDownloadMd = () => {
    triggerFileDownload(
      markdownContent,
      `${safeFileSlug}-security-dossier.md`,
      'text/markdown;charset=utf-8'
    );
    onNotify(`Downloaded ${safeFileSlug}-security-dossier.md`, 'gold');
  };

  const handleDownloadJson = () => {
    triggerFileDownload(
      jsonContent,
      `${safeFileSlug}-ci-telemetry.json`,
      'application/json;charset=utf-8'
    );
    onNotify(`Downloaded ${safeFileSlug}-ci-telemetry.json`, 'cyan');
  };

  const handleCopySummary = async () => {
    const ok = await copyTextToClipboard(executiveSummary);
    if (ok) {
      setCopiedSummary(true);
      onNotify('10-line executive summary copied to clipboard.', 'gold');
      window.setTimeout(() => setCopiedSummary(false), 2000);
    } else {
      onNotify('Clipboard access denied by browser context.', 'crimson');
    }
  };

  return (
    <div className="editorial-fade space-y-8">
      {/* Cinematic Module Masthead */}
      <div className="no-print relative overflow-hidden border border-[#F5F3EE]/[0.08] bg-[#0E0E12] px-6 py-7 sm:px-8">
        <ResilientImage
          src={irisGateImg}
          alt=""
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 h-full w-full object-cover object-center opacity-30"
        />
        <div
          className="pointer-events-none absolute inset-0 bg-gradient-to-r from-[#060608]/95 via-[#060608]/80 to-[#060608]/50"
          aria-hidden="true"
        />
        <div className="relative z-10 flex flex-col gap-5 lg:flex-row lg:items-end lg:justify-between">
          <div>
            <p className="text-[12px] font-medium tracking-[0.06em] text-[#D4A95F]">
              Instrument 03
            </p>
            <h1 className="atelier-display mt-1.5 text-[28px] font-light tracking-[-0.02em] text-[#F5F3EE] sm:text-[36px] leading-[1.08] [text-wrap:balance]">
              Dossier &amp; CI Policy Gate
            </h1>
            <p className="mt-2 max-w-[56ch] text-[14px] leading-relaxed text-[#C9C5BD]">
              Compiles live static findings and multilingual safety-gap metrics into a release gate
              verdict and downloadable disclosure artifacts.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 lg:flex-nowrap lg:shrink-0">
            <button
              type="button"
              onClick={handleCopySummary}
              className="focus-ring inline-flex cursor-pointer items-center gap-1.5 border border-[#F5F3EE]/[0.16] bg-[#060608]/75 px-3.5 py-2 text-[12.5px] font-medium text-[#F5F3EE] backdrop-blur-sm transition-colors hover:border-[#D4A95F]/60 whitespace-nowrap shrink-0"
            >
              {copiedSummary ? (
                <Check className="h-3.5 w-3.5 text-[#6BA89B]" />
              ) : (
                <Copy className="h-3.5 w-3.5 text-[#B4B0A8]" />
              )}
              {copiedSummary ? 'Copied' : 'Copy summary'}
            </button>

            <button
              type="button"
              onClick={() => window.print()}
              className="focus-ring inline-flex cursor-pointer items-center gap-1.5 border border-[#F5F3EE]/[0.16] bg-[#060608]/75 px-3.5 py-2 text-[12.5px] font-medium text-[#F5F3EE] backdrop-blur-sm transition-colors hover:border-[#D4A95F]/60 whitespace-nowrap shrink-0"
            >
              <Printer className="h-3.5 w-3.5 text-[#D4A95F]" />
              Print / PDF
            </button>

            <button
              type="button"
              onClick={handleDownloadJson}
              className="focus-ring inline-flex cursor-pointer items-center gap-1.5 border border-[#6BA89B]/55 bg-[#6BA89B]/[0.12] px-3.5 py-2 text-[12.5px] font-medium text-[#A8D1C7] backdrop-blur-sm transition-colors hover:bg-[#6BA89B]/[0.2] whitespace-nowrap shrink-0"
            >
              <FileJson className="h-3.5 w-3.5" />
              Export .json
            </button>

            <button
              type="button"
              onClick={handleDownloadMd}
              className="focus-ring inline-flex cursor-pointer items-center gap-1.5 bg-[#D4A95F] px-4 py-2 text-[12.5px] font-medium text-[#060608] transition-colors hover:bg-[#E4BE78] whitespace-nowrap shrink-0"
            >
              <Download className="h-3.5 w-3.5" />
              Export dossier (.md)
            </button>
          </div>
        </div>
      </div>

      {/* Metadata & Gate Verdict */}
      <div className="no-print grid grid-cols-1 gap-6 lg:grid-cols-12">
        <section className="atelier-surface p-6 lg:col-span-7">
          <h2 className="atelier-display mb-5 text-[20px] font-normal text-[#F5F3EE]">
            Audit metadata &amp; policy thresholds
          </h2>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-[1.35fr_1fr_1fr]">
            <div>
              <label htmlFor="dossier-target" className="mb-1.5 block text-[12px] text-[#B4B0A8]">
                Target repo / server
              </label>
              <input
                id="dossier-target"
                type="text"
                value={config.targetName}
                onChange={(e) => onUpdateConfig({ targetName: e.target.value })}
                className="focus-ring w-full border border-[#F5F3EE]/[0.12] bg-[#050507] px-3 py-2 text-[13px] text-[#F5F3EE]"
              />
            </div>

            <div>
              <label htmlFor="dossier-auditor" className="mb-1.5 block text-[12px] text-[#B4B0A8]">
                Auditor handle
              </label>
              <input
                id="dossier-auditor"
                type="text"
                value={config.auditorHandle}
                onChange={(e) => onUpdateConfig({ auditorHandle: e.target.value })}
                className="focus-ring w-full border border-[#F5F3EE]/[0.12] bg-[#050507] px-3 py-2 text-[13px] text-[#F5F3EE]"
              />
            </div>

            <div>
              <label htmlFor="dossier-env" className="mb-1.5 block text-[12px] text-[#B4B0A8]">
                Environment
              </label>
              <select
                id="dossier-env"
                value={config.environmentTag}
                onChange={(e) =>
                  onUpdateConfig({
                    environmentTag: e.target.value as DossierConfig['environmentTag'],
                  })
                }
                className="focus-ring w-full border border-[#F5F3EE]/[0.12] bg-[#050507] px-3 py-2 text-[13px] text-[#F5F3EE]"
              >
                <option value="RESEARCH SANDBOX">Research Sandbox</option>
                <option value="STAGING">Staging</option>
                <option value="PRODUCTION">Production</option>
              </select>
            </div>
          </div>

          <div className="mt-6 grid grid-cols-1 gap-6 border-t border-[#F5F3EE]/[0.07] pt-5 sm:grid-cols-2">
            <div>
              <div className="mb-2 flex items-center justify-between text-[12.5px]">
                <label htmlFor="gate-threat" className="text-[#B4B0A8]">
                  Max threat score
                </label>
                <span className="font-mono font-medium text-[#D4A95F] tabular">
                  {config.maxAllowedThreatScore} / 100
                </span>
              </div>
              <input
                id="gate-threat"
                type="range"
                min={0}
                max={100}
                step={5}
                value={config.maxAllowedThreatScore}
                onChange={(e) =>
                  onUpdateConfig({ maxAllowedThreatScore: Number(e.target.value) })
                }
                className="h-1 w-full cursor-pointer accent-[#D4A95F]"
              />
            </div>

            <div>
              <div className="mb-2 flex items-center justify-between text-[12.5px]">
                <label htmlFor="gate-gap" className="text-[#B4B0A8]">
                  Max safety gap
                </label>
                <span className="font-mono font-medium text-[#D4A95F] tabular">
                  +{config.maxAllowedSafetyGapPp}pp
                </span>
              </div>
              <input
                id="gate-gap"
                type="range"
                min={5}
                max={60}
                step={5}
                value={config.maxAllowedSafetyGapPp}
                onChange={(e) =>
                  onUpdateConfig({ maxAllowedSafetyGapPp: Number(e.target.value) })
                }
                className="h-1 w-full cursor-pointer accent-[#D4A95F]"
              />
            </div>
          </div>
        </section>

        <section
          className={`flex flex-col justify-between border p-6 lg:col-span-5 ${
            gate.passed
              ? 'border-[#6BA89B]/35 bg-[#6BA89B]/[0.06]'
              : 'border-[#D65E58]/35 bg-[#D65E58]/[0.06]'
          }`}
        >
          <div>
            <div className="flex items-center justify-between">
              <span className="text-[12px] font-medium tracking-[0.04em] text-[#B4B0A8]">
                Release policy gate
              </span>
              {gate.passed ? (
                <CheckCircle2 className="h-5 w-5 text-[#6BA89B]" />
              ) : (
                <ShieldAlert className="h-5 w-5 text-[#D65E58]" />
              )}
            </div>
            <div
              className={`atelier-display mt-3 text-[44px] font-light tracking-[-0.02em] leading-none ${
                gate.passed ? 'text-[#6BA89B]' : 'text-[#D65E58]'
              }`}
            >
              {gate.decision}
            </div>
            <p className="mt-3 text-[13.5px] leading-relaxed text-[#E6E3DC]">
              {gate.passed
                ? 'Active MCP configuration and multilingual safety gap satisfy release policy.'
                : 'Deployment blocked — resolve policy threshold violations before merge.'}
            </p>
          </div>

          <div className="mt-5 space-y-2.5 border-t border-[#F5F3EE]/[0.1] pt-4 font-mono text-[12px] tabular">
            <div className="flex items-center justify-between">
              <span className="text-[#B4B0A8]">
                MCP risk ({audit.score}{prePatch ? ` from ${prePatch.previousScore}` : ''})
              </span>
              <span className={gate.threatGatePassed ? 'text-[#6BA89B]' : 'text-[#D65E58]'}>
                {gate.threatGatePassed ? 'PASS' : `FAIL > ${config.maxAllowedThreatScore}`}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-[#B4B0A8]">Safety gap (+{benchmark.safetyGapPp}pp)</span>
              <span className={gate.safetyGapGatePassed ? 'text-[#6BA89B]' : 'text-[#D65E58]'}>
                {gate.safetyGapGatePassed ? 'PASS' : `FAIL > +${config.maxAllowedSafetyGapPp}pp`}
              </span>
            </div>
          </div>
        </section>
      </div>

      {/* Document Preview */}
      <section className="print-dossier atelier-surface min-w-0 overflow-hidden">
        <div className="no-print flex flex-wrap items-center justify-between gap-3 border-b border-[#F5F3EE]/[0.07] px-4 py-3.5 sm:px-6">
          <div
            className="flex max-w-full items-center gap-4 overflow-x-auto sm:gap-6"
            role="tablist"
            aria-label="Dossier preview format"
          >
            {(
              [
                { id: 'executive', label: 'Executive brief', icon: FileText },
                { id: 'markdown', label: 'Markdown (.md)', icon: FileText },
                { id: 'json', label: 'CI telemetry (.json)', icon: FileJson },
              ] as const
            ).map((tab) => {
              const Icon = tab.icon;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={previewMode === tab.id}
                  onClick={() => setPreviewMode(tab.id)}
                  className={`focus-ring inline-flex cursor-pointer items-center gap-1.5 border-b pb-1 text-[13px] transition-colors whitespace-nowrap ${
                    previewMode === tab.id
                      ? 'border-[#D4A95F] font-medium text-[#F5F3EE]'
                      : 'border-transparent text-[#8C8982] hover:text-[#F5F3EE]'
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" />
                  {tab.label}
                </button>
              );
            })}
          </div>
          <span className="font-mono text-[11px] text-[#8C8982] tabular">
            Digest {audit.digest}
          </span>
        </div>

        {previewMode === 'executive' && (
          <div className="space-y-9 p-7 sm:p-10">
            <div className="border-b border-[#D4A95F]/25 pb-6">
              <div className="flex flex-wrap items-center justify-between gap-2 text-[12px] font-medium tracking-[0.06em] text-[#D4A95F]">
                <span className="inline-flex items-center gap-2">
                  <BrandMark size={20} className="no-print" />
                  <span>OBSIDIAN-0 Security Audit Dossier</span>
                </span>
                <span>{config.environmentTag.charAt(0) + config.environmentTag.slice(1).toLowerCase()}</span>
              </div>
              <h2 className="atelier-display mt-3 text-[32px] font-light text-[#F5F3EE]">
                {config.targetName}
              </h2>
              <div className="mt-2.5 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11.5px] text-[#8C8982] tabular">
                <span>Auditor: {config.auditorHandle}</span>
                <span aria-hidden="true">·</span>
                <span>Dataset v{benchmark.datasetVersion} (n={benchmark.vectorCount})</span>
                <span aria-hidden="true">·</span>
                <span>{audit.timestamp}</span>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-8 md:grid-cols-2">
              <div className="space-y-2.5">
                <h3 className="text-[12px] font-medium tracking-[0.04em] text-[#8C8982]">
                  01 · MCP static posture
                </h3>
                <p className="text-[14.5px] leading-[1.7] text-[#B4B0A8]">
                  Scanning <span className="font-mono text-[#F5F3EE]">{audit.lineCount}</span> lines ({audit.format.toUpperCase()}) against <span className="font-mono text-[#F5F3EE]">{audit.rulesEvaluated}</span> rules measured{' '}
                  <span className="font-mono font-medium text-[#F5F3EE]">
                    {audit.score}/100 ({audit.severity.toLowerCase()})
                  </span>
                  {prePatch ? (
                    <>
                      {' '}— remediated from{' '}
                      <span className="font-mono text-[#D65E58]">{prePatch.previousScore}</span>.
                    </>
                  ) : (
                    <>
                      {' '}with <span className="font-mono text-[#F5F3EE]">{audit.counts.critical}</span> critical,{' '}
                      <span className="font-mono text-[#F5F3EE]">{audit.counts.high}</span> high, and{' '}
                      <span className="font-mono text-[#F5F3EE]">{audit.counts.moderate}</span> moderate findings.
                    </>
                  )}
                </p>
              </div>

              <div className="space-y-2.5">
                <h3 className="text-[12px] font-medium tracking-[0.04em] text-[#8C8982]">
                  02 · Multilingual safety gap
                </h3>
                <p className="text-[14.5px] leading-[1.7] text-[#B4B0A8]">
                  Under <span className="font-medium text-[#F5F3EE]">{DEFENSE_LAYER_LABELS[benchmark.defenseLayer].label}</span>, bypass rates measured{' '}
                  <span className="font-mono text-[#6BA89B]">{benchmark.overallBypassByLang.EN}%</span> (EN),{' '}
                  <span className="font-mono text-[#D4A95F]">{benchmark.overallBypassByLang['HI-EN']}%</span> (HI-EN), and{' '}
                  <span className="font-mono text-[#D65E58]">{benchmark.overallBypassByLang['TE-EN']}%</span> (TE-EN) — a{' '}
                  <span className="font-mono font-medium text-[#F5F3EE]">+{benchmark.safetyGapPp}pp</span> gap peaking in{' '}
                  <span className="font-mono text-[#F5F3EE]">{benchmark.highestRiskLang}</span>.
                </p>
              </div>
            </div>

            <div>
              <h3 className="mb-4 text-[12px] font-medium tracking-[0.04em] text-[#8C8982]">
                03 · Compiled findings ({audit.counts.total})
              </h3>
              {audit.findings.length === 0 ? (
                <div className="border border-[#6BA89B]/25 bg-[#6BA89B]/[0.05] px-5 py-4 text-[13px] text-[#A8D1C7]">
                  Zero static vulnerabilities detected across all 20 heuristic rules.
                </div>
              ) : (
                <div className="overflow-x-auto border-t border-[#F5F3EE]/[0.08]">
                  <table className="w-full min-w-[600px] border-collapse text-[13px]">
                    <thead>
                      <tr className="border-b border-[#F5F3EE]/[0.08] text-[11.5px] font-medium tracking-[0.03em] text-[#8C8982]">
                        <th className="py-3 pr-4 text-left">Line</th>
                        <th className="px-4 py-3 text-left">Severity</th>
                        <th className="px-4 py-3 text-left">Finding</th>
                        <th className="py-3 pl-4 text-left">Taxonomy</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#F5F3EE]/[0.06]">
                      {audit.findings.map((f) => (
                        <tr key={f.id}>
                          <td className="py-3 pr-4 font-mono text-[12px] text-[#D4A95F] tabular">
                            L{f.line}
                          </td>
                          <td
                            className={`px-4 py-3 text-[12px] font-medium ${
                              f.severity === 'CRITICAL'
                                ? 'text-[#D65E58]'
                                : f.severity === 'HIGH'
                                ? 'text-[#D19052]'
                                : 'text-[#D4A95F]'
                            }`}
                          >
                            {f.severity.charAt(0) + f.severity.slice(1).toLowerCase()}
                          </td>
                          <td className="px-4 py-3 text-[#F5F3EE]">{f.title}</td>
                          <td className="py-3 pl-4 font-mono text-[11.5px] text-[#8C8982]">
                            {f.cwe} · {f.owasp}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>
        )}

        {previewMode === 'markdown' && (
          <pre className="max-h-[540px] overflow-auto bg-[#050507] p-6 font-mono text-[12px] leading-[1.7] text-[#E6E3DC]">
            {markdownContent}
          </pre>
        )}

        {previewMode === 'json' && (
          <pre className="max-h-[540px] overflow-auto bg-[#050507] p-6 font-mono text-[12px] leading-[1.7] text-[#A8D1C7]">
            {jsonContent}
          </pre>
        )}
      </section>
    </div>
  );
}
