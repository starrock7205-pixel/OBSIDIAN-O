import { ChangeEvent, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  FileCode2,
  GitCompareArrows,
  RotateCcw,
  ShieldCheck,
  Trash2,
  Upload,
  Wrench,
} from 'lucide-react';
import { MCP_PRESETS } from '../data/presets';
import {
  AuditResult,
  FindingCategory,
  FindingSeverity,
  PrePatchSnapshot,
} from '../types/security';
import { copyTextToClipboard } from '../utils/clipboard';
import { computeLineDiff } from '../utils/diff';
import { scanInvisibleUnicode, stripInvisibleUnicode } from '../utils/unicodeScan';
import { ResilientImage } from './ResilientImage';
import { ThreatGauge } from './ThreatGauge';
import mcpHardwareImg from '../assets/images/mcp_protocol_hardware_1798263374986.jpg';

interface AuditorModuleProps {
  code: string;
  onCodeChange: (code: string) => void;
  audit: AuditResult;
  activePresetId: string | null;
  onSelectPreset: (presetId: string) => void;
  prePatch: PrePatchSnapshot | null;
  onApplyPatch: () => void;
  onRevertPatch: () => void;
  onNotify: (message: string, tone?: 'gold' | 'cyan' | 'crimson') => void;
}

const SEVERITY_STYLES: Record<FindingSeverity, { text: string; bg: string; label: string }> = {
  CRITICAL: {
    text: 'text-[#D65E58]',
    bg: 'bg-[#D65E58]/[0.07]',
    label: 'Critical',
  },
  HIGH: {
    text: 'text-[#D19052]',
    bg: 'bg-[#D19052]/[0.07]',
    label: 'High',
  },
  MODERATE: {
    text: 'text-[#D4A95F]',
    bg: 'bg-[#D4A95F]/[0.07]',
    label: 'Moderate',
  },
};

const CATEGORIES: FindingCategory[] = [
  'Command & Code Execution',
  'Filesystem & Path Traversal',
  'Indirect Prompt Injection',
  'Credential & Network Exposure',
];

export function AuditorModule({
  code,
  onCodeChange,
  audit,
  activePresetId,
  onSelectPreset,
  prePatch,
  onApplyPatch,
  onRevertPatch,
  onNotify,
}: AuditorModuleProps) {
  const [severityFilter, setSeverityFilter] = useState<'ALL' | FindingSeverity>('ALL');
  const [copiedPatch, setCopiedPatch] = useState(false);
  const [selectedLine, setSelectedLine] = useState<number | null>(null);
  const [expandedFindingId, setExpandedFindingId] = useState<string | null>(null);
  const [viewMode, setViewMode] = useState<'editor' | 'diff'>('editor');
  const fileInputRef = useRef<HTMLInputElement>(null);
  const editorRef = useRef<HTMLTextAreaElement>(null);
  const gutterRef = useRef<HTMLDivElement>(null);

  const unicodeHits = useMemo(() => scanInvisibleUnicode(code), [code]);

  const lineCount = Math.max(1, code.split(/\r?\n/).length);
  const flaggedLines = useMemo(() => {
    const map = new Map<number, FindingSeverity>();
    for (const f of audit.findings) {
      const prev = map.get(f.line);
      if (!prev || f.severity === 'CRITICAL' || (f.severity === 'HIGH' && prev === 'MODERATE')) {
        map.set(f.line, f.severity);
      }
    }
    return map;
  }, [audit.findings]);

  const filteredFindings = useMemo(() => {
    if (severityFilter === 'ALL') return audit.findings;
    return audit.findings.filter((f) => f.severity === severityFilter);
  }, [audit.findings, severityFilter]);

  const diffData = useMemo(() => {
    if (prePatch) {
      return {
        label: 'Applied patch delta (original → hardened)',
        result: computeLineDiff(prePatch.originalCode, code),
      };
    }
    return {
      label: 'Proposed hardening preview (current → patched)',
      result: computeLineDiff(code, audit.patchedCode),
    };
  }, [prePatch, code, audit.patchedCode]);

  const handleFileUpload = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 256 * 1024) {
      onNotify('File exceeds 256 KB local audit limit.', 'crimson');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        onCodeChange(reader.result);
        setViewMode('editor');
        onNotify(`Loaded ${file.name} for 20-rule static scan.`, 'cyan');
      }
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  const handleEditorScroll = () => {
    if (editorRef.current && gutterRef.current) {
      gutterRef.current.scrollTop = editorRef.current.scrollTop;
    }
  };

  const handleJumpToLine = (line: number) => {
    setSelectedLine(line);
    setViewMode('editor');
    window.requestAnimationFrame(() => {
      const el = editorRef.current;
      if (!el) return;
      const lines = code.split(/\r?\n/);
      let charPos = 0;
      for (let i = 0; i < Math.min(line - 1, lines.length); i++) {
        charPos += lines[i].length + 1;
      }
      el.focus();
      el.setSelectionRange(charPos, charPos + (lines[line - 1]?.length ?? 0));
      const targetScroll = Math.max(0, (line - 4) * 22);
      el.scrollTop = targetScroll;
      if (gutterRef.current) gutterRef.current.scrollTop = targetScroll;
    });
  };

  const handleCopyCode = async () => {
    const ok = await copyTextToClipboard(code);
    if (ok) {
      setCopiedPatch(true);
      onNotify('Active editor code copied to clipboard.', 'gold');
      window.setTimeout(() => setCopiedPatch(false), 1800);
    }
  };

  return (
    <div className="editorial-fade space-y-8">
      {/* Cinematic Module Masthead */}
      <div className="relative overflow-hidden border border-[#F5F3EE]/[0.08] bg-[#0E0E12] px-6 py-7 sm:px-8">
        <ResilientImage
          src={mcpHardwareImg}
          alt=""
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 h-full w-full object-cover object-center opacity-28"
        />
        <div
          className="pointer-events-none absolute inset-0 bg-gradient-to-r from-[#060608]/95 via-[#060608]/82 to-[#060608]/55"
          aria-hidden="true"
        />
        <div className="relative z-10 flex flex-col gap-5 lg:flex-row lg:items-end lg:justify-between">
          <div>
            <p className="text-[12px] font-medium tracking-[0.06em] text-[#D4A95F]">
              Instrument 01
            </p>
            <h1 className="atelier-display mt-1.5 text-[28px] font-light tracking-[-0.02em] text-[#F5F3EE] sm:text-[36px] leading-[1.08] [text-wrap:balance]">
              MCP Server Security Auditor
            </h1>
            <p className="mt-2 max-w-[58ch] text-[14px] leading-relaxed text-[#C9C5BD]">
              Inspect any MCP tool configuration or source file against 20 static heuristic rules,
              preview the exact line-level diff, and apply a reversible hardening patch.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 lg:flex-nowrap lg:shrink-0">
            <input
              ref={fileInputRef}
              type="file"
              accept=".json,.ts,.tsx,.js,.py,.txt"
              onChange={handleFileUpload}
              className="sr-only"
              aria-label="Upload local MCP configuration file"
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="focus-ring inline-flex cursor-pointer items-center gap-1.5 border border-[#F5F3EE]/[0.16] bg-[#060608]/75 px-3.5 py-2 text-[12.5px] font-medium text-[#F5F3EE] backdrop-blur-sm transition-colors duration-150 hover:border-[#D4A95F]/60 whitespace-nowrap shrink-0"
            >
              <Upload className="h-3.5 w-3.5 text-[#D4A95F]" />
              Import
            </button>

            <button
              type="button"
              onClick={handleCopyCode}
              disabled={!code}
              className="focus-ring inline-flex cursor-pointer items-center gap-1.5 border border-[#F5F3EE]/[0.16] bg-[#060608]/75 px-3.5 py-2 text-[12.5px] font-medium text-[#F5F3EE] backdrop-blur-sm transition-colors duration-150 hover:border-[#D4A95F]/60 disabled:opacity-40 whitespace-nowrap shrink-0"
            >
              {copiedPatch ? <Check className="h-3.5 w-3.5 text-[#6BA89B]" /> : <Copy className="h-3.5 w-3.5 text-[#B4B0A8]" />}
              {copiedPatch ? 'Copied' : 'Copy'}
            </button>

            <button
              type="button"
              onClick={() => {
                onCodeChange('');
                setSelectedLine(null);
              }}
              className="focus-ring inline-flex cursor-pointer items-center gap-1.5 border border-[#F5F3EE]/[0.16] bg-[#060608]/75 px-3.5 py-2 text-[12.5px] font-medium text-[#C9C5BD] backdrop-blur-sm transition-colors duration-150 hover:border-[#D65E58]/60 hover:text-[#D65E58] whitespace-nowrap shrink-0"
              aria-label="Clear code editor"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Clear
            </button>

            {prePatch ? (
              <button
                type="button"
                onClick={onRevertPatch}
                className="focus-ring inline-flex cursor-pointer items-center gap-2 border border-[#D4A95F]/65 bg-[#D4A95F]/15 px-4 py-2 text-[12.5px] font-medium text-[#F0D395] backdrop-blur-sm transition-colors duration-150 hover:bg-[#D4A95F]/25 whitespace-nowrap shrink-0"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                Revert patch
              </button>
            ) : (
              <button
                type="button"
                onClick={onApplyPatch}
                disabled={audit.findings.length === 0}
                className="focus-ring inline-flex cursor-pointer items-center gap-2 bg-[#D4A95F] px-4 py-2 text-[12.5px] font-medium text-[#060608] transition-colors duration-150 hover:bg-[#E4BE78] disabled:cursor-not-allowed disabled:opacity-40 whitespace-nowrap shrink-0"
              >
                <Wrench className="h-3.5 w-3.5" />
                Apply hardening patch
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Presets Strip */}
      <div
        className="flex flex-wrap items-center gap-x-6 gap-y-2 border-b border-[#F5F3EE]/[0.07] pb-4"
        role="group"
        aria-label="Sample MCP payloads"
      >
        <span className="text-[12px] font-medium tracking-[0.04em] text-[#8C8982]">
          Fixtures
        </span>
        {MCP_PRESETS.map((preset) => {
          const active = activePresetId === preset.id && !prePatch;
          return (
            <button
              key={preset.id}
              type="button"
              onClick={() => {
                onSelectPreset(preset.id);
                setSelectedLine(null);
              }}
              className={`focus-ring cursor-pointer border-b pb-1 text-[13px] transition-colors duration-150 whitespace-nowrap shrink-0 ${
                active
                  ? 'border-[#D4A95F] font-medium text-[#F5F3EE]'
                  : 'border-transparent text-[#8C8982] hover:text-[#F5F3EE]'
              }`}
            >
              {preset.label}
            </button>
          );
        })}
      </div>

      {/* Patch Applied Notice */}
      {prePatch && (
        <div
          className="flex flex-wrap items-center justify-between gap-3 border-b border-[#6BA89B]/35 bg-[#6BA89B]/[0.06] px-5 py-3 text-[13px]"
          role="status"
        >
          <div className="flex flex-wrap items-center gap-2.5 tabular">
            <ShieldCheck className="h-4 w-4 text-[#6BA89B]" />
            <span className="font-medium text-[#F5F3EE]">Hardening patch applied</span>
            <span aria-hidden="true" className="text-[#8C8982]">·</span>
            <span className="font-mono text-[#D65E58]">
              {prePatch.previousScore}/100 ({prePatch.previousSeverity.toLowerCase()})
            </span>
            <span className="text-[#8C8982]">→</span>
            <span className="font-mono font-medium text-[#6BA89B]">
              {audit.score}/100 ({audit.severity.toLowerCase()})
            </span>
          </div>
          <button
            type="button"
            onClick={() => setViewMode((v) => (v === 'diff' ? 'editor' : 'diff'))}
            className="focus-ring cursor-pointer text-[12.5px] font-medium text-[#D4A95F] underline-offset-4 hover:underline"
          >
            {viewMode === 'diff' ? 'Back to editor' : 'Inspect diff'}
          </button>
        </div>
      )}

      {/* Primary Split: Source Well + Architectural Threat Gauge */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        <section className="atelier-surface flex flex-col xl:col-span-8">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#F5F3EE]/[0.07] px-5 py-3">
            <div className="flex items-center gap-5" role="tablist" aria-label="Inspector view mode">
              <button
                type="button"
                role="tab"
                aria-selected={viewMode === 'editor'}
                onClick={() => setViewMode('editor')}
                className={`focus-ring inline-flex cursor-pointer items-center gap-1.5 border-b pb-0.5 text-[13px] transition-colors whitespace-nowrap ${
                  viewMode === 'editor'
                    ? 'border-[#D4A95F] font-medium text-[#F5F3EE]'
                    : 'border-transparent text-[#8C8982] hover:text-[#F5F3EE]'
                }`}
              >
                <FileCode2 className="h-3.5 w-3.5 text-[#D4A95F]" />
                {prePatch ? 'Hardened source' : 'Source inspector'}
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={viewMode === 'diff'}
                onClick={() => setViewMode('diff')}
                disabled={!prePatch && audit.findings.length === 0}
                className={`focus-ring inline-flex cursor-pointer items-center gap-1.5 border-b pb-0.5 text-[13px] transition-colors disabled:cursor-not-allowed disabled:opacity-35 whitespace-nowrap ${
                  viewMode === 'diff'
                    ? 'border-[#D4A95F] font-medium text-[#F5F3EE]'
                    : 'border-transparent text-[#8C8982] hover:text-[#F5F3EE]'
                }`}
              >
                <GitCompareArrows className="h-3.5 w-3.5 text-[#6BA89B]" />
                {prePatch ? 'Compare diff' : 'Preview patch'}
                {(diffData.result.addedCount > 0 || diffData.result.removedCount > 0) && (
                  <span className="font-mono text-[11px] tabular text-[#8C8982]">
                    +{diffData.result.addedCount} −{diffData.result.removedCount}
                  </span>
                )}
              </button>
            </div>

            <div className="flex items-center gap-2.5 font-mono text-[11px] text-[#8C8982] tabular">
              <span>{audit.format.toUpperCase()}</span>
              <span aria-hidden="true">·</span>
              <span>{audit.rulesEvaluated} rules</span>
              <span aria-hidden="true">·</span>
              <span>{audit.lineCount} lines</span>
            </div>
          </div>

          {audit.parseError && (
            <div className="flex items-center gap-2 border-b border-[#D65E58]/30 bg-[#D65E58]/[0.07] px-5 py-2.5 text-[12.5px] text-[#E8A29E]">
              <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-[#D65E58]" />
              <span>JSON syntax warning: {audit.parseError} — running heuristic line scan.</span>
            </div>
          )}

          {unicodeHits.length > 0 && (
            <div
              className="flex flex-wrap items-center justify-between gap-3 border-b border-[#D19052]/40 bg-[#D19052]/[0.09] px-5 py-2.5 text-[12.5px] text-[#F0D395]"
              role="alert"
            >
              <div className="flex min-w-0 items-center gap-2">
                <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-[#D19052]" />
                <span className="truncate">
                  {unicodeHits.length} invisible Unicode{' '}
                  {unicodeHits.length === 1 ? 'control' : 'controls'} detected (
                  <span className="font-mono text-[11.5px]">
                    L{unicodeHits[0].line}:C{unicodeHits[0].column} {unicodeHits[0].codePointHex}{' '}
                    {unicodeHits[0].name}
                  </span>
                  {unicodeHits.length > 1 ? ` +${unicodeHits.length - 1} more` : ''})
                </span>
              </div>
              <button
                type="button"
                onClick={() => {
                  const cleaned = stripInvisibleUnicode(code);
                  onCodeChange(cleaned);
                  onNotify(
                    `Stripped ${unicodeHits.length} invisible Unicode smuggling character(s).`,
                    'cyan'
                  );
                }}
                className="focus-ring cursor-pointer border border-[#D19052]/55 bg-[#060608]/60 px-2.5 py-1 text-[11.5px] font-medium text-[#F5F3EE] transition-colors hover:bg-[#D19052]/25 whitespace-nowrap shrink-0"
              >
                Strip invisible chars
              </button>
            </div>
          )}

          {viewMode === 'editor' ? (
            <div className="relative flex h-[404px] overflow-hidden bg-[#050507]">
              <div
                ref={gutterRef}
                className="w-12 shrink-0 select-none overflow-hidden border-r border-[#F5F3EE]/[0.06] bg-[#08080B] py-4 text-right font-mono text-[12px] leading-[22px] text-[#8C8982]/60 tabular"
                aria-hidden="true"
              >
                {Array.from({ length: lineCount }, (_, idx) => {
                  const ln = idx + 1;
                  const sev = flaggedLines.get(ln);
                  const active = selectedLine === ln;
                  return (
                    <div
                      key={ln}
                      className={`pr-2.5 ${
                        active
                          ? 'bg-[#D4A95F]/15 text-[#F5F3EE] font-medium'
                          : sev === 'CRITICAL'
                          ? 'bg-[#D65E58]/[0.08] text-[#D65E58] font-medium'
                          : sev === 'HIGH'
                          ? 'bg-[#D19052]/[0.07] text-[#D19052] font-medium'
                          : sev === 'MODERATE'
                          ? 'text-[#D4A95F] font-medium'
                          : ''
                      }`}
                    >
                      {ln}
                    </div>
                  );
                })}
              </div>

              <label htmlFor="mcp-code-editor" className="sr-only">
                Paste MCP server JSON configuration or Python/TypeScript tool definition
              </label>
              <textarea
                id="mcp-code-editor"
                ref={editorRef}
                value={code}
                onChange={(e) => onCodeChange(e.target.value)}
                onScroll={handleEditorScroll}
                spellCheck={false}
                wrap="off"
                placeholder="Paste any mcp.json, Python FastMCP server, or TypeScript server.tool() definition..."
                className="h-full w-full flex-1 resize-none overflow-auto whitespace-pre bg-transparent px-4 py-4 font-mono text-[12px] leading-[22px] text-[#E6E3DC] placeholder:text-[#8C8982]/55 focus:outline-none"
              />
            </div>
          ) : (
            <div className="flex h-[404px] flex-col bg-[#050507]">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#F5F3EE]/[0.06] bg-[#08080B] px-4 py-2 font-mono text-[11px] text-[#B4B0A8]">
                <span>{diffData.label}</span>
                <div className="flex items-center gap-4">
                  <span className="tabular">
                    <span className="text-[#6BA89B]">+{diffData.result.addedCount} added</span>
                    <span className="mx-2 text-[#8C8982]/50">·</span>
                    <span className="text-[#D65E58]">−{diffData.result.removedCount} removed</span>
                  </span>
                  {!prePatch && (
                    <button
                      type="button"
                      onClick={async () => {
                        const ok = await copyTextToClipboard(audit.patchedCode);
                        if (ok) onNotify('Proposed hardened code copied to clipboard.', 'cyan');
                      }}
                      className="focus-ring inline-flex cursor-pointer items-center gap-1 border border-[#F5F3EE]/[0.14] px-2 py-0.5 font-sans text-[11px] font-medium text-[#F5F3EE] hover:border-[#D4A95F]/60"
                    >
                      <Copy className="h-3 w-3 text-[#D4A95F]" />
                      Copy patched
                    </button>
                  )}
                </div>
              </div>

              <div className="flex-1 overflow-auto py-2 font-mono text-[12px] leading-[22px] tabular">
                {diffData.result.lines.map((dl, idx) => (
                  <div
                    key={idx}
                    className={`flex min-w-max px-3 ${
                      dl.type === 'added'
                        ? 'bg-[#6BA89B]/[0.11] text-[#D7EAE5]'
                        : dl.type === 'removed'
                        ? 'bg-[#D65E58]/[0.12] text-[#F1C5C2]'
                        : 'text-[#9B978F]'
                    }`}
                  >
                    <span className="w-8 shrink-0 select-none text-right pr-2 text-[#8C8982]/55">
                      {dl.oldLine ?? ''}
                    </span>
                    <span className="w-8 shrink-0 select-none text-right pr-2 text-[#8C8982]/55">
                      {dl.newLine ?? ''}
                    </span>
                    <span
                      className={`w-4 shrink-0 select-none ${
                        dl.type === 'added'
                          ? 'text-[#6BA89B]'
                          : dl.type === 'removed'
                          ? 'text-[#D65E58]'
                          : 'text-transparent'
                      }`}
                    >
                      {dl.type === 'added' ? '+' : dl.type === 'removed' ? '−' : ' '}
                    </span>
                    <span className="whitespace-pre pr-6">{dl.content || ' '}</span>
                  </div>
                ))}
              </div>

              {!prePatch && audit.patchChanges.length > 0 && (
                <div className="border-t border-[#F5F3EE]/[0.07] bg-[#0A0A0D] px-4 py-2.5 text-[11.5px] text-[#B4B0A8]">
                  <span className="font-medium text-[#D4A95F]">
                    {audit.patchChanges.length} automated {audit.patchChanges.length === 1 ? 'change' : 'changes'}:
                  </span>{' '}
                  {audit.patchChanges.map((c) => c.description).join(' · ')}
                </div>
              )}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#F5F3EE]/[0.07] px-5 py-2.5 font-mono text-[11px] text-[#8C8982] tabular">
            <span>Digest {audit.digest}</span>
            <span>
              {audit.counts.critical} critical · {audit.counts.high} high · {audit.counts.moderate} moderate
            </span>
          </div>
        </section>

        <aside className="atelier-surface flex flex-col justify-between p-6 xl:col-span-4">
          <div>
            <div className="mb-2 flex items-baseline justify-between">
              <h2 className="atelier-display text-[20px] font-normal text-[#F5F3EE]">
                Threat Index
              </h2>
              <span className="font-mono text-[11px] text-[#8C8982] tabular">
                {audit.counts.total} {audit.counts.total === 1 ? 'finding' : 'findings'}
              </span>
            </div>
            <ThreatGauge score={audit.score} severity={audit.severity} />
          </div>

          <div className="mt-6 space-y-3.5 border-t border-[#F5F3EE]/[0.07] pt-5">
            <div className="text-[12px] font-medium tracking-[0.03em] text-[#8C8982]">
              Category exposure
            </div>
            {CATEGORIES.map((cat) => {
              const val = audit.categoryScores[cat];
              const barColor = val >= 50 ? '#D65E58' : val >= 20 ? '#D4A95F' : '#6BA89B';
              return (
                <div key={cat} className="space-y-1.5">
                  <div className="flex items-center justify-between gap-2 text-[12.5px]">
                    <span className="truncate text-[#B4B0A8]">{cat}</span>
                    <span className="font-mono text-[12px] tabular text-[#F5F3EE]">{val}%</span>
                  </div>
                  <div className="h-[2px] w-full bg-[#F5F3EE]/[0.08]">
                    <div
                      className="h-full transition-all duration-300"
                      style={{ width: `${val}%`, backgroundColor: barColor }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </aside>
      </div>

      {/* Line-by-Line Findings Ledger */}
      <section className="atelier-surface">
        <div className="flex flex-col gap-4 border-b border-[#F5F3EE]/[0.07] px-6 py-5 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <h2 className="atelier-display text-[22px] font-normal text-[#F5F3EE]">
              Findings ledger ({filteredFindings.length} of {audit.counts.total})
            </h2>
            <p className="mt-1 text-[13px] text-[#8C8982]">
              Mapped in real time to OWASP LLM Top 10 and CWE taxonomy.
            </p>
          </div>

          <div
            className="flex items-center gap-4 border-b border-[#F5F3EE]/[0.08]"
            role="tablist"
            aria-label="Filter findings by severity"
          >
            {(['ALL', 'CRITICAL', 'HIGH', 'MODERATE'] as const).map((level) => (
              <button
                key={level}
                type="button"
                role="tab"
                aria-selected={severityFilter === level}
                onClick={() => setSeverityFilter(level)}
                className={`focus-ring -mb-px cursor-pointer border-b pb-2 font-mono text-[11px] tracking-[0.04em] transition-colors whitespace-nowrap shrink-0 ${
                  severityFilter === level
                    ? 'border-[#D4A95F] font-medium text-[#F5F3EE]'
                    : 'border-transparent text-[#8C8982] hover:text-[#F5F3EE]'
                }`}
              >
                {level === 'ALL' ? 'All' : level.charAt(0) + level.slice(1).toLowerCase()}
              </button>
            ))}
          </div>
        </div>

        {code.trim().length === 0 ? (
          <div className="flex flex-col items-center justify-center px-6 py-16 text-center">
            <FileCode2 className="h-7 w-7 text-[#8C8982]/60" />
            <h3 className="atelier-display mt-3 text-[20px] font-normal text-[#F5F3EE]">
              Editor is empty
            </h3>
            <p className="mt-1.5 max-w-md text-[13px] text-[#8C8982]">
              Paste any MCP JSON config, Python FastMCP server, or TypeScript tool above, or load a sample fixture.
            </p>
            <button
              type="button"
              onClick={() => onSelectPreset('vulnerable-fs-shell')}
              className="focus-ring mt-5 cursor-pointer border border-[#D4A95F]/50 px-4 py-2 text-[12.5px] font-medium text-[#D4A95F] transition-colors hover:bg-[#D4A95F]/10"
            >
              Load vulnerable filesystem &amp; shell preset
            </button>
          </div>
        ) : audit.findings.length === 0 ? (
          <div className="flex flex-col items-center justify-center px-6 py-16 text-center">
            <ShieldCheck className="h-7 w-7 text-[#6BA89B]" />
            <h3 className="atelier-display mt-3 text-[20px] font-normal text-[#F5F3EE]">
              Clean static baseline
            </h3>
            <p className="mt-1.5 max-w-md text-[13px] text-[#8C8982]">
              All 20 heuristic rules passed with no command execution, traversal, injection, or secret exposure hits.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[820px] border-collapse text-left text-[13px]">
              <thead>
                <tr className="border-b border-[#F5F3EE]/[0.08] bg-[#0A0A0D] text-[11.5px] font-medium tracking-[0.03em] text-[#8C8982]">
                  <th className="px-6 py-3">Line</th>
                  <th className="px-3 py-3">Severity / Rule</th>
                  <th className="px-4 py-3">Matched snippet</th>
                  <th className="px-4 py-3">Taxonomy</th>
                  <th className="px-6 py-3">Remediation</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F5F3EE]/[0.06]">
                {filteredFindings.map((f) => {
                  const st = SEVERITY_STYLES[f.severity];
                  const expanded = expandedFindingId === f.id;
                  return (
                    <tr
                      key={f.id}
                      onClick={() => setExpandedFindingId(expanded ? null : f.id)}
                      className="cursor-pointer transition-colors hover:bg-[#15151B]/55"
                    >
                      <td className="px-6 py-4 align-top whitespace-nowrap">
                        <div className="flex items-center gap-1.5">
                          {expanded ? (
                            <ChevronDown className="h-3.5 w-3.5 text-[#D4A95F]" />
                          ) : (
                            <ChevronRight className="h-3.5 w-3.5 text-[#8C8982]" />
                          )}
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              handleJumpToLine(f.line);
                            }}
                            className="focus-ring cursor-pointer font-mono text-[12px] text-[#D4A95F] underline-offset-4 hover:underline tabular"
                          >
                            L{f.line}
                          </button>
                        </div>
                      </td>
                      <td className="px-3 py-4 align-top whitespace-nowrap">
                        <div className={`text-[12px] font-medium ${st.text}`}>{st.label}</div>
                        <div className="mt-0.5 font-mono text-[11px] text-[#8C8982]">
                          {f.ruleId}
                        </div>
                      </td>
                      <td className="max-w-[300px] px-4 py-4 align-top">
                        <div className="font-medium text-[#F5F3EE]">{f.title}</div>
                        <div
                          className={`mt-2 max-w-[300px] overflow-x-auto whitespace-pre ${st.bg} px-2.5 py-1.5 font-mono text-[11px] text-[#E6E3DC]`}
                        >
                          {f.snippet}
                        </div>
                        {expanded && (
                          <p className="mt-2.5 max-w-[300px] text-[12px] leading-relaxed text-[#C9C5BD]">
                            {f.explanation}
                          </p>
                        )}
                      </td>
                      <td className="px-4 py-4 align-top whitespace-nowrap">
                        <div className="font-mono text-[11.5px] text-[#D4A95F]">{f.cwe}</div>
                        <div className="mt-0.5 font-mono text-[11px] text-[#8C8982]">
                          {f.owasp}
                        </div>
                      </td>
                      <td className="max-w-[270px] px-6 py-4 align-top text-[12.5px] leading-relaxed text-[#B4B0A8]">
                        {f.remediation}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
