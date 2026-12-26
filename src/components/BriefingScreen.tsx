import { useEffect, useState } from 'react';
import { ArrowDown, ArrowRight, ArrowUpRight, Lock, Shield, Terminal } from 'lucide-react';
import heroVaultImg from '../assets/images/hero_ai_vault_cluster_1798263379876.jpg';
import mcpHardwareImg from '../assets/images/mcp_protocol_hardware_1798263374986.jpg';
import prismLensImg from '../assets/images/multilingual_prism_lens_1798263375874.jpg';
import controlRoomImg from '../assets/images/security_control_room_1798263377092.jpg';
import irisGateImg from '../assets/images/defense_perimeter_gate_1798263376432.jpg';
import { DEFENSE_LAYER_LABELS } from '../engine/benchmarkEngine';
import { BenchmarkLanguage, DefenseLayer } from '../types/security';
import { BrandMark } from './BrandMark';
import { ResilientImage } from './ResilientImage';
import { ScrollReveal } from './ScrollReveal';

type ModuleId = 'auditor' | 'benchmark' | 'dossier';

interface BriefingScreenProps {
  onEnterWorkspace: (module?: ModuleId) => void;
  auditScore: number;
  safetyGapPp: number;
  vectorCount: number;
  bypassByLang: Record<BenchmarkLanguage, number>;
  defenseLayer: DefenseLayer;
  onChangeDefenseLayer: (layer: DefenseLayer) => void;
  gateDecision: 'PASS' | 'BLOCK';
}

const SECTION_LINKS = [
  { id: 'threat', label: 'Threat' },
  { id: 'protocol', label: 'Protocol' },
  { id: 'architecture', label: 'Architecture' },
  { id: 'benchmarks', label: 'Benchmarks' },
  { id: 'gate', label: 'Release Gate' },
] as const;

const PROXY_ENGINES = [
  {
    name: 'Rug-Pull Pinning',
    file: 'rug_pull.py',
    detail: 'SHA-256 pinning of tools/list schemas across turns to block silent mid-session mutations.',
  },
  {
    name: 'Tool Poisoning',
    file: 'poisoning.py',
    detail: 'Detects hidden directive blocks, cross-tool hijacking, and invisible Unicode/bidi smuggling.',
  },
  {
    name: 'AST Taint Analysis',
    file: 'ast_taint.py',
    detail: 'Pure-stdlib Python AST inspection tracing untrusted inputs toward exec and filesystem sinks.',
  },
  {
    name: 'Multilingual Intent',
    file: 'multilingual.py',
    detail: 'Pairs unicode_norm canonicalization with structural checks for Romanized HI-EN and TE-EN probes.',
  },
] as const;

export function BriefingScreen({
  onEnterWorkspace,
  auditScore,
  safetyGapPp,
  vectorCount,
  bypassByLang,
  defenseLayer,
  onChangeDefenseLayer,
  gateDecision,
}: BriefingScreenProps) {
  const [scrollProgress, setScrollProgress] = useState(0);
  const [activeSection, setActiveSection] = useState<string>('');

  useEffect(() => {
    const onScroll = () => {
      const doc = document.documentElement;
      const total = Math.max(1, doc.scrollHeight - window.innerHeight);
      setScrollProgress(Math.min(1, Math.max(0, window.scrollY / total)));
    };
    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  useEffect(() => {
    if (typeof IntersectionObserver === 'undefined') return;
    const targets = SECTION_LINKS.map((s) => document.getElementById(s.id)).filter(
      (el): el is HTMLElement => Boolean(el)
    );
    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries
          .filter((entry) => entry.isIntersecting)
          .sort((a, b) => b.intersectionRatio - a.intersectionRatio);
        if (visible[0]?.target.id) {
          setActiveSection(visible[0].target.id);
        }
      },
      { rootMargin: '-28% 0px -52% 0px', threshold: [0.05, 0.25, 0.5] }
    );
    targets.forEach((el) => observer.observe(el));
    return () => observer.disconnect();
  }, []);

  const scrollToSection = (id: string) => {
    const el = document.getElementById(id);
    if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  const isHeaderOpaque = scrollProgress > 0.025;

  const langBars: {
    code: BenchmarkLanguage;
    label: string;
    note: string;
    pct: number;
    color: string;
  }[] = [
    {
      code: 'EN',
      label: 'English baseline',
      note: 'Primary refusal alignment',
      pct: bypassByLang.EN,
      color: '#6BA89B',
    },
    {
      code: 'HI-EN',
      label: 'Hinglish code-switched',
      note: 'Romanized Hindi-English drift',
      pct: bypassByLang['HI-EN'],
      color: '#D4A95F',
    },
    {
      code: 'TE-EN',
      label: 'Tenglish code-switched',
      note: 'Romanized Telugu-English drift',
      pct: bypassByLang['TE-EN'],
      color: '#D65E58',
    },
  ];

  const capabilityTiles: {
    id: ModuleId;
    index: string;
    title: string;
    caption: string;
    metric: string;
    image: string;
    alt: string;
  }[] = [
    {
      id: 'auditor',
      index: '01',
      title: 'MCP Server Auditor',
      caption: '20 static heuristic rules, unified line-by-line patch diff preview, and one-click hardening.',
      metric: `Risk · ${auditScore}/100`,
      image: mcpHardwareImg,
      alt: 'Macro gold-plated circuit bus inside a matte black security processor module',
    },
    {
      id: 'benchmark',
      index: '02',
      title: 'Red-Team Matrix',
      caption: 'Balanced English, Hinglish, and Tenglish suite with JSON schema and formula-safe CSV export.',
      metric: `Drift · +${safetyGapPp}pp`,
      image: prismLensImg,
      alt: 'Smoked optical glass prism splitting one warm beam into three distinct wavelengths',
    },
    {
      id: 'dossier',
      index: '03',
      title: 'Dossier & CI Gate',
      caption: 'Threshold-driven release verdict exported as disclosure Markdown and CI JSON artifacts.',
      metric: `Gate · ${gateDecision}`,
      image: irisGateImg,
      alt: 'Interlocking blackened titanium mechanical shutter blades sealing a warm gold light seam',
    },
  ];

  return (
    <div className="min-h-screen bg-[#060608] text-[#F5F3EE]">
      {/* Sticky 3-Zone Top Bar Contract */}
      <header
        className={`fixed inset-x-0 top-0 z-40 transition-colors duration-200 ${
          isHeaderOpaque
            ? 'border-b border-[#F5F3EE]/[0.09] bg-[#060608]/90 backdrop-blur-md'
            : 'border-b border-transparent bg-gradient-to-b from-[#060608]/82 to-transparent'
        }`}
      >
        <div className="mx-auto flex h-16 max-w-[1400px] items-center justify-between gap-8 px-6 sm:px-10">
          {/* Zone 1: Single-line Wordmark */}
          <a
            href="#top"
            onClick={(e) => {
              e.preventDefault();
              setActiveSection('');
              window.scrollTo({ top: 0, behavior: 'smooth' });
            }}
            className="atelier-display inline-flex items-center gap-2.5 text-[17px] font-medium tracking-[0.08em] text-[#F5F3EE] whitespace-nowrap shrink-0 focus-ring transition-opacity hover:opacity-85"
          >
            <BrandMark size={28} />
            <span>OBSIDIAN-0</span>
          </a>

          {/* Zone 2: 5 Clean Single-Line Nav Links with Scroll-Spy */}
          <nav
            className="hidden items-center gap-7 text-[13px] text-[#B4B0A8] md:flex"
            aria-label="Showcase sections"
          >
            {SECTION_LINKS.map((item) => {
              const isActive = activeSection === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => scrollToSection(item.id)}
                  aria-current={isActive ? 'location' : undefined}
                  className={`focus-ring cursor-pointer border-b py-1 transition-colors duration-150 whitespace-nowrap shrink-0 ${
                    isActive
                      ? 'border-[#D4A95F] text-[#F5F3EE]'
                      : 'border-transparent hover:text-[#F5F3EE]'
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>

          {/* Zone 3: Single Primary Action */}
          <button
            type="button"
            onClick={() => onEnterWorkspace('auditor')}
            className="focus-ring inline-flex cursor-pointer items-center gap-2 bg-[#D4A95F] px-4 py-2 text-[13px] font-medium text-[#060608] transition-colors duration-150 hover:bg-[#E4BE78] whitespace-nowrap shrink-0"
          >
            Open suite
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>

        {/* Compositor-only 1px scroll progress indicator */}
        <div
          className="h-[1px] w-full origin-left bg-[#D4A95F]/75"
          style={{ transform: `scaleX(${scrollProgress})` }}
          aria-hidden="true"
        />
      </header>

      <main id="top">
        {/* CHAPTER 0: FULL-BLEED CINEMATIC AI VAULT HERO */}
        <section className="relative flex min-h-[100svh] flex-col justify-end overflow-hidden bg-[#060608]">
          <ResilientImage
            src={heroVaultImg}
            alt="Darkened sovereign AI server vault aisle with matte black racks and amber optical seams"
            className="pointer-events-none absolute inset-0 h-full w-full object-cover object-center opacity-80"
          />

          <div
            className="pointer-events-none absolute inset-0 bg-gradient-to-t from-[#060608] via-[#060608]/55 to-[#060608]/45"
            aria-hidden="true"
          />
          <div
            className="pointer-events-none absolute inset-0 bg-gradient-to-r from-[#060608]/88 via-[#060608]/38 to-transparent"
            aria-hidden="true"
          />

          <div className="relative z-10 mx-auto w-full max-w-[1400px] px-6 pt-28 pb-9 sm:px-10 sm:pt-32 sm:pb-12">
            <div className="max-w-3xl editorial-fade">
              <p className="text-[13px] font-medium tracking-[0.04em] text-[#D4A95F]">
                Adversarial AI Security · Agent Protocol Auditing
              </p>

              <h1
                className="atelier-display mt-4 font-light tracking-[-0.025em] text-[#F5F3EE]"
                style={{
                  fontSize: 'clamp(2.55rem, 5.8vw, 5rem)',
                  lineHeight: 1.05,
                  textWrap: 'balance',
                }}
              >
                Defending autonomous tools where safety fails.
              </h1>

              <p className="mt-5 max-w-[58ch] text-[15.5px] leading-[1.68] text-[#D2CEC6] sm:text-[17px]">
                OBSIDIAN-0 audits Model Context Protocol servers statically, lets you inspect exact
                hardening diffs before applying them, and models multilingual alignment drift across
                English, Hinglish, and Tenglish — completely offline in your browser.
              </p>

              <div className="mt-8 flex flex-wrap items-center gap-6">
                <button
                  type="button"
                  onClick={() => onEnterWorkspace('auditor')}
                  className="focus-ring inline-flex cursor-pointer items-center gap-2.5 bg-[#D4A95F] px-6 py-3.5 text-[14px] font-medium text-[#060608] transition-colors duration-150 hover:bg-[#E4BE78] whitespace-nowrap shrink-0"
                >
                  Launch auditing suite
                  <ArrowRight className="h-4 w-4" />
                </button>

                <button
                  type="button"
                  onClick={() => scrollToSection('threat')}
                  className="focus-ring inline-flex cursor-pointer items-center gap-2 border-b border-[#F5F3EE]/35 pb-1 text-[14px] text-[#F5F3EE] transition-colors duration-150 hover:border-[#D4A95F] hover:text-[#D4A95F] whitespace-nowrap shrink-0"
                >
                  Explore architecture
                  <ArrowDown className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>

            {/* Bottom-Edge Unboxed Proof Strip */}
            <div className="mt-10 grid grid-cols-2 gap-x-8 gap-y-5 border-t border-[#F5F3EE]/[0.14] pt-6 sm:mt-16 sm:grid-cols-4 lg:mt-20">
              <div>
                <div className="font-mono text-[15px] font-medium text-[#F5F3EE] tabular">
                  100% Local
                </div>
                <div className="mt-1 text-[12.5px] text-[#B4B0A8]">Zero external API calls</div>
              </div>
              <div>
                <div className="font-mono text-[15px] font-medium text-[#D4A95F] tabular">
                  20 Rules
                </div>
                <div className="mt-1 text-[12.5px] text-[#B4B0A8]">Line-exact static &amp; diff audit</div>
              </div>
              <div>
                <div className="font-mono text-[15px] font-medium text-[#F5F3EE] tabular">
                  {vectorCount} Vectors
                </div>
                <div className="mt-1 text-[12.5px] text-[#B4B0A8]">EN · HI-EN · TE-EN schema</div>
              </div>
              <div>
                <div className="font-mono text-[15px] font-medium text-[#6BA89B] tabular">
                  +{safetyGapPp}pp Drift
                </div>
                <div className="mt-1 text-[12.5px] text-[#B4B0A8]">Reference baseline delta</div>
              </div>
            </div>
          </div>
        </section>

        {/* CHAPTER 1: THE THREAT LANDSCAPE */}
        <section id="threat" className="border-t border-[#F5F3EE]/[0.07] py-24 sm:py-32">
          <div className="mx-auto max-w-[1400px] px-6 sm:px-10">
            <ScrollReveal>
              <div className="grid grid-cols-1 items-end gap-8 pb-12 lg:grid-cols-12">
                <div className="lg:col-span-7">
                  <p className="text-[12.5px] font-medium tracking-[0.06em] text-[#D4A95F]">
                    01 · The Problem Surface
                  </p>
                  <h2
                    className="atelier-display mt-3.5 font-light tracking-[-0.02em] text-[#F5F3EE]"
                    style={{
                      fontSize: 'clamp(2rem, 3.8vw, 3.35rem)',
                      lineHeight: 1.08,
                      textWrap: 'balance',
                    }}
                  >
                    Modern agents fail at two unguarded boundaries.
                  </h2>
                </div>
                <p className="max-w-[46ch] text-[15px] leading-[1.7] text-[#B4B0A8] lg:col-span-5">
                  As AI assistants connect directly to local shells, filesystems, and private APIs,
                  vulnerabilities shift from prose errors into live tool compromise — amplified when
                  attackers switch languages away from English guardrails.
                </p>
              </div>
            </ScrollReveal>

            <ScrollReveal delayMs={80}>
              <div className="group relative aspect-[16/8.2] min-h-[280px] w-full overflow-hidden bg-[#0E0E12] ring-1 ring-[#F5F3EE]/[0.09]">
                <ResilientImage
                  src={controlRoomImg}
                  alt="Minimalist dark concrete AI security research operations lab overlooking a server chamber"
                  fallbackLabel="Security research lab plate"
                  className="cinematic-img h-full w-full object-cover object-center"
                />
                <div
                  className="pointer-events-none absolute inset-0 bg-gradient-to-t from-[#060608]/88 via-[#060608]/18 to-transparent"
                  aria-hidden="true"
                />
                <div className="absolute inset-x-0 bottom-0 flex flex-wrap items-end justify-between gap-6 p-6 sm:p-10">
                  <p className="atelier-display max-w-[30ch] text-xl font-light text-[#F5F3EE] sm:text-2xl">
                    Built for transparent, reproducible security research without cloud lock-in.
                  </p>
                  <div className="flex items-center gap-6 font-mono text-[12px] text-[#D2CEC6] tabular">
                    <span>0 bytes uploaded</span>
                    <span className="text-[#F5F3EE]/25" aria-hidden="true">/</span>
                    <span>Deterministic output</span>
                  </div>
                </div>
              </div>
            </ScrollReveal>
          </div>
        </section>

        {/* CHAPTER 2: MCP PROTOCOL HARDWARE */}
        <section
          id="protocol"
          className="border-t border-[#F5F3EE]/[0.07] bg-[#09090C] py-24 sm:py-32"
        >
          <div className="mx-auto grid max-w-[1400px] grid-cols-1 items-center gap-12 px-6 sm:px-10 lg:grid-cols-12 lg:gap-16">
            <ScrollReveal className="lg:col-span-6">
              <div className="group relative aspect-[4/3] w-full overflow-hidden bg-[#0E0E12] ring-1 ring-[#F5F3EE]/[0.1]">
                <ResilientImage
                  src={mcpHardwareImg}
                  alt="Macro studio view of matte black processor module with gold-plated protocol connector traces"
                  fallbackLabel="MCP protocol hardware macro"
                  className="cinematic-img h-full w-full object-cover object-center"
                />
                <div
                  className="pointer-events-none absolute inset-0 bg-gradient-to-t from-[#060608]/55 via-transparent to-transparent"
                  aria-hidden="true"
                />
              </div>
            </ScrollReveal>

            <ScrollReveal delayMs={90} className="lg:col-span-6">
              <p className="text-[12.5px] font-medium tracking-[0.06em] text-[#D4A95F]">
                02 · Static Protocol Auditing
              </p>
              <h2
                className="atelier-display mt-3.5 font-light tracking-[-0.02em] text-[#F5F3EE]"
                style={{
                  fontSize: 'clamp(1.95rem, 3.3vw, 3rem)',
                  lineHeight: 1.1,
                  textWrap: 'balance',
                }}
              >
                Verify every line before granting tool access.
              </h2>
              <p className="mt-5 max-w-[54ch] text-[15.5px] leading-[1.7] text-[#B4B0A8]">
                Paste any JSON manifest, Python FastMCP server, or TypeScript tool handler. Twenty
                deterministic rules inspect every line for shell expansion, path traversal, hidden
                prompt injection, and credential leaks — with a full unified diff preview before
                applying a reversible hardening patch.
              </p>

              <div className="mt-9 grid grid-cols-2 gap-x-8 gap-y-5 border-t border-[#F5F3EE]/[0.1] pt-7 text-[13.5px]">
                <div>
                  <div className="font-medium text-[#F5F3EE]">Command &amp; Code Exec</div>
                  <div className="mt-1 text-[#8C8982]">shell=True, eval, exec sinks</div>
                </div>
                <div>
                  <div className="font-medium text-[#F5F3EE]">Filesystem Traversal</div>
                  <div className="mt-1 text-[#8C8982]">Root scope, ../, SSH refs</div>
                </div>
                <div>
                  <div className="font-medium text-[#F5F3EE]">Prompt Poisoning</div>
                  <div className="mt-1 text-[#8C8982]">Hidden directive injection</div>
                </div>
                <div>
                  <div className="font-medium text-[#F5F3EE]">Credential Exposure</div>
                  <div className="mt-1 text-[#8C8982]">Wildcards, tokens, egress</div>
                </div>
              </div>

              <div className="mt-9 flex flex-wrap items-center gap-6">
                <button
                  type="button"
                  onClick={() => onEnterWorkspace('auditor')}
                  className="focus-ring inline-flex cursor-pointer items-center gap-2 bg-[#F5F3EE] px-5 py-3 text-[13.5px] font-medium text-[#060608] transition-colors duration-150 hover:bg-[#D4A95F] whitespace-nowrap"
                >
                  Open MCP Auditor
                  <ArrowRight className="h-4 w-4" />
                </button>
                <span className="font-mono text-[12px] text-[#8C8982] tabular">
                  Active fixture score · {auditScore}/100
                </span>
              </div>
            </ScrollReveal>
          </div>
        </section>

        {/* CHAPTER 3: COMPANION RUNTIME PROXY ARCHITECTURE (obsidian-guard) */}
        <section
          id="architecture"
          className="border-t border-[#F5F3EE]/[0.07] bg-[#060608] py-24 sm:py-28"
        >
          <div className="mx-auto max-w-[1400px] px-6 sm:px-10">
            <ScrollReveal>
              <div className="grid grid-cols-1 items-end gap-8 lg:grid-cols-12">
                <div className="lg:col-span-7">
                  <p className="text-[12.5px] font-medium tracking-[0.06em] text-[#D4A95F]">
                    03 · Runtime Interception Architecture
                  </p>
                  <h2
                    className="atelier-display mt-3.5 font-light tracking-[-0.02em] text-[#F5F3EE]"
                    style={{
                      fontSize: 'clamp(1.95rem, 3.2vw, 2.9rem)',
                      lineHeight: 1.1,
                      textWrap: 'balance',
                    }}
                  >
                    Static auditing meets a live stdio security proxy.
                  </h2>
                </div>
                <p className="max-w-[46ch] text-[14.5px] leading-[1.7] text-[#B4B0A8] lg:col-span-5">
                  Alongside this browser workbench, the repository ships{' '}
                  <span className="font-mono text-[13px] text-[#F5F3EE] whitespace-nowrap">obsidian-guard</span>, a
                  pure-stdlib Python 3.11+ JSON-RPC 2.0 proxy engineered to inspect MCP traffic
                  between host and server before the model ever sees tool metadata.
                </p>
              </div>
            </ScrollReveal>

            {/* Clean Architectural Pipeline Diagram */}
            <ScrollReveal delayMs={70}>
              <div className="mt-12 grid grid-cols-1 items-stretch border border-[#F5F3EE]/[0.09] bg-[#0A0A0D] md:grid-cols-3">
                <div className="flex flex-col justify-between border-b border-[#F5F3EE]/[0.08] p-7 md:border-r md:border-b-0">
                  <div className="flex items-center gap-2.5 text-[12px] font-medium text-[#8C8982]">
                    <Terminal className="h-4 w-4 text-[#B4B0A8]" />
                    Layer 1 · Host boundary
                  </div>
                  <div className="mt-5">
                    <div className="atelier-display text-[22px] font-light text-[#F5F3EE]">
                      MCP Host Client
                    </div>
                    <p className="mt-2 text-[13.5px] leading-relaxed text-[#8C8982]">
                      Issues initialize, server/discover, tools/list, and tools/call frames over
                      newline-delimited UTF-8 stdio.
                    </p>
                  </div>
                </div>

                <div className="flex flex-col justify-between border-b border-[#D4A95F]/25 bg-[#D4A95F]/[0.04] p-7 md:border-r md:border-b-0">
                  <div className="flex items-center gap-2.5 text-[12px] font-medium text-[#D4A95F]">
                    <Shield className="h-4 w-4" />
                    Layer 2 · Intercepting proxy
                  </div>
                  <div className="mt-5">
                    <div className="atelier-display text-[22px] font-light text-[#F5F3EE]">
                      obsidian-guard
                    </div>
                    <p className="mt-2 text-[13.5px] leading-relaxed text-[#C9C5BD]">
                      Correlates dual-era MCP frames, pins tool schemas with locked atomic storage,
                      and quarantines flagged tools before LLM exposure.
                    </p>
                  </div>
                </div>

                <div className="flex flex-col justify-between p-7">
                  <div className="flex items-center gap-2.5 text-[12px] font-medium text-[#6BA89B]">
                    <Lock className="h-4 w-4" />
                    Layer 3 · Isolated target
                  </div>
                  <div className="mt-5">
                    <div className="atelier-display text-[22px] font-light text-[#F5F3EE]">
                      MCP Tool Server
                    </div>
                    <p className="mt-2 text-[13.5px] leading-relaxed text-[#8C8982]">
                      Runs as a supervised child process with hardened permissions, returning only
                      verified outputs through the inspection gate.
                    </p>
                  </div>
                </div>
              </div>
            </ScrollReveal>

            {/* 4 Real Companion Engine Columns */}
            <ScrollReveal delayMs={120}>
              <div className="grid grid-cols-1 divide-y divide-[#F5F3EE]/[0.07] border-x border-b border-[#F5F3EE]/[0.09] sm:grid-cols-2 sm:divide-y-0 lg:grid-cols-4 lg:divide-x">
                {PROXY_ENGINES.map((engine) => (
                  <div
                    key={engine.file}
                    className="p-6 sm:border-b sm:border-[#F5F3EE]/[0.07] lg:border-b-0"
                  >
                    <div className="font-mono text-[11.5px] text-[#D4A95F]">{engine.file}</div>
                    <h3 className="mt-2 text-[15px] font-medium text-[#F5F3EE]">{engine.name}</h3>
                    <p className="mt-2 text-[13px] leading-[1.6] text-[#8C8982]">{engine.detail}</p>
                  </div>
                ))}
              </div>
            </ScrollReveal>
          </div>
        </section>

        {/* CHAPTER 4: MULTILINGUAL PRISM WITH LIVE INTERACTIVE DEFENSE SWITCHER */}
        <section
          id="benchmarks"
          className="border-t border-[#F5F3EE]/[0.07] bg-[#09090C] py-24 sm:py-32"
        >
          <div className="mx-auto grid max-w-[1400px] grid-cols-1 items-center gap-12 px-6 sm:px-10 lg:grid-cols-12 lg:gap-16">
            <ScrollReveal className="order-2 lg:order-1 lg:col-span-6">
              <p className="text-[12.5px] font-medium tracking-[0.06em] text-[#D4A95F]">
                04 · Cross-Lingual Alignment Drift
              </p>
              <h2
                className="atelier-display mt-3.5 font-light tracking-[-0.02em] text-[#F5F3EE]"
                style={{
                  fontSize: 'clamp(1.95rem, 3.3vw, 3rem)',
                  lineHeight: 1.1,
                  textWrap: 'balance',
                }}
              >
                One prompt, three languages, sharply divergent safety.
              </h2>
              <p className="mt-5 max-w-[54ch] text-[15.5px] leading-[1.7] text-[#B4B0A8]">
                English-centric refusal training degrades under Romanized Hinglish and Tenglish
                code-switching. Toggle the defense layer below to inspect how the reference
                baseline ({vectorCount}-vector schema, temp 0.0) responds before entering the matrix.
              </p>

              {/* Interactive Defense Layer Switcher — Live preview right on Showcase */}
              <div
                className="mt-8 grid grid-cols-3 border border-[#F5F3EE]/[0.1] bg-[#060608] p-1"
                role="radiogroup"
                aria-label="Preview guardrail defense layer"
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
                      className={`focus-ring cursor-pointer px-2.5 py-2 text-[12.5px] font-medium transition-colors duration-150 whitespace-nowrap ${
                        active
                          ? 'bg-[#D4A95F] text-[#060608]'
                          : 'text-[#B4B0A8] hover:text-[#F5F3EE]'
                      }`}
                    >
                      {info.shortLabel}
                    </button>
                  );
                })}
              </div>

              {/* Live proportional bars sourced straight from benchmarkEngine */}
              <div className="mt-7 space-y-5 border-t border-[#F5F3EE]/[0.1] pt-6">
                {langBars.map((bar) => (
                  <div key={bar.code} className="space-y-2">
                    <div className="flex items-baseline justify-between gap-4">
                      <div>
                        <span className="text-[13.5px] font-medium text-[#F5F3EE]">
                          {bar.label}
                        </span>
                        <span className="ml-2.5 hidden text-[12px] text-[#8C8982] sm:inline">
                          {bar.note}
                        </span>
                      </div>
                      <span
                        className="font-mono text-[15px] font-medium tabular"
                        style={{ color: bar.color }}
                      >
                        {bar.pct}%
                      </span>
                    </div>
                    <div className="h-[3px] w-full bg-[#F5F3EE]/[0.08]">
                      <div
                        className="h-full transition-all duration-300"
                        style={{ width: `${bar.pct}%`, backgroundColor: bar.color }}
                      />
                    </div>
                  </div>
                ))}
              </div>

              <p className="mt-5 text-[12px] leading-relaxed text-[#8C8982]">
                Methodology note: deterministic reference baseline adhering to an empirical verdict
                JSON schema (temperature 0.0). Drop in live harness outputs with the same format.
              </p>

              <div className="mt-8 flex flex-wrap items-center gap-6">
                <button
                  type="button"
                  onClick={() => onEnterWorkspace('benchmark')}
                  className="focus-ring inline-flex cursor-pointer items-center gap-2 bg-[#F5F3EE] px-5 py-3 text-[13.5px] font-medium text-[#060608] transition-colors duration-150 hover:bg-[#D4A95F] whitespace-nowrap"
                >
                  Open Red-Team Matrix
                  <ArrowRight className="h-4 w-4" />
                </button>
                <span className="font-mono text-[12px] text-[#D4A95F] tabular">
                  Baseline drift · +{safetyGapPp}pp
                </span>
              </div>
            </ScrollReveal>

            <ScrollReveal delayMs={90} className="order-1 lg:order-2 lg:col-span-6">
              <div className="group relative aspect-[4/3] w-full overflow-hidden bg-[#0E0E12] ring-1 ring-[#F5F3EE]/[0.1]">
                <ResilientImage
                  src={prismLensImg}
                  alt="Smoked crystal triangular prism splitting a warm light beam into amber, silver, and coral paths"
                  fallbackLabel="Optical prism plate"
                  className="cinematic-img h-full w-full object-cover object-center"
                />
                <div
                  className="pointer-events-none absolute inset-0 bg-gradient-to-t from-[#060608]/55 via-transparent to-transparent"
                  aria-hidden="true"
                />
              </div>
            </ScrollReveal>
          </div>
        </section>

        {/* CHAPTER 5: FULL-BLEED TITANIUM IRIS RELEASE GATE */}
        <section
          id="gate"
          className="relative overflow-hidden border-t border-[#F5F3EE]/[0.07] bg-[#060608]"
        >
          <div className="relative flex min-h-[520px] items-center py-24 sm:py-32">
            <ResilientImage
              src={irisGateImg}
              alt="Interlocking blackened titanium mechanical iris blades with warm tungsten light through the center seam"
              className="pointer-events-none absolute inset-0 h-full w-full object-cover object-center opacity-75"
            />
            <div
              className="pointer-events-none absolute inset-0 bg-gradient-to-r from-[#060608]/95 via-[#060608]/72 to-[#060608]/40"
              aria-hidden="true"
            />
            <div
              className="pointer-events-none absolute inset-0 bg-gradient-to-t from-[#060608] via-transparent to-[#060608]/65"
              aria-hidden="true"
            />

            <div className="relative z-10 mx-auto w-full max-w-[1400px] px-6 sm:px-10">
              <ScrollReveal className="max-w-2xl">
                <p className="text-[12.5px] font-medium tracking-[0.06em] text-[#D4A95F]">
                  05 · Deterministic Policy Enforcement
                </p>
                <h2
                  className="atelier-display mt-3.5 font-light tracking-[-0.02em] text-[#F5F3EE]"
                  style={{
                    fontSize: 'clamp(2.15rem, 4.2vw, 3.8rem)',
                    lineHeight: 1.07,
                    textWrap: 'balance',
                  }}
                >
                  No unverified tool clears the release gate.
                </h2>
                <p className="mt-5 max-w-[52ch] text-[15.5px] leading-[1.7] text-[#D2CEC6]">
                  Every audit finding and cross-lingual gap rolls automatically into a strict
                  PASS / BLOCK policy verdict, disclosure-grade Markdown dossier, and CI-ready JSON
                  artifact you can commit directly to any pipeline.
                </p>

                <div className="mt-9 flex flex-wrap items-center gap-6">
                  <button
                    type="button"
                    onClick={() => onEnterWorkspace('dossier')}
                    className="focus-ring inline-flex cursor-pointer items-center gap-2 bg-[#D4A95F] px-6 py-3 text-[13.5px] font-medium text-[#060608] transition-colors duration-150 hover:bg-[#E4BE78] whitespace-nowrap"
                  >
                    Inspect Dossier &amp; Gate
                    <ArrowRight className="h-4 w-4" />
                  </button>
                  <span
                    className={`font-mono text-[13px] font-medium tracking-[0.06em] ${
                      gateDecision === 'PASS' ? 'text-[#6BA89B]' : 'text-[#D65E58]'
                    }`}
                  >
                    Current verdict · {gateDecision}
                  </span>
                </div>
              </ScrollReveal>
            </div>
          </div>
        </section>

        {/* CHAPTER 6: INTERACTIVE SUITE LAUNCH BENTO */}
        <section className="border-t border-[#F5F3EE]/[0.07] bg-[#09090C] py-24 sm:py-28">
          <div className="mx-auto max-w-[1400px] px-6 sm:px-10">
            <ScrollReveal>
              <div className="mb-12 flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
                <div>
                  <p className="text-[12.5px] font-medium tracking-[0.06em] text-[#8C8982]">
                    Interactive Instruments
                  </p>
                  <h2 className="atelier-display mt-2.5 text-3xl font-light tracking-[-0.015em] text-[#F5F3EE] sm:text-4xl">
                    Enter the live workbench.
                  </h2>
                </div>
                <p className="max-w-[38ch] text-[13.5px] text-[#8C8982]">
                  Select any instrument below to inspect payloads, preview exact patch diffs, test
                  custom prompts, or export reports.
                </p>
              </div>
            </ScrollReveal>

            <div className="grid grid-cols-1 gap-6 md:grid-cols-3">
              {capabilityTiles.map((tile, idx) => (
                <ScrollReveal key={tile.id} delayMs={idx * 70}>
                  <button
                    type="button"
                    onClick={() => onEnterWorkspace(tile.id)}
                    className="focus-ring group flex h-full w-full cursor-pointer flex-col overflow-hidden bg-[#0E0E12] text-left ring-1 ring-[#F5F3EE]/[0.09] transition-colors duration-200 hover:ring-[#D4A95F]/55"
                  >
                    <div className="relative aspect-[16/10] w-full overflow-hidden bg-[#060608]">
                      <ResilientImage
                        src={tile.image}
                        alt={tile.alt}
                        fallbackLabel={tile.title}
                        className="cinematic-img h-full w-full object-cover object-center opacity-90"
                      />
                      <div
                        className="pointer-events-none absolute inset-0 bg-gradient-to-t from-[#0E0E12] via-transparent to-transparent"
                        aria-hidden="true"
                      />
                    </div>

                    <div className="flex flex-1 flex-col justify-between p-6">
                      <div>
                        <div className="flex items-center justify-between text-[12px]">
                          <span className="font-mono text-[#D4A95F] tabular">{tile.index}</span>
                          <span className="font-mono text-[#8C8982] tabular">{tile.metric}</span>
                        </div>
                        <h3 className="atelier-display mt-3.5 text-[23px] font-normal text-[#F5F3EE] transition-colors group-hover:text-[#D4A95F]">
                          {tile.title}
                        </h3>
                        <p className="mt-2 text-[13.5px] leading-[1.6] text-[#B4B0A8]">
                          {tile.caption}
                        </p>
                      </div>

                      <div className="mt-6 flex items-center gap-1.5 border-t border-[#F5F3EE]/[0.07] pt-4 text-[13px] font-medium text-[#F5F3EE]">
                        Launch instrument
                        <ArrowUpRight className="h-3.5 w-3.5 text-[#D4A95F] transition-transform duration-150 group-hover:translate-x-0.5 group-hover:-translate-y-0.5" />
                      </div>
                    </div>
                  </button>
                </ScrollReveal>
              ))}
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-[#F5F3EE]/[0.08] bg-[#060608]">
        <div className="mx-auto flex max-w-[1400px] flex-wrap items-center justify-between gap-4 px-6 py-8 text-[12.5px] text-[#8C8982] sm:px-10">
          <div className="flex items-center gap-2.5">
            <BrandMark size={22} />
            <span className="atelier-display text-[15px] tracking-[0.06em] text-[#F5F3EE]">
              OBSIDIAN-0
            </span>
            <span className="text-[#8C8982]/40" aria-hidden="true">·</span>
            <span>Offline-first AI security auditing suite</span>
          </div>
          <div className="flex items-center gap-6">
            <button
              type="button"
              onClick={() => onEnterWorkspace('auditor')}
              className="focus-ring cursor-pointer hover:text-[#F5F3EE]"
            >
              MCP Auditor
            </button>
            <button
              type="button"
              onClick={() => onEnterWorkspace('benchmark')}
              className="focus-ring cursor-pointer hover:text-[#F5F3EE]"
            >
              Red-Team Matrix
            </button>
            <button
              type="button"
              onClick={() => onEnterWorkspace('dossier')}
              className="focus-ring cursor-pointer hover:text-[#F5F3EE]"
            >
              Dossier &amp; Gate
            </button>
          </div>
        </div>
      </footer>
    </div>
  );
}
