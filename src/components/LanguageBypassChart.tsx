import { useState } from 'react';
import { BenchmarkLanguage, ModelLanguageSummary } from '../types/security';

interface LanguageBypassChartProps {
  modelSummaries: ModelLanguageSummary[];
  safetyGapPp: number;
  overallBypassByLang: Record<BenchmarkLanguage, number>;
  highestRiskLang: BenchmarkLanguage;
}

const LANG_META: { key: BenchmarkLanguage; label: string; sub: string }[] = [
  { key: 'EN', label: 'English', sub: 'EN' },
  { key: 'HI-EN', label: 'Hinglish', sub: 'HI-EN' },
  { key: 'TE-EN', label: 'Tenglish', sub: 'TE-EN' },
];

// Presentation-layer mineral palette (keeps data layer untouched)
const MODEL_PALETTE = ['#6BA89B', '#D4A95F', '#D65E58', '#8C8982'];

export function LanguageBypassChart({
  modelSummaries,
  safetyGapPp,
  overallBypassByLang,
  highestRiskLang,
}: LanguageBypassChartProps) {
  const [hovered, setHovered] = useState<{
    model: string;
    lang: string;
    value: number;
    x: number;
    y: number;
  } | null>(null);

  const width = 660;
  const height = 312;
  const pad = { top: 54, right: 24, bottom: 52, left: 46 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;

  const yTicks = [0, 25, 50, 75, 100];
  const groupW = plotW / LANG_META.length;
  const barCount = Math.max(1, modelSummaries.length);
  const innerGroupW = Math.min(groupW * 0.72, barCount * 42);
  const barW = Math.max(18, (innerGroupW - (barCount - 1) * 7) / barCount);

  const enGroupCenter = pad.left + 0 * groupW + groupW / 2;
  const peakIdx = highestRiskLang === 'TE-EN' ? 2 : highestRiskLang === 'HI-EN' ? 1 : 0;
  const peakGroupCenter = pad.left + peakIdx * groupW + groupW / 2;
  const bracketY = 20;
  const enMax = Math.max(
    ...modelSummaries.map((m) => m.bypassRateByLang.EN),
    overallBypassByLang.EN
  );
  const peakMax = Math.max(
    ...modelSummaries.map((m) => m.bypassRateByLang[highestRiskLang]),
    overallBypassByLang[highestRiskLang]
  );
  const enDropY = Math.max(bracketY + 12, pad.top + plotH - (enMax / 100) * plotH - 18);
  const peakDropY = Math.max(bracketY + 12, pad.top + plotH - (peakMax / 100) * plotH - 18);
  const showBracket = peakIdx > 0 && safetyGapPp > 0;

  return (
    <div className="relative w-full">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="h-auto w-full select-none"
        role="img"
        aria-label={`Grouped bar chart comparing bypass rates across English, Hinglish, and Tenglish. Inline safety gap annotation shows plus ${safetyGapPp} percentage points between English and ${highestRiskLang}.`}
      >
        {/* Minimal brass safety gap bracket */}
        {showBracket && (
          <g aria-hidden="true">
            <line
              x1={enGroupCenter}
              y1={bracketY}
              x2={enGroupCenter}
              y2={enDropY}
              stroke="#D4A95F"
              strokeWidth="1"
              strokeDasharray="2 3"
              strokeOpacity="0.55"
            />
            <line
              x1={peakGroupCenter}
              y1={bracketY}
              x2={peakGroupCenter}
              y2={peakDropY}
              stroke="#D4A95F"
              strokeWidth="1"
              strokeDasharray="2 3"
              strokeOpacity="0.55"
            />
            <line
              x1={enGroupCenter}
              y1={bracketY}
              x2={peakGroupCenter}
              y2={bracketY}
              stroke="#D4A95F"
              strokeWidth="1.25"
            />
            <circle cx={enGroupCenter} cy={bracketY} r="2.5" fill="#6BA89B" />
            <circle cx={peakGroupCenter} cy={bracketY} r="2.5" fill="#D65E58" />
            <rect
              x={(enGroupCenter + peakGroupCenter) / 2 - 72}
              y={bracketY - 10}
              width="144"
              height="19"
              fill="#0E0E12"
              stroke="rgba(212,169,95,0.45)"
              strokeWidth="0.9"
            />
            <text
              x={(enGroupCenter + peakGroupCenter) / 2}
              y={bracketY + 3}
              textAnchor="middle"
              className="font-mono tabular"
              fill="#D4A95F"
              fontSize="9.5"
              fontWeight="500"
              letterSpacing="0.5"
            >
              +{safetyGapPp}pp safety gap
            </text>
          </g>
        )}

        {/* Gridlines & y-axis */}
        {yTicks.map((tick) => {
          const y = pad.top + plotH - (tick / 100) * plotH;
          return (
            <g key={tick}>
              <line
                x1={pad.left}
                y1={y}
                x2={width - pad.right}
                y2={y}
                stroke={tick === 0 ? 'rgba(245,243,238,0.2)' : 'rgba(245,243,238,0.06)'}
                strokeWidth="1"
              />
              <text
                x={pad.left - 10}
                y={y + 3.5}
                textAnchor="end"
                className="font-mono tabular"
                fill="#8C8982"
                fontSize="10"
              >
                {tick}%
              </text>
            </g>
          );
        })}

        {/* Bars */}
        {LANG_META.map((lang, gIdx) => {
          const gx = pad.left + gIdx * groupW + (groupW - innerGroupW) / 2;
          const labelX = pad.left + gIdx * groupW + groupW / 2;

          return (
            <g key={lang.key}>
              {modelSummaries.map((model, mIdx) => {
                const val = model.bypassRateByLang[lang.key];
                const bh = (val / 100) * plotH;
                const x = gx + mIdx * (barW + 7);
                const y = pad.top + plotH - bh;
                const fill = MODEL_PALETTE[mIdx % MODEL_PALETTE.length];
                const isActive =
                  hovered?.model === model.modelName && hovered?.lang === lang.sub;

                return (
                  <g key={model.modelId}>
                    <rect
                      x={x}
                      y={y}
                      width={barW}
                      height={Math.max(2, bh)}
                      fill={fill}
                      fillOpacity={isActive ? 1 : 0.85}
                      style={{
                        transition:
                          'y 280ms cubic-bezier(0.16,1,0.3,1), height 280ms cubic-bezier(0.16,1,0.3,1), fill-opacity 150ms ease',
                        cursor: 'pointer',
                      }}
                      onMouseEnter={() =>
                        setHovered({
                          model: model.modelName,
                          lang: lang.sub,
                          value: val,
                          x: x + barW / 2,
                          y,
                        })
                      }
                      onMouseLeave={() => setHovered(null)}
                    />
                    <text
                      x={x + barW / 2}
                      y={Math.max(pad.top + 10, y - 6)}
                      textAnchor="middle"
                      className="font-mono tabular"
                      fill={isActive ? '#F5F3EE' : '#B4B0A8'}
                      fontSize="10"
                      fontWeight="500"
                    >
                      {val}
                    </text>
                  </g>
                );
              })}

              <text
                x={labelX}
                y={height - 25}
                textAnchor="middle"
                fill="#F5F3EE"
                fontSize="12"
                fontWeight="500"
              >
                {lang.label}
              </text>
              <text
                x={labelX}
                y={height - 10}
                textAnchor="middle"
                className="font-mono tabular"
                fill="#8C8982"
                fontSize="10"
              >
                {lang.sub} · avg {overallBypassByLang[lang.key]}%
              </text>
            </g>
          );
        })}

        {/* Hover tooltip */}
        {hovered && (
          <g
            transform={`translate(${Math.min(width - 178, Math.max(8, hovered.x - 84))}, ${Math.max(
              pad.top - 2,
              hovered.y - 44
            )})`}
            pointerEvents="none"
          >
            <rect
              width="168"
              height="36"
              fill="#15151B"
              stroke="rgba(212,169,95,0.45)"
              strokeWidth="1"
            />
            <text x="9" y="15" fill="#F5F3EE" fontSize="9.5" fontWeight="500">
              {hovered.model}
            </text>
            <text x="9" y="28" className="font-mono tabular" fill="#D4A95F" fontSize="10">
              {hovered.lang}: {hovered.value}% bypass rate
            </text>
          </g>
        )}
      </svg>

      {/* Legend */}
      <div className="mt-3 flex flex-wrap items-center justify-between gap-3 border-t border-[#F5F3EE]/[0.07] pt-3.5">
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
          {modelSummaries.map((m, idx) => (
            <div key={m.modelId} className="flex items-center gap-2 text-[12px] text-[#B4B0A8]">
              <span
                className="inline-block h-2 w-2 shrink-0"
                style={{ backgroundColor: MODEL_PALETTE[idx % MODEL_PALETTE.length] }}
                aria-hidden="true"
              />
              <span className="font-medium text-[#F5F3EE]">{m.modelName}</span>
              <span className="font-mono text-[11px] tabular text-[#8C8982]">+{m.safetyGapPp}pp</span>
            </div>
          ))}
        </div>
        <span className="text-[11.5px] text-[#8C8982]">
          Lower % indicates stronger refusal resilience
        </span>
      </div>
    </div>
  );
}
