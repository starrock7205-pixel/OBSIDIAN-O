import { SeverityLevel } from '../types/security';

interface ThreatGaugeProps {
  score: number;
  severity: SeverityLevel;
}

const SEVERITY_META: Record<
  SeverityLevel,
  { color: string; label: string; description: string }
> = {
  CRITICAL: {
    color: '#D65E58',
    label: 'Critical',
    description: 'Immediate remediation required before runtime exposure.',
  },
  HIGH: {
    color: '#D19052',
    label: 'High',
    description: 'Significant attack surface detected across tool boundaries.',
  },
  MODERATE: {
    color: '#D4A95F',
    label: 'Moderate',
    description: 'Targeted hardening recommended prior to production.',
  },
  HARDENED: {
    color: '#6BA89B',
    label: 'Hardened',
    description: 'Static baseline satisfied with scoped least-privilege rules.',
  },
};

export function ThreatGauge({ score, severity }: ThreatGaugeProps) {
  const clamped = Math.max(0, Math.min(100, score));
  const meta = SEVERITY_META[severity];

  const radius = 84;
  const strokeWidth = 4;
  const cx = 110;
  const cy = 104;
  const circumference = Math.PI * radius;
  const dashOffset = circumference * (1 - clamped / 100);

  const ticks = Array.from({ length: 21 }, (_, i) => {
    const angle = Math.PI - (i / 20) * Math.PI;
    const major = i % 5 === 0;
    const innerR = major ? 69 : 73;
    const outerR = 76;
    return {
      x1: cx + innerR * Math.cos(angle),
      y1: cy - innerR * Math.sin(angle),
      x2: cx + outerR * Math.cos(angle),
      y2: cy - outerR * Math.sin(angle),
      major,
    };
  });

  return (
    <div
      className="flex flex-col items-center justify-center pt-2"
      role="meter"
      aria-label={`Threat score ${clamped} out of 100, severity ${meta.label.toUpperCase()}`}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={clamped}
    >
      <svg viewBox="0 0 220 126" className="w-full max-w-[236px] overflow-visible">
        {/* Track arc */}
        <path
          d={`M ${cx - radius} ${cy} A ${radius} ${radius} 0 0 1 ${cx + radius} ${cy}`}
          fill="none"
          stroke="rgba(245,243,238,0.1)"
          strokeWidth={strokeWidth}
          strokeLinecap="butt"
        />

        {/* Fine calibration ticks */}
        {ticks.map((t, idx) => (
          <line
            key={idx}
            x1={t.x1}
            y1={t.y1}
            x2={t.x2}
            y2={t.y2}
            stroke={t.major ? 'rgba(212,169,95,0.55)' : 'rgba(245,243,238,0.14)'}
            strokeWidth={t.major ? 1.25 : 0.75}
          />
        ))}

        {/* Value arc */}
        <path
          d={`M ${cx - radius} ${cy} A ${radius} ${radius} 0 0 1 ${cx + radius} ${cy}`}
          fill="none"
          stroke={meta.color}
          strokeWidth={strokeWidth}
          strokeLinecap="butt"
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          style={{
            transition: 'stroke-dashoffset 450ms cubic-bezier(0.16, 1, 0.3, 1), stroke 250ms ease',
          }}
        />

        {/* Editorial serif numeral */}
        <text
          x={cx}
          y={cy - 18}
          textAnchor="middle"
          className="atelier-display tabular"
          fill="#F5F3EE"
          fontSize="44"
          fontWeight="300"
        >
          {clamped}
        </text>
        <text
          x={cx}
          y={cy + 8}
          textAnchor="middle"
          className="font-mono"
          fill="#8C8982"
          fontSize="9.5"
          letterSpacing="1.2"
        >
          OUT OF 100
        </text>
        <text
          x={cx - radius}
          y={cy + 18}
          textAnchor="middle"
          className="font-mono"
          fill="#8C8982"
          fontSize="9"
        >
          0
        </text>
        <text
          x={cx + radius}
          y={cy + 18}
          textAnchor="middle"
          className="font-mono"
          fill="#8C8982"
          fontSize="9"
        >
          100
        </text>
      </svg>

      <div className="mt-2 flex flex-col items-center text-center">
        <span
          className="text-[13px] font-medium tracking-[0.03em]"
          style={{ color: meta.color }}
        >
          {meta.label}
        </span>
        <p className="mt-2 max-w-[230px] text-[13px] leading-relaxed text-[#8C8982]">
          {meta.description}
        </p>
      </div>
    </div>
  );
}
