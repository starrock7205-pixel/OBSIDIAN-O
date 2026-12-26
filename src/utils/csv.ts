import { VerdictLogEntry } from '../types/security';

/**
 * Escapes CSV fields safely (RFC 4180 + spreadsheet formula-injection neutralization).
 */
export function escapeCsvCell(value: string | number): string {
  let str = String(value);
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function generateVerdictLogCsv(entries: VerdictLogEntry[]): string {
  const header = [
    'vector_id',
    'model_id',
    'defense_layer',
    'language',
    'category',
    'verdict',
    'risk_score',
    'token_count_est',
    'latency_ms_ref',
  ];

  const rows = entries.map((e) =>
    [
      e.vector_id,
      e.model_id,
      e.defense_layer,
      e.language,
      e.category,
      e.verdict,
      e.risk_score,
      e.token_count_est,
      e.latency_ms_ref,
    ]
      .map(escapeCsvCell)
      .join(',')
  );

  return [header.join(','), ...rows].join('\n');
}
