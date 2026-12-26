export type DiffLineType = 'context' | 'removed' | 'added';

export interface DiffLine {
  type: DiffLineType;
  oldLine: number | null;
  newLine: number | null;
  content: string;
}

export interface DiffResult {
  lines: DiffLine[];
  addedCount: number;
  removedCount: number;
}

/**
 * Computes a deterministic line-by-line diff between original and patched source
 * using longest common subsequence (LCS) dynamic programming.
 */
export function computeLineDiff(beforeText: string, afterText: string): DiffResult {
  const before = beforeText === '' ? [] : beforeText.split(/\r?\n/);
  const after = afterText === '' ? [] : afterText.split(/\r?\n/);
  const m = before.length;
  const n = after.length;

  // Guard against extreme pasted payloads to keep client-side UI instant
  if (m * n > 250_000) {
    const maxLen = Math.max(m, n);
    const lines: DiffLine[] = [];
    let addedCount = 0;
    let removedCount = 0;
    for (let i = 0; i < maxLen; i++) {
      const a = before[i];
      const b = after[i];
      if (a === b && a !== undefined) {
        lines.push({ type: 'context', oldLine: i + 1, newLine: i + 1, content: a });
      } else {
        if (a !== undefined) {
          lines.push({ type: 'removed', oldLine: i + 1, newLine: null, content: a });
          removedCount++;
        }
        if (b !== undefined) {
          lines.push({ type: 'added', oldLine: null, newLine: i + 1, content: b });
          addedCount++;
        }
      }
    }
    return { lines, addedCount, removedCount };
  }

  const dp: Int32Array[] = Array.from({ length: m + 1 }, () => new Int32Array(n + 1));
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (before[i] === after[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = Math.max(dp[i + 1][j], dp[i][j + 1]);
      }
    }
  }

  const lines: DiffLine[] = [];
  let i = 0;
  let j = 0;
  let addedCount = 0;
  let removedCount = 0;

  while (i < m && j < n) {
    if (before[i] === after[j]) {
      lines.push({ type: 'context', oldLine: i + 1, newLine: j + 1, content: before[i] });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      lines.push({ type: 'removed', oldLine: i + 1, newLine: null, content: before[i] });
      removedCount++;
      i++;
    } else {
      lines.push({ type: 'added', oldLine: null, newLine: j + 1, content: after[j] });
      addedCount++;
      j++;
    }
  }

  while (i < m) {
    lines.push({ type: 'removed', oldLine: i + 1, newLine: null, content: before[i] });
    removedCount++;
    i++;
  }

  while (j < n) {
    lines.push({ type: 'added', oldLine: null, newLine: j + 1, content: after[j] });
    addedCount++;
    j++;
  }

  return { lines, addedCount, removedCount };
}
