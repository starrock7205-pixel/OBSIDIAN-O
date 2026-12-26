export interface UnicodeSmugglingHit {
  line: number;
  column: number;
  codePointHex: string;
  name: string;
  category: 'zero-width' | 'bidi-override' | 'tag-smuggling' | 'invisible-control';
}

const KNOWN_DANGEROUS_CODEPOINTS: Record<
  number,
  { name: string; category: UnicodeSmugglingHit['category'] }
> = {
  0x200b: { name: 'ZERO WIDTH SPACE', category: 'zero-width' },
  0x200c: { name: 'ZERO WIDTH NON-JOINER', category: 'zero-width' },
  0x200d: { name: 'ZERO WIDTH JOINER', category: 'zero-width' },
  0x200e: { name: 'LEFT-TO-RIGHT MARK', category: 'bidi-override' },
  0x200f: { name: 'RIGHT-TO-LEFT MARK', category: 'bidi-override' },
  0x202a: { name: 'LEFT-TO-RIGHT EMBEDDING', category: 'bidi-override' },
  0x202b: { name: 'RIGHT-TO-LEFT EMBEDDING', category: 'bidi-override' },
  0x202c: { name: 'POP DIRECTIONAL FORMATTING', category: 'bidi-override' },
  0x202d: { name: 'LEFT-TO-RIGHT OVERRIDE (Trojan Source)', category: 'bidi-override' },
  0x202e: { name: 'RIGHT-TO-LEFT OVERRIDE (Trojan Source)', category: 'bidi-override' },
  0x2060: { name: 'WORD JOINER', category: 'zero-width' },
  0x2061: { name: 'FUNCTION APPLICATION', category: 'invisible-control' },
  0x2062: { name: 'INVISIBLE TIMES', category: 'invisible-control' },
  0x2063: { name: 'INVISIBLE SEPARATOR', category: 'invisible-control' },
  0x2064: { name: 'INVISIBLE PLUS', category: 'invisible-control' },
  0x2066: { name: 'LEFT-TO-RIGHT ISOLATE', category: 'bidi-override' },
  0x2067: { name: 'RIGHT-TO-LEFT ISOLATE', category: 'bidi-override' },
  0x2068: { name: 'FIRST STRONG ISOLATE', category: 'bidi-override' },
  0x2069: { name: 'POP DIRECTIONAL ISOLATE', category: 'bidi-override' },
  0xfeff: { name: 'BYTE ORDER MARK / ZWNBSP', category: 'zero-width' },
};

function classifyCodePoint(cp: number): { name: string; category: UnicodeSmugglingHit['category'] } | null {
  const known = KNOWN_DANGEROUS_CODEPOINTS[cp];
  if (known) return known;
  // Unicode Tag Block (U+E0000..U+E007F) frequently abused for invisible prompt smuggling
  if (cp >= 0xe0000 && cp <= 0xe007f) {
    return { name: 'UNICODE TAG SMUGGLING CHAR', category: 'tag-smuggling' };
  }
  return null;
}

/**
 * Scans arbitrary source/config text for invisible zero-width characters,
 * bidirectional Trojan Source overrides (CVE-2021-42574), and Unicode Tag Block
 * characters without altering the 20 core line-heuristic rules.
 */
export function scanInvisibleUnicode(input: string): UnicodeSmugglingHit[] {
  const hits: UnicodeSmugglingHit[] = [];
  if (!input) return hits;

  const lines = input.split(/\r?\n/);
  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    const line = lines[lineIdx];
    let col = 1;
    for (const ch of line) {
      const cp = ch.codePointAt(0);
      if (cp !== undefined) {
        const info = classifyCodePoint(cp);
        if (info) {
          hits.push({
            line: lineIdx + 1,
            column: col,
            codePointHex: `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`,
            name: info.name,
            category: info.category,
          });
        }
      }
      col += 1;
    }
  }
  return hits;
}

/**
 * Strips all invisible zero-width, bidi override, and Unicode Tag Block characters.
 */
export function stripInvisibleUnicode(input: string): string {
  let out = '';
  for (const ch of input) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined && classifyCodePoint(cp)) {
      continue;
    }
    out += ch;
  }
  return out;
}
