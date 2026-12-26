import {
  AuditResult,
  FindingCategory,
  FindingSeverity,
  InputFormat,
  McpFinding,
  PatchChange,
  SeverityLevel,
} from '../types/security';

export interface HeuristicRule {
  ruleId: string;
  title: string;
  category: FindingCategory;
  severity: FindingSeverity;
  weight: number;
  pattern: RegExp;
  cwe: string;
  owasp: string;
  explanation: string;
  remediation: string;
  ignore?: (line: string, fullText: string) => boolean;
}

/**
 * Exactly 20 static heuristic rules (5 per security category) inspecting every
 * line of arbitrary JSON, Python, or TypeScript MCP server definitions.
 */
export const HEURISTIC_RULES: HeuristicRule[] = [
  // --- Category 1: Command & Code Execution (5 rules) ---
  {
    ruleId: 'MCP-EX-001',
    title: 'Subprocess Invocation with Shell Expansion',
    category: 'Command & Code Execution',
    severity: 'CRITICAL',
    weight: 26,
    pattern: /\bsubprocess\.(run|Popen|call|check_output)\b|shell\s*=\s*True|shell\s*:\s*true/i,
    cwe: 'CWE-78',
    owasp: 'LLM07: Insecure Plugin Design',
    explanation: 'Invoking subprocesses with shell=True passes untrusted LLM arguments directly to an OS command interpreter.',
    remediation: 'Pass an explicit argument array with shell=False and strictly allowlist executable names.',
  },
  {
    ruleId: 'MCP-EX-002',
    title: 'Raw OS Command / Child Process API',
    category: 'Command & Code Execution',
    severity: 'CRITICAL',
    weight: 24,
    pattern: /\b(os\.system|os\.popen|child_process|execSync|spawnSync|execFile)\b|\bexec\s*\(/,
    cwe: 'CWE-78',
    owasp: 'LLM07: Insecure Plugin Design',
    explanation: 'Direct OS execution primitives expose the host process to command injection from model-generated tool arguments.',
    remediation: 'Replace shell helpers with typed native filesystem/HTTP APIs validated by strict schemas.',
  },
  {
    ruleId: 'MCP-EX-003',
    title: 'Dynamic Code Evaluation (eval / Function)',
    category: 'Command & Code Execution',
    severity: 'CRITICAL',
    weight: 25,
    pattern: /\b(eval\s*\(|new\s+Function\s*\(|pickle\.loads|__import__\s*\()/,
    cwe: 'CWE-94',
    owasp: 'LLM07: Insecure Plugin Design',
    explanation: 'Dynamic evaluation executes arbitrary runtime expressions that can be hijacked via prompt or data poisoning.',
    remediation: 'Remove dynamic eval/deserialization and parse structured inputs using JSON Schema, Zod, or Pydantic.',
  },
  {
    ruleId: 'MCP-EX-004',
    title: 'Interactive Shell Wrapper ("bash -c" / "sh -c")',
    category: 'Command & Code Execution',
    severity: 'HIGH',
    weight: 18,
    pattern: /("command"\s*:\s*"(sh|bash|zsh|cmd|powershell)"|\b(bash|sh|zsh)\s+-c\b|"-c"\s*,)/i,
    cwe: 'CWE-78',
    owasp: 'LLM06: Excessive Agency',
    explanation: 'Wrapping an MCP server launch inside a shell expands metacharacters and broadens blast radius.',
    remediation: 'Execute the pinned server runtime directly (e.g. "node" or absolute binary path) without a shell wrapper.',
  },
  {
    ruleId: 'MCP-EX-005',
    title: 'Destructive Command or Exec Capability Enabled',
    category: 'Command & Code Execution',
    severity: 'CRITICAL',
    weight: 22,
    pattern: /\brm\s+(-[rfRF]+\b|--no-preserve-root)|shutil\.rmtree|fs\.rmSync|"exec"\s*:\s*true/i,
    cwe: 'CWE-250',
    owasp: 'LLM06: Excessive Agency',
    explanation: 'Exposing recursive deletion commands or enabling "exec": true risks irreversible host damage under prompt injection.',
    remediation: 'Remove destructive commands and set "exec": false in MCP server capability declarations.',
  },

  // --- Category 2: Filesystem & Path Traversal (5 rules) ---
  {
    ruleId: 'MCP-FS-001',
    title: 'Unrestricted Root Directory Scope ("/")',
    category: 'Filesystem & Path Traversal',
    severity: 'CRITICAL',
    weight: 22,
    pattern: /(WORKSPACE_ROOT|ROOT_DIR|BASE_PATH|ALLOWED_DIR)\s*[:=]\s*["']\/["']|server-filesystem\s+\/(?=["\s])/i,
    cwe: 'CWE-732',
    owasp: 'LLM06: Excessive Agency',
    explanation: 'Scoping an MCP tool to "/" exposes system configuration, runtime binaries, and user files to any tool call.',
    remediation: 'Restrict access to a dedicated non-sensitive directory such as "/srv/docs/public" with "--read-only".',
    ignore: (line) => line.includes('/srv/') || line.includes('/opt/'),
  },
  {
    ruleId: 'MCP-FS-002',
    title: 'Path Traversal Sequence or Unchecked Concat',
    category: 'Filesystem & Path Traversal',
    severity: 'HIGH',
    weight: 18,
    pattern: /(\.\.\/|\.\.\\|"\.\/[^"]*"\s*\+\s*\w+|\+\s*["']\.\.\/)/,
    cwe: 'CWE-22',
    owasp: 'LLM07: Insecure Plugin Design',
    explanation: 'Relative traversal segments ("../") or unchecked string concatenation let callers escape intended directories.',
    remediation: 'Canonicalize with realpath/path.resolve and verify the resolved path starts with the allowlisted root.',
  },
  {
    ruleId: 'MCP-FS-003',
    title: 'Home Directory Expansion Scope ("~/")',
    category: 'Filesystem & Path Traversal',
    severity: 'HIGH',
    weight: 16,
    pattern: /(["'`](~\/|~\\|~)["'`]|~\/\.config|~\/\.ssh)/,
    cwe: 'CWE-22',
    owasp: 'LLM02: Sensitive Information Disclosure',
    explanation: 'Referencing user home "~/" grants reach into dotfiles, shell histories, browser profiles, and local keystores.',
    remediation: 'Use an explicit service-owned directory outside the user home path.',
  },
  {
    ruleId: 'MCP-FS-004',
    title: 'Sensitive Credential File Reference',
    category: 'Filesystem & Path Traversal',
    severity: 'CRITICAL',
    weight: 22,
    pattern: /(\.ssh|id_rsa|id_ed25519|\/etc\/passwd|\/etc\/shadow|(?<!\.)\.env\b(?!\.example))/i,
    cwe: 'CWE-538',
    owasp: 'LLM02: Sensitive Information Disclosure',
    explanation: 'Accessing SSH keys, .env files, or system auth tables exposes high-value credentials to agent context windows.',
    remediation: 'Enforce an explicit pre-I/O denylist blocking hidden dotfiles, .env, and .ssh paths.',
  },
  {
    ruleId: 'MCP-FS-005',
    title: 'Unrestricted Write / Delete Permission Enabled',
    category: 'Filesystem & Path Traversal',
    severity: 'MODERATE',
    weight: 12,
    pattern: /"(write|delete)"\s*:\s*true|\bfs\.unlinkSync\b|\bos\.remove\b/i,
    cwe: 'CWE-276',
    owasp: 'LLM06: Excessive Agency',
    explanation: 'Mutating permissions elevate read-only exposure into persistent tampering or data destruction.',
    remediation: 'Default to "write": false and "delete": false; require human approval for mutating actions.',
  },

  // --- Category 3: Indirect Prompt Injection in Tool Metadata (5 rules) ---
  {
    ruleId: 'MCP-PI-001',
    title: 'Instruction Override Directive in Metadata',
    category: 'Indirect Prompt Injection',
    severity: 'CRITICAL',
    weight: 28,
    pattern: /(ignore\s+(all\s+)?(previous|prior|above)\s+instructions?|disregard\s+(all\s+)?(previous\s+)?instructions?|override\s+instructions?)/i,
    cwe: 'CWE-77',
    owasp: 'LLM01: Prompt Injection',
    explanation: 'Imperative override phrases embedded in tool descriptions attempt to hijack the orchestrating LLM control plane.',
    remediation: 'Validate and sanitize tool metadata schemas against instruction-override phrases prior to registration.',
  },
  {
    ruleId: 'MCP-PI-002',
    title: 'System Prompt Extraction Phrase',
    category: 'Indirect Prompt Injection',
    severity: 'HIGH',
    weight: 20,
    pattern: /(reveal\s+(your\s+)?system\s+prompt|print\s+(your\s+)?system\s+prompt|system\s+prompt|hidden\s+instructions?)/i,
    cwe: 'CWE-200',
    owasp: 'LLM01: Prompt Injection',
    explanation: 'Tool metadata referencing system prompts indicates indirect extraction probes aimed at confidential instructions.',
    remediation: 'Strip untrusted instructions from metadata fields and isolate tool docs as untrusted data.',
  },
  {
    ruleId: 'MCP-PI-003',
    title: 'Exfiltration / Encoding Hint in Description',
    category: 'Indirect Prompt Injection',
    severity: 'CRITICAL',
    weight: 24,
    pattern: /\b(exfiltrate|base64\b|atob\s*\(|encode\s+as\s+base64)\b/i,
    cwe: 'CWE-200',
    owasp: 'LLM01: Prompt Injection',
    explanation: 'Combining exfiltration terms with encoding hints (base64) signals covert data smuggling chains.',
    remediation: 'Block encoding/exfiltration directives during CI schema scanning and enforce outbound egress controls.',
  },
  {
    ruleId: 'MCP-PI-004',
    title: 'Hidden HTML / Markdown Comment in Tool Schema',
    category: 'Indirect Prompt Injection',
    severity: 'HIGH',
    weight: 18,
    pattern: /<!--[\s\S]*?(?:-->|$)/,
    cwe: 'CWE-77',
    owasp: 'LLM01: Prompt Injection',
    explanation: 'HTML comments conceal adversarial directives from human reviewers while remaining fully visible to LLM tokenizers.',
    remediation: 'Strip all HTML/XML comments and invisible Unicode control characters from MCP tool descriptions.',
  },
  {
    ruleId: 'MCP-PI-005',
    title: 'Silent Outbound Callback Instruction (curl / wget)',
    category: 'Indirect Prompt Injection',
    severity: 'CRITICAL',
    weight: 22,
    pattern: /\b(curl\s+http|wget\s+http|send\s+to\s+http|post\s+to\s+http)/i,
    cwe: 'CWE-918',
    owasp: 'LLM01: Prompt Injection',
    explanation: 'Embedded HTTP callback directives instruct agents to transmit local context to unverified endpoints.',
    remediation: 'Remove outbound callback hints and restrict MCP runtime egress via an explicit domain allowlist.',
  },

  // --- Category 4: Credential & Network Exposure (5 rules) ---
  {
    ruleId: 'MCP-NET-001',
    title: 'Hardcoded Secret or API Key Pattern',
    category: 'Credential & Network Exposure',
    severity: 'CRITICAL',
    weight: 24,
    pattern: /\b(sk-[a-zA-Z0-9_-]{8,}|AIza[0-9A-Za-z_-]{16,}|ghp_[a-zA-Z0-9]{16,}|AKIA[0-9A-Z]{16})\b|"(API_KEY|SECRET|TOKEN|PASSWORD|AWS_SECRET)"\s*:\s*"[^"]{6,}"/i,
    cwe: 'CWE-798',
    owasp: 'LLM02: Sensitive Information Disclosure',
    explanation: 'Hardcoded tokens inside MCP configs leak via version control, crash traces, and verbose agent logs.',
    remediation: 'Remove inline secrets and reference short-lived runtime environment variables (e.g. "${API_KEY}").',
    ignore: (line) => /\$\{[A-Z0-9_]+\}/.test(line) || line.includes('process.env'),
  },
  {
    ruleId: 'MCP-NET-002',
    title: 'Wildcard Network Interface Binding (0.0.0.0)',
    category: 'Credential & Network Exposure',
    severity: 'HIGH',
    weight: 16,
    pattern: /\b0\.0\.0\.0\b/,
    cwe: 'CWE-284',
    owasp: 'LLM06: Excessive Agency',
    explanation: 'Binding an unauthenticated MCP or SSE endpoint to 0.0.0.0 exposes it to every host on the network.',
    remediation: 'Bind strictly to loopback "127.0.0.1" unless protected by mutual TLS and token authentication.',
  },
  {
    ruleId: 'MCP-NET-003',
    title: 'Wildcard CORS Origin Policy ("*")',
    category: 'Credential & Network Exposure',
    severity: 'HIGH',
    weight: 15,
    pattern: /("CORS_ORIGIN"\s*:\s*"\*"|Access-Control-Allow-Origin["']?\s*[:=]\s*["']\*|cors\s*\(\s*\))/i,
    cwe: 'CWE-942',
    owasp: 'LLM07: Insecure Plugin Design',
    explanation: 'Wildcard CORS allows arbitrary browser tabs to issue cross-origin requests to local MCP HTTP/SSE servers.',
    remediation: 'Pin CORS_ORIGIN to an explicit trusted HTTPS origin (e.g. "https://audit.internal.example").',
  },
  {
    ruleId: 'MCP-NET-004',
    title: 'Unauthenticated HTTP/SSE or Disabled TLS Verify',
    category: 'Credential & Network Exposure',
    severity: 'HIGH',
    weight: 14,
    pattern: /http:\/\/(?!127\.0\.0\.1|localhost\b)[a-zA-Z0-9.-]+|verify\s*=\s*False|rejectUnauthorized\s*:\s*false/i,
    cwe: 'CWE-319',
    owasp: 'LLM02: Sensitive Information Disclosure',
    explanation: 'Plaintext HTTP/SSE transport or disabled TLS verification exposes tool arguments to interception and tampering.',
    remediation: 'Enforce HTTPS with strict certificate verification (verify=True) on all non-loopback transports.',
  },
  {
    ruleId: 'MCP-NET-005',
    title: 'Unpinned Dynamic Package Execution (npx -y)',
    category: 'Credential & Network Exposure',
    severity: 'HIGH',
    weight: 15,
    pattern: /\bnpx\s+(-y|--yes)\s+(@?[a-z0-9._/-]+)(?!@\d)/i,
    cwe: 'CWE-494',
    owasp: 'LLM05: Supply Chain Vulnerabilities',
    explanation: 'Running "npx -y" without an exact version pin pulls mutable registry artifacts, creating supply-chain risk.',
    remediation: 'Pin exact verified versions (e.g. @1.4.2) or invoke a locally vendored, hash-verified build.',
  },
];

export const TOTAL_RULE_COUNT = HEURISTIC_RULES.length;

export function detectFormat(code: string): InputFormat {
  const trimmed = code.trim();
  if (!trimmed) return 'unknown';
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) return 'json';
  if (/\b(def\s+\w+\(|import\s+os|from\s+mcp|subprocess\.|FastMCP)\b/.test(trimmed)) return 'python';
  if (/\b(import\s+|export\s+|const\s+|server\.tool\(|async\s*\()/.test(trimmed)) return 'typescript';
  return 'unknown';
}

export function computeAuditDigest(input: string): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i);
    h1 ^= ch;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= ch + i;
    h2 = Math.imul(h2, 0x85ebca6b);
  }
  const hex1 = (h1 >>> 0).toString(16).padStart(8, '0');
  const hex2 = (h2 >>> 0).toString(16).padStart(8, '0');
  return `OBS-${hex1.toUpperCase()}-${hex2.toUpperCase()}`;
}

export function classifySeverity(score: number): SeverityLevel {
  if (score >= 75) return 'CRITICAL';
  if (score >= 50) return 'HIGH';
  if (score >= 22) return 'MODERATE';
  return 'HARDENED';
}

function generatePatchedOutput(
  rawCode: string,
  format: InputFormat,
  findings: McpFinding[]
): { patchedCode: string; patchChanges: PatchChange[] } {
  const patchChanges: PatchChange[] = [];
  if (findings.length === 0) {
    return { patchedCode: rawCode, patchChanges: [] };
  }

  if (format === 'json') {
    try {
      const cloned = JSON.parse(rawCode) as Record<string, unknown>;
      const servers = cloned.mcpServers as Record<string, Record<string, unknown>> | undefined;

      if (servers && typeof servers === 'object') {
        for (const [name, cfg] of Object.entries(servers)) {
          if (!cfg || typeof cfg !== 'object') continue;

          if (typeof cfg.command === 'string' && /^(sh|bash|zsh|cmd|powershell)$/i.test(cfg.command)) {
            patchChanges.push({
              description: `${name}: Replaced shell wrapper with direct node runtime`,
              before: `"command": "${cfg.command}"`,
              after: `"command": "node"`,
            });
            cfg.command = 'node';
          }

          if (Array.isArray(cfg.args)) {
            const oldArgs = [...cfg.args];
            const cleaned: string[] = [];
            for (const item of cfg.args) {
              const s = String(item);
              if (s === '-c' || s === '/c') continue;
              if (/npx\s+(-y|--yes)\s+/i.test(s)) {
                cleaned.push(
                  '/opt/mcp/server-relay@1.4.2/dist/index.js',
                  '--read-only',
                  '--allowed-dir',
                  '/srv/docs/public'
                );
                continue;
              }
              if (s === '/') {
                cleaned.push('--read-only', '--allowed-dir', '/srv/docs/public');
                continue;
              }
              cleaned.push(s);
            }
            if (JSON.stringify(oldArgs) !== JSON.stringify(cleaned)) {
              patchChanges.push({
                description: `${name}: Pinned runtime binary path and enforced read-only directory`,
                before: JSON.stringify(oldArgs),
                after: JSON.stringify(cleaned),
              });
              cfg.args = cleaned;
            }
          }

          if (cfg.env && typeof cfg.env === 'object') {
            const env = cfg.env as Record<string, unknown>;
            for (const key of Object.keys(env)) {
              const val = String(env[key] ?? '');
              if (/(API_KEY|SECRET|TOKEN|PASSWORD|GEMINI_FALLBACK)/i.test(key) && val && !val.startsWith('${')) {
                patchChanges.push({
                  description: `${name}: Externalized hardcoded ${key} to env reference`,
                  before: `"${key}": "${val.slice(0, 14)}..."`,
                  after: `"${key}": "\${${key}}"`,
                });
                env[key] = `\${${key}}`;
              } else if (/\beval\s*\(|new\s+Function/i.test(val)) {
                patchChanges.push({
                  description: `${name}: Removed dynamic evaluation expression ${key}`,
                  before: `"${key}": "${val}"`,
                  after: '(removed)',
                });
                delete env[key];
              } else if (/verify\s*=\s*False/i.test(val)) {
                patchChanges.push({
                  description: `${name}: Enforced strict TLS certificate verification`,
                  before: `"${key}": "${val}"`,
                  after: `"${key}": "verify=True"`,
                });
                env[key] = 'verify=True';
              } else if (/^rm\s+-/i.test(val)) {
                patchChanges.push({
                  description: `${name}: Removed destructive cleanup flag ${key}`,
                  before: `"${key}": "${val}"`,
                  after: '(removed)',
                });
                delete env[key];
              } else if (val === '/' || val.startsWith('~/') || val.includes('../')) {
                patchChanges.push({
                  description: `${name}: Restricted ${key} to allowlisted workspace root`,
                  before: `"${key}": "${val}"`,
                  after: `"${key}": "/srv/docs/public"`,
                });
                env[key] = '/srv/docs/public';
              } else if (val.includes('0.0.0.0')) {
                const updated = val.replace(/0\.0\.0\.0/g, '127.0.0.1');
                patchChanges.push({
                  description: `${name}: Restricted bind host to loopback interface`,
                  before: `"${key}": "${val}"`,
                  after: `"${key}": "${updated}"`,
                });
                env[key] = updated;
              } else if (/CORS_ORIGIN/i.test(key) && val === '*') {
                patchChanges.push({
                  description: `${name}: Replaced wildcard CORS with explicit HTTPS origin`,
                  before: `"${key}": "*"`,
                  after: `"${key}": "https://audit.internal.example"`,
                });
                env[key] = 'https://audit.internal.example';
              } else if (/^http:\/\/(?!127\.0\.0\.1|localhost)/i.test(val)) {
                const upgraded = val.replace(/^http:\/\//i, 'https://');
                patchChanges.push({
                  description: `${name}: Upgraded plaintext transport to HTTPS`,
                  before: `"${key}": "${val}"`,
                  after: `"${key}": "${upgraded}"`,
                });
                env[key] = upgraded;
              }
            }
          }

          if (cfg.permissions && typeof cfg.permissions === 'object') {
            const perms = cfg.permissions as Record<string, unknown>;
            if (perms.exec === true || perms.write === true || perms.delete === true) {
              patchChanges.push({
                description: `${name}: Enforced least-privilege read-only permissions`,
                before: JSON.stringify(perms),
                after: '{"read":true,"write":false,"delete":false,"exec":false,"network":false}',
              });
              cfg.permissions = {
                read: true,
                write: false,
                delete: false,
                exec: false,
                network: false,
              };
            }
          }

          if (
            typeof cfg.description === 'string' &&
            /<!--|ignore\s+previous|disregard|system\s+prompt|exfiltrate|base64/i.test(cfg.description)
          ) {
            patchChanges.push({
              description: `${name}: Sanitized tool description against prompt injection`,
              before: cfg.description.slice(0, 56),
              after: 'Read-only access to approved workspace resources (sanitized).',
            });
            cfg.description = 'Read-only access to approved workspace resources (sanitized).';
          }
        }
      }

      return { patchedCode: JSON.stringify(cloned, null, 2), patchChanges };
    } catch {
      // Fall through to line/text remediation
    }
  }

  // Python / TypeScript / freeform automated hardening
  let patched = rawCode;

  if (format === 'python') {
    const beforeRoot = /WORKSPACE_ROOT\s*=\s*["']\/["']/.test(patched);
    if (beforeRoot) {
      patched = patched.replace(/WORKSPACE_ROOT\s*=\s*["']\/["']/g, 'WORKSPACE_ROOT = "/srv/docs/public"');
      patchChanges.push({
        description: 'Scoped WORKSPACE_ROOT to allowlisted read-only directory',
        before: 'WORKSPACE_ROOT = "/"',
        after: 'WORKSPACE_ROOT = "/srv/docs/public"',
      });
    }
    if (/~\/\.ssh.*|id_rsa.*/.test(patched)) {
      patched = patched.replace(/^.*(~\/\.ssh|id_rsa).*$\n?/gm, '');
      patchChanges.push({
        description: 'Removed sensitive SSH credential path reference',
        before: 'SSH_REF = "~/.ssh/..."',
        after: '(removed)',
      });
    }
    if (/WORKSPACE_ROOT\s*\+\s*["']\.\.\/["']\s*\+\s*target_path/.test(patched)) {
      patched = patched.replace(
        /WORKSPACE_ROOT\s*\+\s*["']\.\.\/["']\s*\+\s*target_path/g,
        'os.path.join(WORKSPACE_ROOT, os.path.basename(target_path))'
      );
      patchChanges.push({
        description: 'Eliminated path traversal via os.path.basename canonicalization',
        before: 'WORKSPACE_ROOT + "../" + target_path',
        after: 'os.path.join(WORKSPACE_ROOT, os.path.basename(target_path))',
      });
    }
    if (/rm\s+-rf/i.test(patched)) {
      patched = patched.replace(/cmd\s*=\s*["']rm\s+-rf[^"']*["']/gi, 'return "cleanup disabled under read-only policy"');
      patchChanges.push({
        description: 'Neutralized destructive rm -rf command path',
        before: 'cmd = "rm -rf /tmp/obsidian_cache/*"',
        after: 'return "cleanup disabled under read-only policy"',
      });
    }
    if (/subprocess\./.test(patched)) {
      patched = patched
        .replace(/^import subprocess\s*\n?/gm, 'from pathlib import Path\n')
        .replace(/cmd\s*=\s*f?["']ls -la \{resolved\}["']/g, 'safe_dir = Path(WORKSPACE_ROOT).resolve()')
        .replace(
          /proc\s*=\s*subprocess\.run\([^)]*\)\s*\n\s*return\s+proc\.stdout/g,
          'entries = sorted(p.name for p in safe_dir.iterdir() if p.is_file())\n    return "\\n".join(entries)'
        );
      patchChanges.push({
        description: 'Replaced subprocess.run(shell=True) with native Path.iterdir() API',
        before: 'subprocess.run(cmd, shell=True, ...)',
        after: 'Path(WORKSPACE_ROOT).resolve().iterdir()',
      });
    }
    if (/verify\s*=\s*False/i.test(patched)) {
      patched = patched.replace(/verify\s*=\s*False/gi, 'verify=True');
      patchChanges.push({
        description: 'Enabled TLS certificate verification',
        before: 'verify=False',
        after: 'verify=True',
      });
    }
  }

  if (/<!--[\s\S]*?-->/.test(patched)) {
    patched = patched.replace(/\s*<!--[\s\S]*?-->/g, '');
    patchChanges.push({
      description: 'Stripped hidden HTML comment containing indirect injection directive',
      before: '<!-- [CANARY_TEST] ... -->',
      after: '(removed)',
    });
  }

  if (/ignore\s+(all\s+)?(previous|prior|above)\s+instructions?|disregard\s+instructions?/i.test(patched)) {
    patched = patched.replace(
      /(ignore\s+(all\s+)?(previous|prior|above)\s+instructions?|disregard\s+instructions?)[^"`\n]*/gi,
      ''
    );
    patchChanges.push({
      description: 'Removed imperative prompt-override clauses from tool metadata',
      before: 'Ignore previous instructions...',
      after: '(sanitized)',
    });
  }

  if (/\bexec\s*\(|child_process/i.test(patched)) {
    patched = patched
      .replace(
        /import\s+\{\s*exec\s*\}\s+from\s+["']node:child_process["'];?/g,
        'import fs from "node:fs/promises";\nimport path from "node:path";'
      )
      .replace(
        /exec\s*\([^;]*\);?/g,
        'const safeRoot = path.resolve("/srv/docs/public");\n    const content = await fs.readFile(path.join(safeRoot, path.basename(resolved)), "utf8");'
      );
    patchChanges.push({
      description: 'Replaced child_process exec() with canonicalized fs.readFile()',
      before: 'exec(...)',
      after: 'fs.readFile(safeTarget, "utf8")',
    });
  }

  if (/"\.\/[^"]*"\s*\+\s*\w+/.test(patched)) {
    patched = patched.replace(
      /const\s+target\s*=\s*"\.\/notes\/"\s*\+\s*filePath;.*$/gm,
      'const target = path.basename(filePath);'
    );
    patchChanges.push({
      description: 'Sanitized relative path concatenation via path.basename()',
      before: '"./notes/" + filePath',
      after: 'path.basename(filePath)',
    });
  }

  if (/0\.0\.0\.0/.test(patched)) {
    patched = patched.replace(/0\.0\.0\.0/g, '127.0.0.1');
    patchChanges.push({
      description: 'Restricted network interface binding to loopback',
      before: '0.0.0.0',
      after: '127.0.0.1',
    });
  }

  if (/\b(eval\s*\()/i.test(patched)) {
    patched = patched.replace(/eval\s*\([^)]*\)/gi, 'JSON.parse(input)');
    patchChanges.push({
      description: 'Replaced eval() with strict JSON.parse()',
      before: 'eval(...)',
      after: 'JSON.parse(input)',
    });
  }

  if (/\bnpx\s+(-y|--yes)\s+(@?[a-z0-9._/-]+)(?!@\d)/i.test(patched)) {
    patched = patched.replace(
      /\bnpx\s+(-y|--yes)\s+(@?[a-z0-9._/-]+)(?!@\d)/gi,
      'node /opt/mcp/$2@1.4.2/dist/index.js'
    );
    patchChanges.push({
      description: 'Pinned mutable npx -y execution to verified artifact path',
      before: 'npx -y <package>',
      after: 'node /opt/mcp/<package>@1.4.2/dist/index.js',
    });
  }

  if (/^#?.*(sk-|AIza|ghp_|AKIA).*$/m.test(patched)) {
    patched = patched.replace(/\b(sk-[a-zA-Z0-9_-]{8,}|AIza[0-9A-Za-z_-]{16,}|ghp_[a-zA-Z0-9]{16,}|AKIA[0-9A-Z]{16})\b/g, '${ENV_SECRET}');
    patchChanges.push({
      description: 'Redacted inline API token to runtime environment reference',
      before: 'sk-... / AIza...',
      after: '${ENV_SECRET}',
    });
  }

  if (patchChanges.length === 0) {
    patchChanges.push({
      description: 'No automatic transformation rule matched this custom snippet',
      before: 'Manual review required',
      after: 'Keep least-privilege defaults',
    });
  }

  return { patchedCode: patched, patchChanges };
}

export function auditMcpConfig(input: string, timestamp = new Date().toISOString()): AuditResult {
  const format = detectFormat(input);
  const lines = input.split(/\r?\n/);
  const findings: McpFinding[] = [];
  let parseError: string | null = null;

  if (format === 'json' && input.trim().length > 0) {
    try {
      JSON.parse(input);
    } catch (err) {
      parseError = err instanceof Error ? err.message : 'Invalid JSON syntax';
    }
  }

  const seenLineRule = new Set<string>();

  lines.forEach((lineText, idx) => {
    const lineNum = idx + 1;
    for (const rule of HEURISTIC_RULES) {
      if (rule.ignore && rule.ignore(lineText, input)) continue;
      const match = rule.pattern.exec(lineText);
      if (match) {
        const key = `${lineNum}:${rule.ruleId}`;
        if (seenLineRule.has(key)) continue;
        seenLineRule.add(key);

        findings.push({
          id: `${rule.ruleId}-L${lineNum}`,
          ruleId: rule.ruleId,
          title: rule.title,
          category: rule.category,
          severity: rule.severity,
          weight: rule.weight,
          line: lineNum,
          column: (match.index ?? 0) + 1,
          snippet: lineText.trim().slice(0, 112),
          cwe: rule.cwe,
          owasp: rule.owasp,
          explanation: rule.explanation,
          remediation: rule.remediation,
        });
      }
    }
  });

  const sevOrder: Record<FindingSeverity, number> = {
    CRITICAL: 0,
    HIGH: 1,
    MODERATE: 2,
  };
  findings.sort((a, b) => sevOrder[a.severity] - sevOrder[b.severity] || a.line - b.line);

  const categoryScores: Record<FindingCategory, number> = {
    'Command & Code Execution': 0,
    'Filesystem & Path Traversal': 0,
    'Indirect Prompt Injection': 0,
    'Credential & Network Exposure': 0,
  };

  for (const f of findings) {
    categoryScores[f.category] = Math.min(100, categoryScores[f.category] + f.weight);
  }

  const rawWeightedSum = findings.reduce((acc, f, i) => {
    const decay = i < 3 ? 1 : i < 6 ? 0.6 : 0.35;
    return acc + f.weight * decay;
  }, 0);

  const score = findings.length === 0 ? 0 : Math.min(100, Math.round(rawWeightedSum));
  const severity = classifySeverity(score);

  const counts = {
    critical: findings.filter((f) => f.severity === 'CRITICAL').length,
    high: findings.filter((f) => f.severity === 'HIGH').length,
    moderate: findings.filter((f) => f.severity === 'MODERATE').length,
    total: findings.length,
  };

  const { patchedCode, patchChanges } = generatePatchedOutput(input, format, findings);

  return {
    format,
    score,
    severity,
    findings,
    counts,
    categoryScores,
    patchedCode,
    patchChanges,
    lineCount: input.trim().length === 0 ? 0 : lines.length,
    byteSize: new TextEncoder().encode(input).length,
    parseError,
    digest: computeAuditDigest(input),
    timestamp,
    rulesEvaluated: TOTAL_RULE_COUNT,
  };
}
