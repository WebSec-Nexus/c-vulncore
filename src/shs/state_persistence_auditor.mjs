// Enterprise Stateful Hash-Based Signature (LMS/XMSS) Subsystem: State Persistence & Concurrency Auditor
// Static Analysis of Non-Atomic State Flushes, Volatile Index Persistence Omissions & Concurrency Race Hazards
// CWE-362: Concurrent Execution using Shared Resource with Improper Synchronization (Race Condition)
// CWE-667: Improper Locking
// CWE-367: Time-of-check Time-of-use (TOCTOU) Race Condition
// CWE-354: Improper Validation of Integrity Check Value
// OWASP: A04:2026 - Insecure Design & A02:2026 - Cryptographic Failures
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';
import {
  ShsSchemeType,
  StatePersistenceFindingType,
} from './shs_types.mjs';

const SHS_SIGN_FUNCS = new Set([
  'lms_sign',
  'lms_sign_message',
  'hss_sign',
  'hss_sign_message',
  'lm_ots_sign',
  'lmots_sign',
  'xmss_sign',
  'xmss_sign_message',
  'xmssmt_sign',
  'xmss_core_sign',
  'wots_sign',
  'stateful_hash_sign',
]);

const SHS_CONTEXT_PATTERN =
  /lms|hss|xmss|wots|lm_ots|lmots|stateful_hash|ots_key|leaf_idx|ots_idx/i;

const PERSISTENCE_FUNCS = new Set([
  'save_state',
  'commit_state',
  'lms_state_commit',
  'lms_commit_state',
  'xmss_state_commit',
  'xmss_commit_state',
  'commit_ots_index',
  'nvram_write',
  'nvram_commit',
  'flash_write',
  'flash_commit',
  'eeprom_write',
  'pwrite',
  'write',
  'fwrite',
  'write_state_atomic',
]);

const SYNC_FUNCS = new Set([
  'fsync',
  'fdatasync',
  '_commit',
  'FlushFileBuffers',
  'sync_file_range',
]);

const ATOMIC_RENAME_FUNCS = new Set([
  'rename',
  'renameat',
  'renameat2',
  'MoveFileEx',
  'MoveFileExA',
  'MoveFileExW',
]);

const LOCK_FUNCS = new Set([
  'pthread_mutex_lock',
  'mutex_lock',
  'spin_lock',
  'spin_lock_irqsave',
  'raw_spin_lock',
  'atomic_fetch_add',
  '__atomic_fetch_add',
  '__atomic_add_fetch',
  'InterlockedIncrement',
  'InterlockedExchangeAdd',
]);

function stripComment(str) {
  return (str || '').replace(/\/\/.*|\/\*[\s\S]*?\*\//g, '');
}

function walkTree(node, callback) {
  walk(node, {
    enter(child) {
      if (child && child.type) {
        callback(child);
      }
    },
  });
}

function computeFunctionLineRange(fn, nextFnStartLine, totalLines) {
  const start = fn.line || 1;
  if (fn.endLine) return { start, end: fn.endLine };
  let maxLine = start;
  walkTree(fn, (child) => {
    if (child.line && child.line > maxLine) {
      maxLine = child.line;
    }
  });
  const boundedByNext = nextFnStartLine ? Math.min(nextFnStartLine - 1, maxLine + 3) : maxLine + 3;
  const end = totalLines > 0 ? Math.min(totalLines, Math.max(start, boundedByNext)) : Math.max(start, maxLine);
  return { start, end };
}

function exprToString(node) {
  if (!node) return '';
  if (typeof node === 'string') return node;
  if (node.type === 'Identifier') return node.name || '';
  if (node.type === 'Literal') return String(node.value !== undefined ? node.value : '');
  if (node.type === 'BinaryExpression') {
    return `${exprToString(node.left)} ${node.operator || ''} ${exprToString(node.right)}`;
  }
  if (node.type === 'AssignmentExpression') {
    return `${exprToString(node.left)} ${node.operator || '='} ${exprToString(node.right)}`;
  }
  if (node.type === 'CallExpression') {
    const callee = node.callee ? (node.callee.name || exprToString(node.callee)) : '';
    const rawArgs = node.args || node.arguments || [];
    const args = rawArgs.map(exprToString).join(', ');
    return `${callee}(${args})`;
  }
  if (node.type === 'MemberExpression') {
    const op = node.pointerDeref ? '->' : '.';
    return `${exprToString(node.object)}${op}${exprToString(node.property)}`;
  }
  if (node.type === 'ArrayAccessExpression') {
    return `${exprToString(node.object)}[${exprToString(node.index)}]`;
  }
  if (node.type === 'UnaryExpression') {
    return `${node.operator || ''}${exprToString(node.argument)}`;
  }
  if (node.type === 'UpdateExpression') {
    const argStr = exprToString(node.argument);
    return node.prefix ? `${node.operator || ''}${argStr}` : `${argStr}${node.operator || ''}`;
  }
  if (node.type === 'CastExpression') {
    return `(${node.targetType || ''})${exprToString(node.expression)}`;
  }
  return '';
}

export class StatePersistenceAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  auditStatePersistenceAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    const sourceText = context.source || '';
    const lines = context.lines || sourceText.split(/\r?\n/);

    let statePersistenceOmissionViolations = 0;
    let nonAtomicFlushViolations = 0;
    let concurrentSigningRaceViolations = 0;
    let preCommitViolations = 0;

    if (!ast) {
      return {
        findings,
        summary: {
          shsAudited: false,
          totalStatePersistenceViolations: 0,
          statePersistenceOmissionViolations: 0,
          nonAtomicFlushViolations: 0,
          concurrentSigningRaceViolations: 0,
          preCommitViolations: 0,
        },
      };
    }

    const functions = [];
    walkTree(ast, (node) => {
      if (node.type === 'FunctionDeclaration' || node.type === 'FunctionDefinition') {
        functions.push(node);
      }
    });

    for (let idx = 0; idx < functions.length; idx++) {
      const fn = functions[idx];
      const fnName = fn.name || '';
      const nextFnLine = idx + 1 < functions.length ? functions[idx + 1].line : null;
      const { start: fnStartLine, end: fnEndLine } = computeFunctionLineRange(fn, nextFnLine, lines.length);
      const fnSnippet = lines.slice(Math.max(0, fnStartLine - 1), fnEndLine).join('\n');
      const cleanSnippet = stripComment(fnSnippet);

      let hasShsSymbol = SHS_SIGN_FUNCS.has(fnName) || SHS_CONTEXT_PATTERN.test(fnName);
      if (!hasShsSymbol) {
        walkTree(fn, (child) => {
          if (child.type === 'CallExpression') {
            const callee = child.callee?.name || exprToString(child.callee);
            if (SHS_SIGN_FUNCS.has(callee) || SHS_CONTEXT_PATTERN.test(callee)) {
              hasShsSymbol = true;
            }
          } else if (child.type === 'Identifier') {
            if (SHS_CONTEXT_PATTERN.test(child.name || '')) {
              hasShsSymbol = true;
            }
          }
        });
      }
      if (!hasShsSymbol && SHS_CONTEXT_PATTERN.test(cleanSnippet)) {
        hasShsSymbol = true;
      }

      if (!hasShsSymbol) continue;

      const calls = [];
      const updateExprs = [];
      const assignments = [];

      walkTree(fn, (child) => {
        if (child.type === 'CallExpression') calls.push(child);
        else if (child.type === 'UpdateExpression') updateExprs.push(child);
        else if (child.type === 'AssignmentExpression') assignments.push(child);
      });

      const calledFuncNames = new Set(
        calls.map((c) => c.callee?.name || exprToString(c.callee))
      );

      // Check for index / state modification
      const hasStateUpdate =
        updateExprs.some((ue) => /q|index|leaf/i.test(exprToString(ue.argument))) ||
        assignments.some((as) => /q|index|leaf/i.test(exprToString(as.left))) ||
        /\b(key->q\+\+|\+\+key->q|key->index\+\+|\+\+key->index|q\+\+|\+\+q|key->q\s*=|key->index\s*=)\b/.test(cleanSnippet);

      // Check for persistent storage invocation
      const hasPersistenceCall =
        [...calledFuncNames].some((name) => PERSISTENCE_FUNCS.has(name) || /nvram|flash|persist|commit_state|save_state/i.test(name)) ||
        /\b(lms_state_commit|xmss_state_commit|nvram_write|flash_write|commit_ots_index|write_state_atomic|commit_state_atomic)\b/i.test(cleanSnippet);

      // 1. Audit State Persistence Omission (SHS_STATE_PERSISTENCE_OMISSION)
      if (hasStateUpdate && !hasPersistenceCall) {
        statePersistenceOmissionViolations++;
        findings.push({
          ruleId: 'C-SEC-057',
          findingType: StatePersistenceFindingType.SHS_STATE_PERSISTENCE_OMISSION,
          title: 'Stateful Signature Private Index Advance Without Non-Volatile Persistence (RFC 8554 Section 5.1)',
          message: `Function '${fnName}' advances signature counter index 'q' in volatile memory without synchronizing state to non-volatile storage (NVRAM/disk). RFC 8554 Section 5.1 and NIST SP 800-208 strictly mandate that the signer state must be committed to persistent non-volatile storage before or during signing. A system crash or reboot will reset volatile memory, causing catastrophic reuse of one-time signature keys.`,
          filePath,
          line: fn.line || 1,
          severity: 'HIGH',
          cwe: 'CWE-354',
          owasp: 'A04:2026 - Insecure Design',
          cvss: {
            score: 8.5,
            severity: 'HIGH',
            vector: 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:N',
          },
        });
      }

      // 2. Audit Non-Atomic State Flush (SHS_NON_ATOMIC_STATE_FLUSH)
      const hasFileWrite =
        calledFuncNames.has('fopen') ||
        calledFuncNames.has('open') ||
        calledFuncNames.has('fwrite') ||
        calledFuncNames.has('write') ||
        /\b(fopen|open|fwrite|write)\b/.test(cleanSnippet);

      const hasFsync = [...calledFuncNames].some((n) => SYNC_FUNCS.has(n)) || /\b(fsync|fdatasync|_commit)\b/.test(cleanSnippet);
      const hasAtomicRename = [...calledFuncNames].some((n) => ATOMIC_RENAME_FUNCS.has(n)) || /\b(rename|renameat|MoveFileEx)\b/.test(cleanSnippet);

      if (hasFileWrite && (!hasFsync && !hasAtomicRename)) {
        nonAtomicFlushViolations++;
        findings.push({
          ruleId: 'C-SEC-057',
          findingType: StatePersistenceFindingType.SHS_NON_ATOMIC_STATE_FLUSH,
          title: 'Non-Atomic Stateful Signature State File Persistence Without fsync() or Atomic Rename',
          message: `Stateful signature state synchronization in '${fnName}' performs non-atomic file writes without calling fsync()/fdatasync() or utilizing atomic rename(tmp, state). A sudden power failure or OS abort during write can truncate or corrupt the state file or revert it to stale disk sectors, causing duplicate OTS key usage upon reboot. Implement transactional write-ahead logging or write to a temporary file, fsync(), and atomic rename().`,
          filePath,
          line: fn.line || 1,
          severity: 'HIGH',
          cwe: 'CWE-367',
          owasp: 'A04:2026 - Insecure Design',
          cvss: {
            score: 8.2,
            severity: 'HIGH',
            vector: 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:N',
          },
        });
      }

      // 3. Audit Concurrent Signing Race Hazard (SHS_CONCURRENT_SIGNING_RACE)
      const hasLock = [...calledFuncNames].some((n) => LOCK_FUNCS.has(n)) ||
        /\b(pthread_mutex_lock|mutex_lock|spin_lock|atomic_fetch_add|__atomic_fetch_add)\b/.test(cleanSnippet);

      if (hasStateUpdate && !hasLock) {
        concurrentSigningRaceViolations++;
        findings.push({
          ruleId: 'C-SEC-057',
          findingType: StatePersistenceFindingType.SHS_CONCURRENT_SIGNING_RACE,
          title: 'Concurrent Stateful Signature State Mutation Without Mutex or Atomic Synchronization',
          message: `Stateful signature routine '${fnName}' updates shared private key state without acquiring a mutex lock or utilizing atomic counter reservation (atomic_fetch_add). If multiple threads or processes invoke signing concurrently, a race condition will result in multiple threads reading the identical OTS leaf index 'q', producing separate signatures with the exact same one-time key and totally breaking security.`,
          filePath,
          line: fn.line || 1,
          severity: 'HIGH',
          cwe: 'CWE-362',
          owasp: 'A04:2026 - Insecure Design',
          cvss: {
            score: 8.5,
            severity: 'HIGH',
            vector: 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:N',
          },
        });
      }

      // 4. Audit Pre-Commit Release Violation (SHS_PRE_COMMIT_VIOLATION)
      if (hasPersistenceCall) {
        const commitIdx = cleanSnippet.search(/\b(save_state|commit_state|lms_state_commit|nvram_write|flash_write|write_state_atomic)\b/i);
        const sigReleaseIdx = cleanSnippet.search(/\b(memcpy\s*\(\s*sig|memcpy\s*\(\s*out_sig|\*out_sig|return\s+0|return\s+sig)\b/i);
        if (sigReleaseIdx !== -1 && commitIdx !== -1 && sigReleaseIdx < commitIdx) {
          preCommitViolations++;
          findings.push({
            ruleId: 'C-SEC-057',
            findingType: StatePersistenceFindingType.SHS_PRE_COMMIT_VIOLATION,
            title: 'Premature Signature Release Prior to Non-Volatile State Persistence Commit',
            message: `Signature data in '${fnName}' is released to the caller before non-volatile state persistence (commit_state/nvram_write) is confirmed. NIST SP 800-208 and RFC 8554 require write-ahead state reservation: the index MUST be guaranteed committed to persistent storage before any signature bytes leave the security boundary.`,
            filePath,
            line: fn.line || 1,
            severity: 'HIGH',
            cwe: 'CWE-367',
            owasp: 'A04:2026 - Insecure Design',
            cvss: {
              score: 8.0,
              severity: 'HIGH',
              vector: 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:N',
            },
          });
        }
      }
    }

    return {
      findings,
      summary: {
        shsAudited: true,
        totalStatePersistenceViolations: findings.length,
        statePersistenceOmissionViolations,
        nonAtomicFlushViolations,
        concurrentSigningRaceViolations,
        preCommitViolations,
      },
    };
  }
}
