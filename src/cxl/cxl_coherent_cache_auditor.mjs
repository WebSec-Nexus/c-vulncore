// Enterprise Hardware PCIe CXL Coherent Memory & Cache Pollution Auditor
// Static Formal Analysis of Compute Express Link (CXL.io, CXL.cache, CXL.mem) Invariants
// Rule: C-SEC-058 (CXL Coherent Memory Cache Invalidation Bypass & Directory State Leak)
// CWE-662: Improper Synchronization (Coherent Memory Race Hazard)
// CWE-119: Improper Restriction of Operations within the Bounds of a Memory Buffer
// CWE-400: Uncontrolled Resource Consumption (Cache Pollution & SMM/DRAM Eviction)
// OWASP: A04:2026 - Insecure Design & A01:2026 - Broken Access Control
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';
import {
  CxlProtocolType,
  CxlCacheFindingType,
  CXL_HARDWARE_CONSTANTS,
} from './cxl_types.mjs';

const CXL_CACHE_CONTEXT_PATTERN =
  /\b(cxl|cxl_mem|cxl_cache|cxl_io|coherent|coherent_cache|clflush|clwb|clflushopt|bias_flip|snoop_resp|directory_snoop|back_inv|bisnoop|cxl_device)\b/i;

const CXL_COHERENT_WRITE_CALLS = new Set([
  'cxl_mem_write',
  'cxl_cache_write',
  'cxl_write_line',
  'cxl_dma_coherent_copy',
  'dev_coherent_write',
  'cxl_host_mem_write',
  'cxl_coherent_store',
  'cxl_mem_copy_to_device',
  'cxl_device_mem_write',
  'cxl_cache_dirty_line',
]);

const CXL_CACHE_FLUSH_CALLS = new Set([
  'clwb',
  'clflushopt',
  'clflush',
  'cxl_cache_invalidate',
  'cxl_cache_flush',
  'cxl_sync_cache',
  'cxl_dma_sync',
  'cxl_flush_cache_range',
  'cxl_invalidate_lines',
  'wbinvd',
  'smp_mb',
  'mb',
  'sfence',
  'mfence',
]);

const CXL_BIAS_FLIP_CALLS = new Set([
  'cxl_dev_bias_flip',
  'cxl_set_bias_mode',
  'cxl_bias_flip_to_host',
  'cxl_bias_flip_to_dev',
  'set_bias_mode',
  'cxl_bias_transition',
  'cxl_switch_bias',
]);

const CXL_DRAIN_SYNC_CALLS = new Set([
  'cxl_drain_transactions',
  'cxl_wait_in_flight_zero',
  'cxl_sync_requests',
  'cxl_quiesce',
  'cxl_drain_pipe',
  'wait_for_in_flight_zero',
  'cxl_barrier',
]);

const CXL_SNOOP_CALLS = new Set([
  'cxl_directory_snoop',
  'cxl_process_snoop',
  'cxl_handle_bisnoop',
  'cxl_snoop_response',
  'handle_cxl_snoop',
  'cxl_forward_snoop_data',
]);

const CXL_BACK_INV_CALLS = new Set([
  'cxl_back_invalidate',
  'cxl_invalidate_tag',
  'cxl_issue_backinv',
  'cxl_dir_backinv',
  'cxl_invalidate_peer_caches',
]);

function walkTree(node, callback) {
  walk(node, {
    enter(child) {
      if (child && child.type) {
        callback(child);
      }
    },
  });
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

function getCalleeName(callNode) {
  if (!callNode || !callNode.callee) return '';
  return callNode.callee.name || exprToString(callNode.callee);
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

export class CxlCoherentCacheAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  auditCoherentCacheAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    const lines = context.lines || [];
    const source = context.source || '';

    // Fast-path context check
    if (!CXL_CACHE_CONTEXT_PATTERN.test(source) && !CXL_CACHE_CONTEXT_PATTERN.test(filePath)) {
      return {
        findings,
        summary: {
          totalViolations: 0,
          invalidationOmissions: 0,
          staleDirectoryLeaks: 0,
          biasFlipRaces: 0,
          speculativePollutions: 0,
          cxlAudited: false,
        },
      };
    }

    const functions = [];
    if (ast && ast.body) {
      walkTree(ast, (node) => {
        if (node.type === 'FunctionDeclaration') {
          functions.push(node);
        }
      });
    }

    let invalidationOmissions = 0;
    let staleDirectoryLeaks = 0;
    let biasFlipRaces = 0;
    let speculativePollutions = 0;

    for (let i = 0; i < functions.length; i++) {
      const fn = functions[i];
      const nextFnLine = i + 1 < functions.length ? functions[i + 1].line : undefined;
      const { start: fnStartLine, end: fnEndLine } = computeFunctionLineRange(fn, nextFnLine, lines.length);
      const fnName = fn.name || 'anonymous';
      const fnCalls = [];
      const fnAssignments = [];
      const fnChecks = [];

      walkTree(fn, (node) => {
        if (node.type === 'CallExpression') {
          fnCalls.push(node);
        } else if (node.type === 'AssignmentExpression') {
          fnAssignments.push(node);
        } else if (node.type === 'IfStatement') {
          fnChecks.push(node);
        }
      });

      const callNames = fnCalls.map((c) => getCalleeName(c).toLowerCase());
      const hasFlushOrInvalidate = callNames.some((c) => CXL_CACHE_FLUSH_CALLS.has(c));
      const hasDrainSync = callNames.some((c) => CXL_DRAIN_SYNC_CALLS.has(c));
      const hasBackInv = callNames.some((c) => CXL_BACK_INV_CALLS.has(c));

      // 1. Check for CACHE_INVALIDATION_OMISSION
      for (const call of fnCalls) {
        const callee = getCalleeName(call).toLowerCase();
        if (CXL_COHERENT_WRITE_CALLS.has(callee) && !hasFlushOrInvalidate) {
          invalidationOmissions++;
          findings.push({
            ruleId: 'C-SEC-058',
            title: 'CXL Coherent Cache Invalidation Omission & Modification Bypass',
            line: call.line || fn.line || 1,
            file: filePath,
            cwe: 'CWE-662',
            owasp: 'A04:2026 - Insecure Design',
            cvss: {
              score: 9.1,
              severity: 'CRITICAL',
              vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H',
            },
            severity: 'CRITICAL',
            findingType: CxlCacheFindingType.CACHE_INVALIDATION_OMISSION,
            message: `Function '${fnName}' modifies coherent memory via '${callee}' without issuing a cache flush/invalidation barrier (clwb, clflushopt, cxl_cache_invalidate). Host and accelerator views may desynchronize, permitting stale data reads or cache injection.`,
            remediation: `Issue 'clwb(addr); sfence(); cxl_cache_invalidate(dev, addr, len);' immediately after modifying shared coherent cache lines.`,
            sourceSnippet: lines[(call.line || fn.line || 1) - 1] || `${callee}(...);`,
          });
        }
      }

      // Check pointer assignments modifying cxl coherent buffers
      for (const assign of fnAssignments) {
        const leftStr = exprToString(assign.left).toLowerCase();
        if (
          (leftStr.includes('cxl_buf') ||
            leftStr.includes('cxl_mem') ||
            leftStr.includes('coherent_dev') ||
            leftStr.includes('cxl_cache_line')) &&
          !hasFlushOrInvalidate
        ) {
          invalidationOmissions++;
          findings.push({
            ruleId: 'C-SEC-058',
            title: 'CXL Coherent Memory Write Without Cache Flush & Invalidation Barrier',
            line: assign.line || fn.line || 1,
            file: filePath,
            cwe: 'CWE-662',
            owasp: 'A04:2026 - Insecure Design',
            cvss: {
              score: 8.8,
              severity: 'HIGH',
              vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:L',
            },
            severity: 'HIGH',
            findingType: CxlCacheFindingType.CACHE_INVALIDATION_OMISSION,
            message: `Direct store to coherent buffer '${leftStr}' in function '${fnName}' without post-store cache writeback/invalidation barrier.`,
            remediation: `Ensure 'clflushopt' or 'cxl_cache_invalidate' follows coherent memory writes to enforce coherence across PCIe CXL links.`,
            sourceSnippet: lines[(assign.line || fn.line || 1) - 1] || `${leftStr} = ...;`,
          });
        }
      }

      // 2. Check for COHERENT_BIAS_FLIP_RACE
      for (const call of fnCalls) {
        const callee = getCalleeName(call).toLowerCase();
        if (CXL_BIAS_FLIP_CALLS.has(callee) && !hasDrainSync) {
          biasFlipRaces++;
          findings.push({
            ruleId: 'C-SEC-058',
            title: 'CXL Bias Transition Race Hazard Without Transaction Drainage',
            line: call.line || fn.line || 1,
            file: filePath,
            cwe: 'CWE-662',
            owasp: 'A04:2026 - Insecure Design',
            cvss: {
              score: 8.4,
              severity: 'HIGH',
              vector: 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:L',
            },
            severity: 'HIGH',
            findingType: CxlCacheFindingType.COHERENT_BIAS_FLIP_RACE,
            message: `Function '${fnName}' executes bias transition via '${callee}' without calling cxl_drain_transactions or ensuring in-flight request counter is zero. Unsynchronized bias flipping causes silent data corruption and split-brain memory access.`,
            remediation: `Call 'cxl_drain_transactions(dev);' and assert 'dev->in_flight == 0' before toggling between Host-bias and Device-bias modes.`,
            sourceSnippet: lines[(call.line || fn.line || 1) - 1] || `${callee}(...);`,
          });
        }
      }

      // 3. Check for STALE_DIRECTORY_STATE_LEAK
      for (const call of fnCalls) {
        const callee = getCalleeName(call).toLowerCase();
        if (CXL_SNOOP_CALLS.has(callee) && !hasBackInv) {
          staleDirectoryLeaks++;
          findings.push({
            ruleId: 'C-SEC-058',
            title: 'CXL Directory Snoop Handling Without Back-Invalidation',
            line: call.line || fn.line || 1,
            file: filePath,
            cwe: 'CWE-662',
            owasp: 'A01:2026 - Broken Access Control',
            cvss: {
              score: 8.9,
              severity: 'HIGH',
              vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N',
            },
            severity: 'HIGH',
            findingType: CxlCacheFindingType.STALE_DIRECTORY_STATE_LEAK,
            message: `Snoop processing routine '${callee}' in '${fnName}' forwards snoop response or transfers ownership without issuing back-invalidation to local device caches. Stale directory states may leak obsolete or confidential line contents.`,
            remediation: `Call 'cxl_back_invalidate(dev, snoop->tag);' prior to committing directory snoop responses.`,
            sourceSnippet: lines[(call.line || fn.line || 1) - 1] || `${callee}(...);`,
          });
        }
      }

      // 4. Check for CACHE_POLLUTION_SPECULATIVE_FILL
      const fnSource = lines
        .slice(Math.max(0, fnStartLine - 1), fnEndLine)
        .join('\n');
      if (
        (fnSource.includes('cxl_cache_read') ||
          fnSource.includes('cxl_cache_fill') ||
          fnSource.includes('cxl_coherent_load')) &&
        (fnSource.includes('cache_idx') || fnSource.includes('offset') || fnSource.includes('tag')) &&
        !fnSource.includes('lfence') &&
        !fnSource.includes('speculation_barrier')
      ) {
        speculativePollutions++;
        findings.push({
          ruleId: 'C-SEC-058',
          title: 'CXL Coherent Cache Speculative Fill Without Speculation Fence',
          line: fn.line || 1,
          file: filePath,
          cwe: 'CWE-400',
          owasp: 'A04:2026 - Insecure Design',
          cvss: {
            score: 7.5,
            severity: 'HIGH',
            vector: 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:N/A:L',
          },
          severity: 'HIGH',
          findingType: CxlCacheFindingType.CACHE_POLLUTION_SPECULATIVE_FILL,
          message: `Function '${fnName}' accesses coherent cache lines using dynamic indices without an 'lfence' speculation barrier. Speculatively executed out-of-bounds fills may evict critical architectural lines and leak secrets via microarchitectural timing.`,
          remediation: `Insert 'lfence();' immediately following bounds verification on coherent cache access indices.`,
          sourceSnippet: lines[(fn.line || 1) - 1] || `void ${fnName}(...)`,
        });
      }
    }

    // Text regex fallback if no AST functions found
    if (functions.length === 0 && lines.length > 0) {
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (
          /\b(cxl_mem_write|cxl_cache_write|dev_coherent_write)\b/.test(line) &&
          !source.includes('clwb') &&
          !source.includes('cxl_cache_invalidate')
        ) {
          invalidationOmissions++;
          findings.push({
            ruleId: 'C-SEC-058',
            title: 'CXL Coherent Cache Invalidation Omission',
            line: i + 1,
            file: filePath,
            cwe: 'CWE-662',
            owasp: 'A04:2026 - Insecure Design',
            cvss: {
              score: 9.1,
              severity: 'CRITICAL',
              vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H',
            },
            severity: 'CRITICAL',
            findingType: CxlCacheFindingType.CACHE_INVALIDATION_OMISSION,
            message: `Coherent memory write without cache invalidation barrier.`,
            remediation: `Add clwb/cxl_cache_invalidate.`,
            sourceSnippet: line.trim(),
          });
        }
      }
    }

    return {
      findings,
      summary: {
        totalViolations: findings.length,
        invalidationOmissions,
        staleDirectoryLeaks,
        biasFlipRaces,
        speculativePollutions,
        cxlAudited: true,
      },
    };
  }
}
