// C-SEC-015: Linux Kernel Atomic Context & Sleep Violation
// CWE-667: Improper Locking
// CWE-764: Multiple Locks to a Resource
// Severity: HIGH (CVSS 7.9)

import { walk } from '../core/c_ast_parser.mjs';

const ATOMIC_ACQUIRE_FUNCS = new Set([
  'spin_lock',
  'spin_lock_irq',
  'spin_lock_irqsave',
  'spin_lock_bh',
  'raw_spin_lock',
  'raw_spin_lock_irq',
  'raw_spin_lock_irqsave',
  'raw_spin_lock_bh',
  'read_lock',
  'write_lock',
  'read_lock_irqsave',
  'write_lock_irqsave',
  'rcu_read_lock',
  'rcu_read_lock_bh',
  'rcu_read_lock_sched',
]);

const ATOMIC_RELEASE_FUNCS = new Set([
  'spin_unlock',
  'spin_unlock_irq',
  'spin_unlock_irqrestore',
  'spin_unlock_bh',
  'raw_spin_unlock',
  'raw_spin_unlock_irq',
  'raw_spin_unlock_irqrestore',
  'raw_spin_unlock_bh',
  'read_unlock',
  'write_unlock',
  'read_unlock_irqrestore',
  'write_unlock_irqrestore',
  'rcu_read_unlock',
  'rcu_read_unlock_bh',
  'rcu_read_unlock_sched',
]);

const SLEEPING_FUNCS = new Set([
  'msleep',
  'ssleep',
  'usleep_range',
  'schedule',
  'schedule_timeout',
  'schedule_timeout_interruptible',
  'schedule_timeout_uninterruptible',
  'mutex_lock',
  'mutex_lock_interruptible',
  'mutex_lock_killable',
  'down',
  'down_interruptible',
  'copy_from_user',
  'copy_to_user',
  'get_user',
  'put_user',
  'vmalloc',
  'vzalloc',
  'wait_event',
  'wait_event_interruptible',
  'wait_event_timeout',
]);

const ALLOCATION_FUNCS = new Set([
  'kmalloc',
  'kzalloc',
  'kcalloc',
  'krealloc',
  'alloc_pages',
  '__get_free_pages',
]);

function extractCalleeName(callee) {
  if (!callee) return null;
  if (callee.type === 'Identifier') return callee.name;
  if (callee.type === 'MemberExpression' && callee.property) return callee.property.name;
  return null;
}

function stringifyNode(node) {
  if (!node) return '';
  if (node.type === 'Identifier') return node.name;
  if (node.type === 'Literal') return String(node.value);
  if (node.type === 'BinaryExpression') {
    return `${stringifyNode(node.left)} ${node.operator} ${stringifyNode(node.right)}`;
  }
  return JSON.stringify(node);
}

export const rule = {
  id: 'C-SEC-015',
  name: 'Kernel Atomic Context & Sleep Violation',
  cwe: 'CWE-667',
  owasp: 'A08:2026 - Software and Data Integrity Failures',
  cvss: {
    score: 7.9,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:N/I:N/A:H',
  },

  check(ast, context) {
    const findings = [];

    function analyzeFunction(fnNode) {
      const activeAtomicLocks = new Set();
      let rcuDepth = 0;

      walk(fnNode.body, {
        enter(node) {
          if (node !== fnNode.body && (node.type === 'FunctionDeclaration' || node.type === 'FunctionPrototype')) {
            return;
          }

          if (node.type === 'CallExpression') {
            const calleeName = extractCalleeName(node.callee);
            if (!calleeName) return;

            // 1. Lock Acquire
            if (ATOMIC_ACQUIRE_FUNCS.has(calleeName)) {
              if (calleeName.startsWith('rcu_')) {
                rcuDepth++;
              } else {
                const lockArg = node.args && node.args[0] ? stringifyNode(node.args[0]) : calleeName;
                activeAtomicLocks.add(lockArg);
              }
              return;
            }

            // 2. Lock Release
            if (ATOMIC_RELEASE_FUNCS.has(calleeName)) {
              if (calleeName.startsWith('rcu_')) {
                if (rcuDepth > 0) rcuDepth--;
              } else {
                const lockArg = node.args && node.args[0] ? stringifyNode(node.args[0]) : calleeName;
                activeAtomicLocks.delete(lockArg);
                if (activeAtomicLocks.size > 0 && node.args && node.args[0]) {
                  // Fallback match by base identifier if pointer reference &lock vs lock
                  for (const lk of activeAtomicLocks) {
                    if (lk.includes(lockArg) || lockArg.includes(lk)) {
                      activeAtomicLocks.delete(lk);
                      break;
                    }
                  }
                }
              }
              return;
            }

            const inAtomicContext = activeAtomicLocks.size > 0 || rcuDepth > 0;
            if (!inAtomicContext) return;

            // 3. Sleeping function in atomic context
            if (SLEEPING_FUNCS.has(calleeName)) {
              const lockDesc = rcuDepth > 0 ? 'RCU read-side critical section' : `spinlock [${[...activeAtomicLocks].join(', ')}]`;
              findings.push({
                ruleId: 'C-SEC-015',
                ruleName: 'Kernel Atomic Context & Sleep Violation',
                severity: 'HIGH',
                cwe: 'CWE-667',
                line: node.line || fnNode.line,
                column: node.column || 1,
                message: `Blocking/sleeping function '${calleeName}()' invoked within atomic context holding ${lockDesc}. This causes kernel BUG / panic (sleeping in atomic context).`,
                snippet: context.getLineText ? context.getLineText(node.line || fnNode.line) : `${calleeName}(...);`,
                recommendation: `Release the lock prior to calling '${calleeName}()' or use an atomic non-blocking primitive (e.g. GFP_ATOMIC or workqueue delegation).`,
              });
              return;
            }

            // 4. Memory allocation with sleeping flags (GFP_KERNEL) in atomic context
            if (ALLOCATION_FUNCS.has(calleeName)) {
              const argsStr = (node.args || []).map(stringifyNode).join(' ');
              if (argsStr.includes('GFP_KERNEL') && !argsStr.includes('GFP_ATOMIC') && !argsStr.includes('GFP_NOWAIT')) {
                const lockDesc = rcuDepth > 0 ? 'RCU read-side critical section' : `spinlock [${[...activeAtomicLocks].join(', ')}]`;
                findings.push({
                  ruleId: 'C-SEC-015',
                  ruleName: 'Kernel Atomic Context & Sleep Violation',
                  severity: 'HIGH',
                  cwe: 'CWE-667',
                  line: node.line || fnNode.line,
                  column: node.column || 1,
                  message: `Memory allocator '${calleeName}()' called with blocking flag 'GFP_KERNEL' within atomic context holding ${lockDesc}.`,
                  snippet: context.getLineText ? context.getLineText(node.line || fnNode.line) : `${calleeName}(..., GFP_KERNEL);`,
                  recommendation: `Substitute 'GFP_KERNEL' with 'GFP_ATOMIC' or 'GFP_NOWAIT' when allocating memory in atomic or interrupt context.`,
                });
              }
            }
          }
        },
      });
    }

    walk(ast, {
      enter(node) {
        if (node.type === 'FunctionDeclaration' && node.body) {
          analyzeFunction(node);
        }
      },
    });

    return findings;
  },
};
