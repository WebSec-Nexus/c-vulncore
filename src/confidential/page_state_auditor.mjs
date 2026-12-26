// Enterprise Hypervisor-Level Confidential Computing & Page State Auditor
// AMD SEV-SNP, Intel TDX, and ARM CCA Memory Isolation & Enclave Boundary Verification
// CWE-119: Improper Restriction of Operations within Bounds of Memory
// CWE-668: Exposure of Resource to Wrong Sphere
// OWASP: A04:2026 - Insecure Design & A05:2026 - Security Misconfiguration
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';

/**
 * Confidential computing page state finding types.
 */
export const PageStateFindingType = {
  SEV_SNP_UNVALIDATED_PAGE: 'SEV_SNP_UNVALIDATED_PAGE',
  SEV_SNP_UNCHECKED_PVALIDATE: 'SEV_SNP_UNCHECKED_PVALIDATE',
  TDX_UNACCEPTED_PAGE: 'TDX_UNACCEPTED_PAGE',
  TDX_UNCHECKED_ACCEPT: 'TDX_UNCHECKED_ACCEPT',
  ARM_CCA_UNACCEPTED_RIPAS: 'ARM_CCA_UNACCEPTED_RIPAS',
  SHARED_PRIVATE_PAGE_CONFUSION: 'SHARED_PRIVATE_PAGE_CONFUSION',
};

/**
 * Enclave Architecture Types.
 */
export const EnclaveArchType = {
  SEV_SNP: 'SEV_SNP',
  INTEL_TDX: 'INTEL_TDX',
  ARM_CCA: 'ARM_CCA',
  HYBRID: 'HYBRID',
  GENERIC: 'GENERIC',
};

/**
 * Page allocation and mapping functions indicative of confidential VM memory setup.
 */
const PAGE_ALLOC_FUNCS = new Set([
  'alloc_pages',
  'alloc_page',
  'vmalloc',
  'get_free_page',
  'get_free_pages',
  'ioremap_encrypted',
  'early_ioremap',
  'mmap_private',
  'snp_alloc_page',
  'tdx_alloc_page',
  'cca_alloc_page',
]);

/**
 * Hypervisor interaction / VM exit primitives.
 */
const HYPERCALL_FUNCS = new Set([
  'vmmcall',
  'vmcall',
  'kvm_hypercall',
  'tdcall',
  'tdg_vp_vmcall',
  'rsi_host_call',
  'outb',
  'outw',
  'outl',
  'mmio_write',
  'mmio_write32',
  'mmio_write64',
  'virtqueue_add_outbuf',
]);

/**
 * Extract simple identifier string from an AST expression node.
 */
function extractIdentifier(node) {
  if (!node) return null;
  if (node.type === 'Identifier') return node.name;
  if (node.type === 'MemberExpression') {
    const obj = extractIdentifier(node.object);
    const prop = extractIdentifier(node.property);
    return obj && prop ? `${obj}.${prop}` : prop || obj;
  }
  if (node.type === 'UnaryExpression') {
    return extractIdentifier(node.argument);
  }
  if (node.type === 'CastExpression') {
    return extractIdentifier(node.expression);
  }
  return null;
}

/**
 * Extract all identifiers from an AST subtree.
 */
function extractAllIdentifiers(node) {
  const ids = new Set();
  if (!node) return ids;
  walk(node, {
    enter(child) {
      if (child.type === 'Identifier' && child.name) {
        ids.add(child.name);
      }
    },
  });
  return ids;
}

export class PageStateAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Audit an entire AST for confidential page state and isolation vulnerabilities.
   * @param {object} ast
   * @param {string} filePath
   * @param {object} context
   * @returns {{ findings: object[], summary: object }}
   */
  auditPageStateAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    let sevSnpViolations = 0;
    let tdxViolations = 0;
    let ccaViolations = 0;
    let boundaryViolations = 0;

    if (!ast || !ast.body) {
      return {
        findings,
        summary: {
          totalPageStateViolations: 0,
          sevSnpViolations: 0,
          tdxViolations: 0,
          ccaViolations: 0,
          boundaryViolations: 0,
        },
      };
    }

    const functions = ast.body.filter((node) => node.type === 'FunctionDeclaration');

    for (const fn of functions) {
      const fnName = fn.name || 'anonymous_function';
      const fnLine = fn.line || 1;
      const fnCode = context.source || '';

      // Analyze page state management inside this function
      this._auditFunctionPageState(fn, filePath, context, findings, (type) => {
        if (type === PageStateFindingType.SEV_SNP_UNVALIDATED_PAGE || type === PageStateFindingType.SEV_SNP_UNCHECKED_PVALIDATE) {
          sevSnpViolations++;
        } else if (type === PageStateFindingType.TDX_UNACCEPTED_PAGE || type === PageStateFindingType.TDX_UNCHECKED_ACCEPT) {
          tdxViolations++;
        } else if (type === PageStateFindingType.ARM_CCA_UNACCEPTED_RIPAS) {
          ccaViolations++;
        } else if (type === PageStateFindingType.SHARED_PRIVATE_PAGE_CONFUSION) {
          boundaryViolations++;
        }
      });
    }

    return {
      findings,
      summary: {
        totalPageStateViolations: findings.length,
        sevSnpViolations,
        tdxViolations,
        ccaViolations,
        boundaryViolations,
      },
    };
  }

  /**
   * Internal function-level auditor.
   */
  _auditFunctionPageState(fn, filePath, context, findings, onFindingCount) {
    if (!fn.body || !Array.isArray(fn.body.body)) return;

    const stmts = fn.body.body;
    const fnName = fn.name || '';
    const isSnpContext = /snp|sev|rmp/i.test(fnName) || /snp|sev|rmp/i.test(filePath) || /PVALIDATE|RMP_PG_SIZE/i.test(context.source || '');
    const isTdxContext = /tdx|tdg|tdcall/i.test(fnName) || /tdx/i.test(filePath) || /TDG_MEM_PAGE_ACCEPT|TDX_SUCCESS/i.test(context.source || '');
    const isCcaContext = /cca|realm|rsi/i.test(fnName) || /cca|realm/i.test(filePath) || /RSI_IPA_STATE/i.test(context.source || '');

    // Track allocated private page pointers
    const allocatedPages = new Map(); // varName -> { allocNode, validated: boolean, line }
    const sharedDecryptedVars = new Set(); // variables converted to shared DMA

    // Helper: traverse statements linearly to inspect call ordering & return checks
    for (let i = 0; i < stmts.length; i++) {
      const stmt = stmts[i];

      // 1. Detect Variable Declarations with Page Allocation
      const decls = stmt.declarators || stmt.declarations;
      if (stmt.type === 'VariableDeclaration' && Array.isArray(decls)) {
        for (const decl of decls) {
          const varName = decl.name || (decl.id ? decl.id.name : null);
          if (!varName) continue;

          if (decl.init && decl.init.type === 'CallExpression') {
            const callee = extractIdentifier(decl.init.callee);
            if (PAGE_ALLOC_FUNCS.has(callee) || /alloc.*page|ioremap_encrypted|mmap_private/i.test(callee || '')) {
              allocatedPages.set(varName, {
                allocNode: decl,
                validated: false,
                line: stmt.line || decl.init.line || fn.line,
                callee,
              });
            }
          }
        }
      }

      // 2. Detect Assignment with Page Allocation
      if (stmt.type === 'ExpressionStatement' && stmt.expression?.type === 'AssignmentExpression') {
        const assign = stmt.expression;
        const leftName = extractIdentifier(assign.left);
        if (leftName && assign.right?.type === 'CallExpression') {
          const callee = extractIdentifier(assign.right.callee);
          if (PAGE_ALLOC_FUNCS.has(callee) || /alloc.*page|ioremap_encrypted|mmap_private/i.test(callee || '')) {
            allocatedPages.set(leftName, {
              allocNode: assign,
              validated: false,
              line: stmt.line || assign.line || fn.line,
              callee,
            });
          }
        }
      }

      // 3. Detect Shared Memory Conversions (e.g. set_memory_decrypted, swiotlb_alloc, tdx_make_shared)
      walk(stmt, {
        enter(node) {
          if (node.type === 'CallExpression') {
            const callee = extractIdentifier(node.callee);
            const args = node.args || node.arguments || [];
            if (/set_memory_decrypted|swiotlb_alloc|make_shared|dma_alloc|rsi_ipa_shared/i.test(callee || '')) {
              if (args.length > 0) {
                const argName = extractIdentifier(args[0]);
                if (argName) sharedDecryptedVars.add(argName);
              }
            }
          }
        },
      });

      // 4. Detect PVALIDATE / Acceptance Calls and verify whether return codes are checked
      walk(stmt, {
        enter(node) {
          if (node.type === 'CallExpression') {
            const callee = extractIdentifier(node.callee);
            const args = node.args || node.arguments || [];

            // AMD SEV-SNP: pvalidate
            if (callee === 'pvalidate' || callee === 'snp_pvalidate' || /pvalidate/i.test(callee || '')) {
              const pageArg = args.length > 0 ? extractIdentifier(args[0]) : null;
              if (pageArg && allocatedPages.has(pageArg)) {
                allocatedPages.get(pageArg).validated = true;
              } else if (allocatedPages.size > 0) {
                // Mark all currently tracked pages validated if generic call
                for (const p of allocatedPages.values()) p.validated = true;
              }

              // Check if return code is verified:
              // If this CallExpression is directly wrapped by an ExpressionStatement (stmt.expression === node),
              // then the return value is discarded!
              if (stmt.type === 'ExpressionStatement' && stmt.expression === node) {
                findings.push({
                  ruleId: 'C-SEC-030',
                  title: 'Confidential VM Unchecked PVALIDATE Return Code (SEV-SNP)',
                  severity: 'HIGH',
                  cwe: 'CWE-119',
                  owasp: 'A04:2026 - Insecure Design',
                  pageViolationType: PageStateFindingType.SEV_SNP_UNCHECKED_PVALIDATE,
                  enclaveArch: EnclaveArchType.SEV_SNP,
                  line: node.line || stmt.line || fn.line,
                  message: `AMD SEV-SNP 'pvalidate()' return code is discarded without status checking. If validation fails (e.g. page already validated or RMP permission fault), guest execution continues with corrupt or unvalidated page state.`,
                  callee,
                  remediation: `Verify pvalidate() return code against 0 (PVALIDATE_SUCCESS) and terminate or handle RMP error on non-zero result.`,
                });
                onFindingCount(PageStateFindingType.SEV_SNP_UNCHECKED_PVALIDATE);
              }
            }

            // Intel TDX: tdg_mem_page_accept / tdx_accept_memory
            if (callee === 'tdg_mem_page_accept' || callee === 'tdx_accept_memory' || (callee === 'tdcall' && /TDG_MEM_PAGE_ACCEPT/i.test(JSON.stringify(args)))) {
              const pageArg = args.length > 0 ? extractIdentifier(args[0]) : null;
              if (pageArg && allocatedPages.has(pageArg)) {
                allocatedPages.get(pageArg).validated = true;
              } else if (allocatedPages.size > 0) {
                for (const p of allocatedPages.values()) p.validated = true;
              }

              if (stmt.type === 'ExpressionStatement' && stmt.expression === node) {
                findings.push({
                  ruleId: 'C-SEC-030',
                  title: 'Confidential VM Unchecked Memory Page Acceptance (Intel TDX)',
                  severity: 'HIGH',
                  cwe: 'CWE-119',
                  owasp: 'A04:2026 - Insecure Design',
                  pageViolationType: PageStateFindingType.TDX_UNCHECKED_ACCEPT,
                  enclaveArch: EnclaveArchType.INTEL_TDX,
                  line: node.line || stmt.line || fn.line,
                  message: `Intel TDX page accept primitive '${callee}()' called without return code verification. Unaccepted private pages trigger immediate #VE or host access faults.`,
                  callee,
                  remediation: `Assert '${callee}() == TDX_SUCCESS' and panic or allocate fallback on page acceptance failure.`,
                });
                onFindingCount(PageStateFindingType.TDX_UNCHECKED_ACCEPT);
              }
            }

            // ARM CCA: rsi_ipa_state_set
            if (callee === 'rsi_ipa_state_set' || /rsi_ipa_state/i.test(callee || '')) {
              if (stmt.type === 'ExpressionStatement' && stmt.expression === node) {
                findings.push({
                  ruleId: 'C-SEC-030',
                  title: 'Confidential VM Unchecked Realm IPA State Transition (ARM CCA)',
                  severity: 'HIGH',
                  cwe: 'CWE-119',
                  owasp: 'A04:2026 - Insecure Design',
                  pageViolationType: PageStateFindingType.ARM_CCA_UNACCEPTED_RIPAS,
                  enclaveArch: EnclaveArchType.ARM_CCA,
                  line: node.line || stmt.line || fn.line,
                  message: `ARM CCA 'rsi_ipa_state_set()' called without status validation. Unverified RIPAS transitions cause Granule Protection Checks (GPC) faults.`,
                  callee,
                  remediation: `Check rsi_ipa_state_set() return status and verify target IPA is in RIPAS_RAM before access.`,
                });
                onFindingCount(PageStateFindingType.ARM_CCA_UNACCEPTED_RIPAS);
              }
            }

            // 5. Shared vs Private Memory Pointer Confusion in Hypercalls
            if (HYPERCALL_FUNCS.has(callee) || /hypercall|vmmcall|vmcall|outb/i.test(callee || '')) {
              if (args.length > 0) {
                for (const arg of args) {
                  const argId = extractIdentifier(arg);
                  if (argId) {
                    const isPrivateName = /priv|secret|enclave_mem|guest_private|enc_buf/i.test(argId);
                    const isAllocatedPrivate = allocatedPages.has(argId);
                    const isConvertedToShared = sharedDecryptedVars.has(argId) || /shared|decrypted|dma|swiotlb/i.test(argId);

                    if ((isPrivateName || isAllocatedPrivate) && !isConvertedToShared) {
                      findings.push({
                        ruleId: 'C-SEC-030',
                        title: 'Confidential VM Shared/Private Memory Aliasing in Hypercall',
                        severity: 'HIGH',
                        cwe: 'CWE-668',
                        owasp: 'A04:2026 - Insecure Design',
                        pageViolationType: PageStateFindingType.SHARED_PRIVATE_PAGE_CONFUSION,
                        enclaveArch: isTdxContext ? EnclaveArchType.INTEL_TDX : isCcaContext ? EnclaveArchType.ARM_CCA : EnclaveArchType.SEV_SNP,
                        line: node.line || stmt.line || fn.line,
                        message: `Private confidential memory buffer '${argId}' passed directly into hypervisor exit '${callee}()' without shared memory conversion or bounce buffering. Host hypervisor cannot read encrypted memory or will trigger RMP/EPT violation.`,
                        callee,
                        bufferName: argId,
                        remediation: `Allocate a shared DMA bounce buffer via set_memory_decrypted() or swiotlb before passing data to hypercalls.`,
                      });
                      onFindingCount(PageStateFindingType.SHARED_PRIVATE_PAGE_CONFUSION);
                    }
                  }
                }
              }
            }
          }
        },
      });
    }

    // After scanning all statements in the function:
    // If an allocated page was NEVER validated and we are in an SNP or TDX or CCA function, flag unvalidated page
    for (const [varName, info] of allocatedPages.entries()) {
      if (!info.validated) {
        if (isSnpContext) {
          findings.push({
            ruleId: 'C-SEC-030',
            title: 'Confidential VM Unvalidated Page State (AMD SEV-SNP)',
            severity: 'HIGH',
            cwe: 'CWE-119',
            owasp: 'A04:2026 - Insecure Design',
            pageViolationType: PageStateFindingType.SEV_SNP_UNVALIDATED_PAGE,
            enclaveArch: EnclaveArchType.SEV_SNP,
            line: info.line,
            varName,
            message: `AMD SEV-SNP private page '${varName}' allocated via '${info.callee}()' but accessed without preceding 'pvalidate()' invocation. Accessing unvalidated pages causes RMP page faults or guest termination.`,
            remediation: `Execute 'pvalidate(page_to_virt(${varName}), RMP_PG_SIZE_4K, 1)' before referencing private guest pages.`,
          });
          onFindingCount(PageStateFindingType.SEV_SNP_UNVALIDATED_PAGE);
        } else if (isTdxContext) {
          findings.push({
            ruleId: 'C-SEC-030',
            title: 'Confidential VM Unaccepted Private Memory (Intel TDX)',
            severity: 'HIGH',
            cwe: 'CWE-119',
            owasp: 'A04:2026 - Insecure Design',
            pageViolationType: PageStateFindingType.TDX_UNACCEPTED_PAGE,
            enclaveArch: EnclaveArchType.INTEL_TDX,
            line: info.line,
            varName,
            message: `Intel TDX private page '${varName}' allocated via '${info.callee}()' without calling 'tdg_mem_page_accept()'. TDX guests must accept private memory before read/write operations.`,
            remediation: `Invoke 'tdg_mem_page_accept(gpa)' and verify TDX_SUCCESS before accessing allocated memory.`,
          });
          onFindingCount(PageStateFindingType.TDX_UNACCEPTED_PAGE);
        }
      }
    }
  }
}
