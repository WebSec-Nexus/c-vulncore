// Enterprise Hypervisor GPA Aliasing & Confidential Page Size Desync Auditor
// Intel TDX, AMD SEV-SNP, and ARM CCA Private GPA Aliasing & Address Translation Verification
// CWE-682: Incorrect Calculation
// CWE-434: Unrestricted Upload of File with Dangerous Type (Resource Mapping)
// CWE-125: Out-of-bounds Read
// OWASP: A04:2026 - Insecure Design
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';

/**
 * GPA aliasing finding types.
 */
export const GpaAliasingFindingType = {
  GPA_MULTI_MAPPING_ALIAS: 'GPA_MULTI_MAPPING_ALIAS',
  PAGE_SIZE_ALIASING_DESYNC: 'PAGE_SIZE_ALIASING_DESYNC',
  GPA_SHARED_BIT_MASKING_DEFECT: 'GPA_SHARED_BIT_MASKING_DEFECT',
  DOUBLE_ACCEPTANCE_DESYNC: 'DOUBLE_ACCEPTANCE_DESYNC',
};

/**
 * Functions that accept or map GPAs / IPAs in confidential environments.
 */
const GPA_MAP_ACCEPT_FUNCS = new Set([
  'tdx_accept_memory',
  'tdx_accept_page',
  'tdg_mem_page_accept',
  'snp_pvalidate_range',
  'pvalidate',
  'cca_map_ipa',
  'rsi_ipa_state_set',
  'sev_snp_pvalidate_range',
]);

/**
 * Extract simple identifier string from AST expression node.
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

export class GpaAliasingAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Audit AST for hypervisor GPA aliasing and page size desync vulnerabilities.
   * @param {object} ast
   * @param {string} filePath
   * @param {object} context
   * @returns {{ findings: object[], summary: object }}
   */
  auditGpaAliasingAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    let multiMappingViolations = 0;
    let pageSizeDesyncViolations = 0;
    let sharedBitMaskViolations = 0;
    let doubleAcceptViolations = 0;

    if (!ast || !ast.body) {
      return {
        findings,
        summary: {
          totalGpaAliasingViolations: 0,
          multiMappingViolations: 0,
          pageSizeDesyncViolations: 0,
          sharedBitMaskViolations: 0,
          doubleAcceptViolations: 0,
        },
      };
    }

    const functions = ast.body.filter((n) => n.type === 'FunctionDeclaration');

    for (const fn of functions) {
      if (!fn.body) continue;
      const fnLine = fn.line || 1;
      const hasPhysBits = this._fnContainsPhysBitsCheck(fn.body);
      const hasSizeMismatch = this._fnHandlesSizeMismatch(fn.body);
      const hasDoubleAcceptCheck = this._fnChecksAlreadyValidated(fn.body);
      const hasDuplicateGpaCheck = this._fnChecksDuplicateGpa(fn.body);

      walk(fn.body, {
        enter: (node) => {
          const nodeLine = node.line || fnLine;

          // Check 1: GPA Shared Bit Manipulation Flaws (Bitwise masking defects)
          if (node.type === 'BinaryExpression' && (node.operator === '|' || node.operator === '&' || node.operator === '^')) {
            const leftId = extractIdentifier(node.left);
            const rightId = extractIdentifier(node.right);
            const isGpaExpr = (leftId && (leftId.toLowerCase().includes('gpa') || leftId.toLowerCase().includes('ipa') || leftId.toLowerCase().includes('pfn'))) ||
                              (rightId && (rightId.toLowerCase().includes('gpa') || rightId.toLowerCase().includes('ipa') || rightId.toLowerCase().includes('pfn')));

            if (isGpaExpr) {
              const lineIdx = nodeLine - 1;
              const sourceSnippet = (context.lines && lineIdx >= 0 && lineIdx < context.lines.length)
                ? context.lines[lineIdx]
                : (context.source || '');
              const hasHardcodedBit = /1ULL\s*<<\s*(?:51|47)|0x800000000000|0x1000000000000/i.test(sourceSnippet);

              if (hasHardcodedBit && !hasPhysBits) {
                findings.push({
                  ruleId: 'C-SEC-051',
                  title: 'Insecure Hardcoded GPA Shared-Bit Masking Defect',
                  file: filePath,
                  line: nodeLine,
                  column: node.column || 1,
                  cwe: 'CWE-682',
                  owasp: 'A04:2026 - Insecure Design',
                  severity: 'HIGH',
                  findingType: GpaAliasingFindingType.GPA_SHARED_BIT_MASKING_DEFECT,
                  message: `GPA encryption/shared bit toggle uses hardcoded bit position without querying host CPU physical address bits (phys_bits), causing GPA address corruption or unexpected aliasing.`,
                  recommendation: `Derive shared/encryption bit dynamically from CPUID leaf 0x80000008 (phys_bits) or sme_me_mask / tdx_shared_mask to prevent out-of-bounds GPA aliasing.`,
                });
                sharedBitMaskViolations++;
              }
            }
          }

          // Check 2: Page Size Aliasing Desync in PVALIDATE or TDG_MEM_PAGE_ACCEPT
          if (node.type === 'CallExpression') {
            const callee = extractIdentifier(node.callee);
            if (callee && (callee === 'pvalidate' || callee === 'snp_pvalidate_page' || callee === 'tdg_mem_page_accept')) {
              if (!hasSizeMismatch) {
                findings.push({
                  ruleId: 'C-SEC-051',
                  title: 'Confidential Page Size Desync & Unhandled Granule Mismatch',
                  file: filePath,
                  line: nodeLine,
                  column: node.column || 1,
                  cwe: 'CWE-125',
                  owasp: 'A04:2026 - Insecure Design',
                  severity: 'HIGH',
                  findingType: GpaAliasingFindingType.PAGE_SIZE_ALIASING_DESYNC,
                  message: `Confidential page validation call '${callee}' omits handling for page size mismatch (e.g. 2MB RMP entry vs 4KB guest validation), leading to unvalidated GPA sub-page aliasing.`,
                  recommendation: `Check for PVALIDATE_FAIL_SIZEMISMATCH / TDX_PAGE_SIZE_MISMATCH and trigger split_rmp_entry() or fallback sub-granule page acceptance loop.`,
                });
                pageSizeDesyncViolations++;
              }

              // Check 3: Double Acceptance / Already Validated Status Ignored
              if (!hasDoubleAcceptCheck) {
                findings.push({
                  ruleId: 'C-SEC-051',
                  title: 'Double Acceptance Desynchronization & Unvalidated Prior State',
                  file: filePath,
                  line: nodeLine,
                  column: node.column || 1,
                  cwe: 'CWE-434',
                  owasp: 'A04:2026 - Insecure Design',
                  severity: 'MEDIUM',
                  findingType: GpaAliasingFindingType.DOUBLE_ACCEPTANCE_DESYNC,
                  message: `Call to '${callee}' does not verify if GPA was already accepted/validated, risking state machine confusion or guest RMP corruption.`,
                  recommendation: `Assert that return code is not PVALIDATE_ALREADY_VALIDATED or TDX_PAGE_ALREADY_ACCEPTED without explicit re-validation intent.`,
                });
                doubleAcceptViolations++;
              }
            }

            // Check 4: Multi-Mapping GPA Aliasing in Range Acceptance
            if (callee && (callee === 'tdx_accept_memory' || callee === 'sev_snp_pvalidate_range' || callee === 'cca_map_ipa_range')) {
              if (!hasDuplicateGpaCheck) {
                findings.push({
                  ruleId: 'C-SEC-051',
                  title: 'Hypervisor Multi-Mapping GPA Aliasing Hazard',
                  file: filePath,
                  line: nodeLine,
                  column: node.column || 1,
                  cwe: 'CWE-682',
                  owasp: 'A04:2026 - Insecure Design',
                  severity: 'HIGH',
                  findingType: GpaAliasingFindingType.GPA_MULTI_MAPPING_ALIAS,
                  message: `Batch GPA range mapping '${callee}' maps memory range without checking for GPA overlap or prior alias in guest physical address map.`,
                  recommendation: `Validate that target GPA range [start, end) has no overlapping active allocations in guest page tables before acceptance.`,
                });
                multiMappingViolations++;
              }
            }
          }
        },
      });
    }

    return {
      findings,
      summary: {
        totalGpaAliasingViolations: findings.length,
        multiMappingViolations,
        pageSizeDesyncViolations,
        sharedBitMaskViolations,
        doubleAcceptViolations,
      },
    };
  }

  _fnContainsPhysBitsCheck(body) {
    let found = false;
    walk(body, {
      enter(node) {
        const ids = extractAllIdentifiers(node);
        for (const id of ids) {
          const lower = id.toLowerCase();
          if (
            lower.includes('phys_bits') ||
            lower.includes('x86_phys_bits') ||
            lower.includes('boot_cpu_data') ||
            lower.includes('get_cpu_phys_bits') ||
            lower.includes('cc_mask')
          ) {
            found = true;
          }
        }
      },
    });
    return found;
  }

  _fnHandlesSizeMismatch(body) {
    let handled = false;
    walk(body, {
      enter(node) {
        const ids = extractAllIdentifiers(node);
        for (const id of ids) {
          const upper = id.toUpperCase();
          if (
            upper.includes('SIZEMISMATCH') ||
            upper.includes('PAGE_SIZE_MISMATCH') ||
            upper.includes('SPLIT_RMP') ||
            upper.includes('SPLIT_PAGE')
          ) {
            handled = true;
          }
        }
      },
    });
    return handled;
  }

  _fnChecksAlreadyValidated(body) {
    let checked = false;
    walk(body, {
      enter(node) {
        const ids = extractAllIdentifiers(node);
        for (const id of ids) {
          const upper = id.toUpperCase();
          if (
            upper.includes('ALREADY_VALIDATED') ||
            upper.includes('ALREADY_ACCEPTED') ||
            upper.includes('PAGE_ALREADY_ACCEPTED')
          ) {
            checked = true;
          }
        }
      },
    });
    return checked;
  }

  _fnChecksDuplicateGpa(body) {
    let checked = false;
    walk(body, {
      enter(node) {
        if (node.type === 'CallExpression') {
          const callee = extractIdentifier(node.callee);
          if (callee) {
            const lower = callee.toLowerCase();
            if (
              lower.includes('check_gpa_overlap') ||
              lower.includes('is_gpa_mapped') ||
              lower.includes('validate_gpa_range') ||
              lower.includes('check_alias') ||
              lower.includes('has_gpa_collision')
            ) {
              checked = true;
            }
          }
        }
      },
    });
    return checked;
  }
}
