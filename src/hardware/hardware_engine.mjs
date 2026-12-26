// Hardware-Assisted Memory Safety & Capability Unified Engine
// Coordinates ARMv8.5-A MTE and CHERI architectural safety audits
// Zero external runtime dependencies - pure Node.js ESM

import { MteAuditor, MteFindingType } from './mte_auditor.mjs';
import { CheriAuditor, CheriFindingType } from './cheri_auditor.mjs';
import { parse } from '../core/c_ast_parser.mjs';

export const HardwareArchType = {
  ARM_MTE: 'ARM_MTE',
  CHERI: 'CHERI',
  HYBRID: 'HYBRID',
  GENERIC: 'GENERIC',
};

export class HardwareSafetyEngine {
  constructor(options = {}) {
    this.options = options;
    this.mteAuditor = new MteAuditor(options);
    this.cheriAuditor = new CheriAuditor(options);
  }

  detectHardwareArch(source) {
    if (!source) return HardwareArchType.GENERIC;
    const isMte = this.mteAuditor.isMteContext(source);
    const isCheri = this.cheriAuditor.isCheriContext(source);
    if (isMte && isCheri) return HardwareArchType.HYBRID;
    if (isMte) return HardwareArchType.ARM_MTE;
    if (isCheri) return HardwareArchType.CHERI;
    return HardwareArchType.GENERIC;
  }

  auditAst(ast, filePath = 'anonymous.c', context = {}) {
    const source = context.source || (ast && ast.source) || '';
    const arch = this.detectHardwareArch(source);

    let mteFindings = [];
    let cheriFindings = [];
    let mteSummary = { mteActive: false, violationsCount: 0 };
    let cheriSummary = { cheriActive: false, violationsCount: 0 };

    if (!this.options.cheriOnly) {
      const res = this.mteAuditor.auditMteAst(ast, filePath, context);
      mteFindings = res.findings || [];
      mteSummary = res.summary || mteSummary;
    }

    if (!this.options.mteOnly) {
      const res = this.cheriAuditor.auditCheriAst(ast, filePath, context);
      cheriFindings = res.findings || [];
      cheriSummary = res.summary || cheriSummary;
    }

    const allFindings = [...mteFindings, ...cheriFindings];

    return {
      findings: allFindings,
      mteFindings,
      cheriFindings,
      hardwareArch: arch,
      summary: {
        arch,
        mteActive: mteSummary.mteActive,
        cheriActive: cheriSummary.cheriActive,
        mteViolations: mteFindings.length,
        cheriViolations: cheriFindings.length,
        totalHardwareViolations: allFindings.length,
      },
    };
  }

  auditSource(source, filePath = 'anonymous.c') {
    const ast = parse(source);
    return this.auditAst(ast, filePath, { source });
  }
}

export function runHardwareSafetyAudit(ast, filePath, options = {}) {
  const engine = new HardwareSafetyEngine(options);
  return engine.auditAst(ast, filePath, options);
}
