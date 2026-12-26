// Unified Linux Kernel eBPF Safety, JIT & LSM Hook Coordinator
// Pure Node.js ESM - Zero third-party runtime dependencies

import { EbpfBytecodeVerifier } from './ebpf_bytecode_verifier.mjs';
import { EbpfJitAuditor } from './ebpf_jit_auditor.mjs';
import { EbpfLsmAuditor } from './ebpf_lsm_auditor.mjs';
import { KernelCredAuditor } from './kernel_cred_auditor.mjs';

export class EbpfSafetyEngine {
  constructor(options = {}) {
    this.options = options;
    this.verifier = new EbpfBytecodeVerifier(options);
    this.jitAuditor = new EbpfJitAuditor(options);
    this.lsmAuditor = new EbpfLsmAuditor(options);
    this.credAuditor = new KernelCredAuditor(options);
  }

  /**
   * Run full eBPF verifier, JIT security, LSM hook, and kernel credential audit across AST and bytecode.
   */
  runEbpfAudit(ast, filePath, context = {}) {
    const verifierRes = this.verifier.auditEbpfAst(ast, filePath, context);
    const jitRes = this.jitAuditor.auditAst(ast, filePath, context);
    const lsmRes = this.lsmAuditor.auditLsmAst(ast, filePath, context);
    const credRes = this.credAuditor.auditCredAst(ast, filePath, context);

    const findings = [
      ...verifierRes.findings,
      ...jitRes.findings,
      ...lsmRes.findings,
      ...credRes.findings,
    ];

    return {
      findings,
      summary: {
        totalProgramsAudited: Math.max(
          verifierRes.summary.programsAudited,
          jitRes.summary.auditedPrograms,
          lsmRes.summary.lsmHooksAudited
        ),
        verifierPassedCount: verifierRes.summary.passedCount,
        verifierRejectedCount: verifierRes.summary.rejectedCount,
        jitPrivilegeViolations: jitRes.summary.privilegeViolations,
        unblindedConstantsCount: jitRes.summary.unblindedConstants,
        speculativeJitHazards: jitRes.summary.speculativeHazards,
        lsmHooksAudited: lsmRes.summary.lsmHooksAudited,
        lsmSecurityBypasses: lsmRes.summary.returnCodeViolations + lsmRes.summary.pathTraversalViolations,
        lsmSleepableViolations: lsmRes.summary.sleepableContextViolations,
        lsmSecurityScore: lsmRes.summary.lsmSecurityScore,
        credMutationHazards: credRes.summary.directMutationViolations,
        credNamespaceViolations: credRes.summary.unsafeCapabilityOverrides,
        credentialRiskScore: credRes.summary.credentialRiskScore,
      },
    };
  }

  /**
   * Synthesize safe eBPF packet bounds check C code snippet.
   */
  synthesizePacketBoundsCheck(ptrVar = 'data', dataEndVar = 'data_end', hdrType = 'struct ethhdr') {
    return [
      `/* Automated eBPF Bounds Check Synthesizer */`,
      `if ((void *)(${ptrVar} + sizeof(${hdrType})) > ${dataEndVar}) {`,
      `    return XDP_DROP; /* Safely drop out-of-bounds packet */`,
      `}`,
    ].join('\n');
  }

  /**
   * Synthesize random JIT constant blinding instructions.
   */
  synthesizeConstantBlinding(imm) {
    const uimm = imm >>> 0;
    const randomKey = Math.floor(Math.random() * 0xffffffff) >>> 0;
    const blindedVal = (uimm ^ randomKey) >>> 0;

    return {
      originalImm: uimm,
      blindedVal,
      randomKey,
      cSnippet: `/* BPF_JIT_BLIND_CONSTANTS: Split constant via XOR blinding */\nu32 val = (0x${blindedVal.toString(16)}U ^ 0x${randomKey.toString(16)}U);`,
    };
  }

  /**
   * Synthesize secure sleepable LSM hook template with bpf_d_path and negative errno return.
   */
  synthesizeSecureLsmHook(hookName = 'file_open', targetPrefix = '/etc/shadow') {
    return [
      `/* Safe eBPF LSM Hook: Sleepable Execution & Canonical Path Verification */`,
      `SEC("lsm.s/${hookName}")`,
      `int BPF_PROG(restrict_${hookName}, struct file *file) {`,
      `    char path_buf[256];`,
      `    long ret = bpf_d_path(&file->f_path, path_buf, sizeof(path_buf));`,
      `    if (ret < 0) {`,
      `        return -EPERM; /* Strict negative errno to deny unresolvable path */`,
      `    }`,
      `    if (__builtin_memcmp(path_buf, "${targetPrefix}", sizeof("${targetPrefix}") - 1) == 0) {`,
      `        return -EACCES; /* Safe negative errno denial */`,
      `    }`,
      `    return 0; /* Grant access */`,
      `}`,
    ].join('\n');
  }

  /**
   * Synthesize safe kernel credential modification routine using RCU copy-on-write.
   */
  synthesizeKernelCredUpdate(newUid = 0, newGid = 0) {
    return [
      `/* Safe Kernel Credential Update: RCU Copy-on-Write Lifecycle */`,
      `int update_process_credentials(void) {`,
      `    struct cred *new_cred = prepare_creds();`,
      `    if (!new_cred) {`,
      `        return -ENOMEM;`,
      `    }`,
      `    new_cred->uid.val = ${newUid};`,
      `    new_cred->euid.val = ${newUid};`,
      `    new_cred->gid.val = ${newGid};`,
      `    new_cred->egid.val = ${newGid};`,
      `    return commit_creds(new_cred); /* Atomic RCU commit */`,
      `}`,
    ].join('\n');
  }

  /**
   * Synthesize namespace-scoped LSM capability validation.
   */
  synthesizeScopedLsmCapable() {
    return [
      `/* Safe Scoped Capability LSM Hook */`,
      `SEC("lsm/capable")`,
      `int BPF_PROG(enforce_ns_capable, const struct cred *cred, struct user_namespace *ns, int cap) {`,
      `    /* Verify capability check targets initial user namespace */`,
      `    if (ns != &init_user_ns) {`,
      `        return -EPERM; /* Deny container-scoped pseudo-root privileges */`,
      `    }`,
      `    return 0;`,
      `}`,
    ].join('\n');
  }
}

/**
 * Convenient standalone execution helper.
 */
export function runEbpfSafetyAudit(ast, filePath, context = {}, options = {}) {
  const engine = new EbpfSafetyEngine(options);
  return engine.runEbpfAudit(ast, filePath, context);
}
