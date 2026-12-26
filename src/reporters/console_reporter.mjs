// Enterprise Terminal ASCII Color Reporter
// Zero external runtime dependencies - pure Node.js ESM

export function formatConsoleReport(findings, summary = {}) {
  const lines = [];
  lines.push('\n' + '='.repeat(84));
  lines.push('  c-vulncore: Enterprise C/C++ AST SAST & Supply Chain (SCA) Security Report');
  lines.push('='.repeat(84));

  if (findings.length === 0) {
    lines.push('\n  [PASS] 0 security vulnerabilities or vulnerable dependencies detected.\n');
    lines.push('='.repeat(84));
    return lines.join('\n');
  }

  lines.push(`\n  Total Findings: ${findings.length}`);
  if (summary.triage) {
    const t = summary.triage;
    lines.push(
      `  Triage Priority: P1-Immediate: ${t.p1Count} | P2-High: ${t.p2Count} | P3-Defense: ${t.p3Count} | P4-Low/Dead: ${t.p4Count}`
    );
    lines.push(`  Average Exploitability Likelihood: ${t.averageExploitability} / 10.0`);
  }
  if (summary.crossVerification) {
    const cv = summary.crossVerification;
    lines.push(
      `  IR Cross-Verification: Confirmed: ${cv.confirmedInIr} | Optimized Out: ${cv.optimizedOutInIr} | Binary Only: ${cv.binaryOnly}`
    );
  }
  if (summary.formalVerification) {
    const fv = summary.formalVerification;
    lines.push(
      `  Formal Verification (SMT): Proven Safe: ${fv.provenSafe} | Proven Vulnerable: ${fv.provenVulnerable} | Unbounded: ${fv.unbounded}`
    );
  }
  if (summary.fuzzing) {
    const fz = summary.fuzzing;
    lines.push(
      `  Differential Fuzzing: Functions: ${fz.functionsFuzzed} | Corpus: ${fz.totalCorpus} | Divergent Crashes: ${fz.divergentCrashes} | Sanitizer Confirmed: ${fz.sanitizerConfirmed}`
    );
  }
  if (summary.hardwareSafety) {
    const hw = summary.hardwareSafety;
    lines.push(
      `  Hardware Safety (MTE/CHERI): MTE Violations: ${hw.mteViolations} | CHERI Violations: ${hw.cheriViolations} | Total: ${hw.totalHardwareViolations}`
    );
  }
  if (summary.hotpatch) {
    const hp = summary.hotpatch;
    lines.push(
      `  Binary Hotpatching: Synthesized Patches: ${hp.synthesizedPatches} | Trampolines: ${hp.trampolinesGenerated} | Invariant Violations: ${hp.patchViolations} | Arch: ${hp.targetArch}`
    );
  }
  if (summary.speculation) {
    const sp = summary.speculation;
    lines.push(
      `  Microarchitectural Speculation: Spectre-v1 Gadgets: ${sp.spectreV1Gadgets} | Cache Timing Leaks: ${sp.cacheTimingLeaks} | Store Bypass (SSB): ${sp.storeBypassLeaks} | Total: ${sp.totalViolations}`
    );
  }
  if (summary.ebpf) {
    const eb = summary.ebpf;
    const lsmPart = (eb.lsmHooksAudited || eb.lsmSecurityBypasses || eb.credMutationHazards)
      ? ` | LSM Hooks: ${eb.lsmHooksAudited || 0} | LSM Bypasses: ${eb.lsmSecurityBypasses || 0} | Cred Races: ${eb.credMutationHazards || 0}`
      : '';
    lines.push(
      `  Kernel eBPF & JIT Verifier: Programs: ${eb.totalProgramsAudited} | Passed: ${eb.verifierPassedCount} | Rejected: ${eb.verifierRejectedCount} | Privilege Violations: ${eb.jitPrivilegeViolations} | Unblinded Constants: ${eb.unblindedConstantsCount}${lsmPart}`
    );
  }
  if (summary.crypto) {
    const cr = summary.crypto;
    const dfa = cr.dfaSimulation || {};
    lines.push(
      `  Cryptographic & Fault Safety: Constant-Time Leaks: ${cr.constantTimeLeaks} | Fault Injection Violations: ${cr.faultInjectionViolations} | Glitch Resilience: ${dfa.glitchResilienceScore ?? 100}% (Simulated: ${dfa.simulatedFaults ?? 0})`
    );
  }
  if (summary.confidential) {
    const cf = summary.confidential;
    lines.push(
      `  Confidential Computing: Enclave Violations: ${cf.totalConfidentialViolations} | Page State Defects: ${cf.pageStateViolations} | Attestation Defects: ${cf.attestationViolations} (Arch: ${cf.enclaveArch || 'ALL'})`
    );
  }
  if (summary.pqc) {
    const pq = summary.pqc;
    lines.push(
      `  Post-Quantum Cryptography: PQC Violations: ${pq.totalPqcViolations} | Migration Deprecations: ${pq.pqcMigrationViolations} | Lattice NTT Timing Leaks: ${pq.latticeNttViolations} (Scheme: ${pq.pqcScheme || 'ALL'})`
    );
  }
  if (summary.enclave) {
    const enc = summary.enclave;
    lines.push(
      `  Enclave Transient & Controlled-Channel: Enclave Violations: ${enc.totalEnclaveViolations} | AEP Leakage: ${enc.aepLeakageViolations} | TrustZone SMC Defects: ${enc.trustzoneTransitionViolations} (Model: ${enc.enclaveModel || 'ALL'})`
    );
  }
  if (summary.qkd) {
    const qk = summary.qkd;
    lines.push(
      `  QKD & Photonic Security: Total Violations: ${qk.totalQkdPhotonicViolations} | Reconciliation Leaks: ${qk.reconciliationLeakViolations || 0} | PA Defects: ${qk.privacyAmplificationViolations || 0} | CV-QKD LO Flaws: ${qk.loIntensityViolations || 0} | Excess Noise: ${qk.excessNoiseThresholdViolations || 0} | QBER Bypasses: ${qk.qberAbortViolations || 0} (Scheme: ${qk.qkdProtocol || 'ALL'})`
    );
  }
  if (summary.neural) {
    const nu = summary.neural;
    lines.push(
      `  Neural Weights & AI Sandbox: Total Violations: ${nu.totalNeuralAiViolations} | Tensor Dim Overflows: ${nu.tensorDimOverflowViolations} | Sandbox Escapes: ${nu.aiSandboxViolations} (Framework: ${nu.aiFramework || 'ALL'})`
    );
  }
  if (summary.microcode) {
    const mc = summary.microcode;
    lines.push(
      `  Microcode Fault & BootROM: Total Violations: ${mc.totalMicrocodeBootromViolations} | Microcode Faults: ${mc.microcodeFaultViolations} | BootROM Glitch: ${mc.bootromGlitchViolations} (Arch: ${mc.detectedArch || 'ALL'}, GVS: ${mc.glitchVulnerabilityScore})`
    );
  }
  if (summary.gpu) {
    const g = summary.gpu;
    lines.push(
      `  GPU & Heterogeneous Bounds: Total Violations: ${g.totalGpuViolations} | Bounds Overflows: ${g.sharedBoundsOverflows} | Race Hazards: ${g.unsynchronizedSharedHazards} | Subgroup Leaks: ${g.subgroupLeakViolations} (Framework: ${g.detectedFramework || 'ALL'})`
    );
  }
  if (summary.zk) {
    const z = summary.zk;
    lines.push(
      `  ZK Circuit & Constraints: Total Violations: ${z.totalZkViolations} | Under-Constrained Div: ${z.underconstrainedDivisions} | Unconstrained Gates: ${z.unconstrainedGates} | Witness Desync: ${z.witnessConstraintDesyncs} (Framework: ${z.detectedFramework || 'ALL'})`
    );
  }
  if (summary.rot) {
    const r = summary.rot;
    lines.push(
      `  Hardware Root-of-Trust & TPM 2.0: Total Violations: ${r.totalRotViolations} | Bus Interceptions: ${r.busInterceptionViolations} | TPM State Desyncs: ${r.tpmStateViolations} (Protocol: ${r.rotProtocol || 'ALL'})`
    );
  }
  if (summary.shs) {
    const s = summary.shs;
    lines.push(
      `  Stateful Hash-Based Signatures (LMS/XMSS): Total Violations: ${s.totalShsViolations} | OTS Key Reuse: ${s.otsKeyReuseViolations} | State Persistence Races: ${s.statePersistenceViolations} (Scheme: ${s.shsScheme || 'ALL'})`
    );
  }
  if (summary.cxl) {
    const c = summary.cxl;
    lines.push(
      `  PCIe CXL Coherent Memory & Link Encryption: Total Violations: ${c.totalCxlViolations} | Cache Invalidation: ${c.cacheInvalidationViolations} | PCIe IDE Key Desyncs: ${c.pcieIdeKeyDesyncViolations} (Protocol: ${c.cxlProtocol || 'ALL'})`
    );
  }
  if (summary.ucie) {
    const u = summary.ucie;
    lines.push(
      `  Silicon Die-to-Die UCIe Chiplet Safety: Total Violations: ${u.totalUcieViolations} | Link Encryption & Replay: ${u.ucieLinkViolations} | Multi-Die Attestation & Debug: ${u.dieAttestationViolations} (Protocol: ${u.ucieProtocol || 'ALL'})`
    );
  }
  if (summary.neuromorphic) {
    const n = summary.neuromorphic;
    lines.push(
      `  Neuromorphic & Synaptic Memristor Safety: Total Violations: ${n.totalNeuromorphicViolations} | Spike Overflow & Refractory: ${n.spikeViolations} | Memristor Drift & STDP: ${n.memristorViolations} (Model: ${n.neuromorphicModel || 'ALL'})`
    );
  }
  lines.push('');

  for (let i = 0; i < findings.length; i++) {
    const f = findings[i];
    const sev = f.cvss?.severity || f.severity || 'MEDIUM';
    const score = f.cvss?.score ? `(${f.cvss.score})` : '';
    const loc = f.file ? `${f.file}:${f.line}` : `line ${f.line}`;
    const triageBadge = f.triage?.badge ? ` [${f.triage.badge} | Exploit: ${f.exploitability?.score}/10.0]` : '';
    let cvBadge = '';
    if (f.crossVerification) {
      if (f.crossVerification.status === 'CONFIRMED_IN_IR') cvBadge = ' [CONFIRMED IN IR]';
      else if (f.crossVerification.status === 'OPTIMIZED_OUT_IN_IR') cvBadge = ' [OPTIMIZED OUT]';
      else if (f.crossVerification.status === 'BINARY_ONLY') cvBadge = ' [BINARY ONLY]';
    }
    let formalBadge = '';
    if (f.formalVerification) {
      if (f.formalVerification.status === 'PROVEN_VULNERABLE') {
        formalBadge = ' [SMT: COUNTEREXAMPLE]';
      } else if (f.formalVerification.status === 'PROVEN_SAFE') {
        formalBadge = ' [SMT: PROVEN SAFE]';
      }
    }
    let fuzzBadge = '';
    if (f.sanitizerVerdict) {
      fuzzBadge = ` [FUZZ: ${f.sanitizerVerdict === 'CONFIRMED_BY_ASAN' ? 'ASAN CRASH' : 'UBSAN TRAP'}]`;
    }
    let hwBadge = '';
    if (f.mteViolationType) {
      hwBadge = ` [MTE: ${f.mteViolationType}]`;
    } else if (f.cheriViolationType) {
      hwBadge = ` [CHERI: ${f.cheriViolationType}]`;
    }
    let specBadge = '';
    if (f.speculationType) {
      specBadge = ` [SPECULATION: ${f.speculationType}]`;
    }
    let confBadge = '';
    if (f.pageViolationType) {
      confBadge = ` [CONFIDENTIAL: ${f.pageViolationType}]`;
    } else if (f.attestationViolationType) {
      confBadge = ` [ATTESTATION: ${f.attestationViolationType}]`;
    }
    let pqcBadge = '';
    if (f.pqcViolationType) {
      pqcBadge = ` [PQC: ${f.pqcViolationType}]`;
    } else if (f.latticeViolationType) {
      pqcBadge = ` [LATTICE: ${f.latticeViolationType}]`;
    }
    let enclaveBadge = '';
    if (f.aepLeakageType) {
      enclaveBadge = ` [AEP: ${f.aepLeakageType}]`;
    } else if (f.trustzoneViolationType) {
      enclaveBadge = ` [TRUSTZONE: ${f.trustzoneViolationType}]`;
    }
    let qkdBadge = '';
    if (f.findingType && f.findingType.startsWith('QKD_')) {
      qkdBadge = ` [QKD: ${f.findingType}]`;
    } else if (f.findingType && f.findingType.startsWith('CV_QKD_')) {
      qkdBadge = ` [CV-QKD: ${f.findingType}]`;
    } else if (f.findingType && f.findingType.startsWith('PHOTONIC_')) {
      qkdBadge = ` [QRNG: ${f.findingType}]`;
    }
    let neuralBadge = '';
    if (f.findingType && f.findingType.startsWith('NEURAL_')) {
      neuralBadge = ` [NEURAL: ${f.findingType}]`;
    } else if (f.findingType && f.findingType.startsWith('AI_')) {
      neuralBadge = ` [AI_SANDBOX: ${f.findingType}]`;
    }
    let microcodeBadge = '';
    if (f.findingType && (f.findingType.startsWith('TRANSIENT_') || f.findingType.startsWith('VOLTAGE_') || f.findingType.startsWith('MICROCODE_') || f.findingType.startsWith('UNPROTECTED_MSR'))) {
      microcodeBadge = ` [MICROCODE: ${f.findingType}]`;
    } else if (f.findingType && f.findingType.startsWith('BOOTROM_')) {
      microcodeBadge = ` [BOOTROM: ${f.findingType}]`;
    }
    let gpuBadge = '';
    if (f.findingType && (f.findingType.startsWith('GPU_') || f.findingType.startsWith('SUBGROUP_'))) {
      gpuBadge = ` [GPU: ${f.findingType}]`;
    }
    let zkBadge = '';
    if (f.findingType && f.findingType.startsWith('ZK_')) {
      zkBadge = ` [ZK: ${f.findingType}]`;
    }
    let lsmBadge = '';
    if (f.findingType && (f.findingType.startsWith('LSM_') || f.findingType.startsWith('CRED_'))) {
      lsmBadge = ` [LSM: ${f.findingType}]`;
    }
    let rotBadge = '';
    if (f.findingType && f.findingType.startsWith('ROT_')) {
      rotBadge = ` [BUS_CRYPTO: ${f.findingType}]`;
    } else if (f.findingType && f.findingType.startsWith('TPM_')) {
      rotBadge = ` [TPM_STATE: ${f.findingType}]`;
    }
    let shsBadge = '';
    if (f.findingType && f.findingType.startsWith('SHS_')) {
      shsBadge = ` [SHS: ${f.findingType}]`;
    }
    let cxlBadge = '';
    if (f.ruleId === 'C-SEC-058') {
      cxlBadge = ` [CXL_CACHE: ${f.findingType}]`;
    } else if (f.ruleId === 'C-SEC-059') {
      cxlBadge = ` [PCIE_IDE: ${f.findingType}]`;
    }
    let ucieBadge = '';
    if (f.ruleId === 'C-SEC-062') {
      ucieBadge = ` [UCIE_LINK: ${f.findingType}]`;
    } else if (f.ruleId === 'C-SEC-063') {
      ucieBadge = ` [DIE_ATT: ${f.findingType}]`;
    }
    let neuromorphicBadge = '';
    if (f.ruleId === 'C-SEC-064') {
      neuromorphicBadge = ` [SPIKE: ${f.findingType}]`;
    } else if (f.ruleId === 'C-SEC-065') {
      neuromorphicBadge = ` [MEMRISTOR: ${f.findingType}]`;
    }

    lines.push(`  [#${i + 1}] [${sev} ${score}]${triageBadge}${cvBadge}${formalBadge}${fuzzBadge}${hwBadge}${specBadge}${confBadge}${pqcBadge}${enclaveBadge}${qkdBadge}${neuralBadge}${microcodeBadge}${gpuBadge}${zkBadge}${lsmBadge}${rotBadge}${shsBadge}${cxlBadge}${ucieBadge}${neuromorphicBadge} ${f.ruleId || f.cve}: ${f.title}`);
    lines.push(`       Location : ${loc}`);
    if (f.cwe) lines.push(`       CWE      : ${f.cwe}`);
    if (f.owasp) lines.push(`       OWASP    : ${f.owasp}`);
    if (f.reachability?.path && f.reachability.path.length > 1) {
      const pathStr = f.reachability.path.map((p) => `${p.function}()`).join(' -> ');
      lines.push(`       Call Path: ${pathStr}`);
    }
    if (f.package) {
      lines.push(`       Package  : ${f.package} (installed: ${f.installedVersion}, fixed: ${f.fixedVersion})`);
    }
    if (f.crossVerification?.detail) {
      lines.push(`       IR Verify: ${f.crossVerification.detail}`);
    }
    if (f.formalVerification?.counterexample) {
      lines.push(`       SMT Model: ${JSON.stringify(f.formalVerification.counterexample)} (formula: ${f.formalVerification.formula || f.formalVerification.violation})`);
    }
    if (f.fuzzCorpus) {
      lines.push(`       Fuzz Seed: [${f.fuzzCorpus.strategy}] payload=${JSON.stringify(f.fuzzCorpus.inputPayload)}`);
    }
    if (f.sanitizerReport) {
      lines.push(`       Sanitizer: ${f.sanitizerReport.tool} [${f.sanitizerReport.defectType}]`);
    }
    lines.push(`       Details  : ${f.message || f.description}`);
    if (f.triage?.rationale) {
      lines.push(`       Triage   : ${f.triage.rationale}`);
    }
    lines.push('  ' + '-'.repeat(80));
  }

  lines.push('='.repeat(84));
  return lines.join('\n');
}
