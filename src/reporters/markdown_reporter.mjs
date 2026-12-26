// Executive Markdown Security Audit Report Generator
// Zero external runtime dependencies - pure Node.js ESM

export function formatMarkdownReport(findings, metadata = {}) {
  const severities = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) {
    const sev = f.cvss?.severity || f.severity || 'MEDIUM';
    if (severities[sev] !== undefined) severities[sev]++;
  }

  const hasTriage = findings.some((f) => f.triage);
  const hasCrossVerify = findings.some((f) => f.crossVerification);
  const hasFormal = findings.some((f) => f.formalVerification);
  const hasFuzz = findings.some((f) => f.sanitizerVerdict || f.fuzzCorpus);
  const lines = [];
  lines.push('# Executive C/C++ Security Audit Report');
  lines.push(`\n**Engine**: \`c-vulncore v4.1.0\` | **Generated**: ${new Date().toISOString()}`);

  lines.push('\n## Security Posture Summary\n');
  lines.push('| Metric | Count |');
  lines.push('|---|---|');
  lines.push(`| **Total Findings** | ${findings.length} |`);
  lines.push(`| 🔴 **Critical** | ${severities.CRITICAL} |`);
  lines.push(`| 🟠 **High** | ${severities.HIGH} |`);
  lines.push(`| 🟡 **Medium** | ${severities.MEDIUM} |`);
  lines.push(`| 🔵 **Low** | ${severities.LOW} |`);

  if (metadata.formalVerification) {
    const fv = metadata.formalVerification;
    lines.push('\n### Formal Verification & SMT Invariant Matrix\n');
    lines.push('| Invariant Verification Metric | Count | Mathematical Meaning |');
    lines.push('|---|---|---|');
    lines.push(`| 🛡️ **Mathematically Proven Safe** | ${fv.provenSafe} | Negation of bounds/overflow invariant is UNSAT in QF_LIA |`);
    lines.push(`| 🚨 **Proven Vulnerable (Violation)** | ${fv.provenVulnerable} | SMT solver produced concrete counterexample model |`);
    lines.push(`| ❓ **Potentially Unbounded** | ${fv.unbounded} | Symbolic constraints allow unbounded integer growth |`);
  }

  if (metadata.crossVerification) {
    const cv = metadata.crossVerification;
    lines.push('\n### Multi-Target Binary & IR Cross-Verification Matrix\n');
    lines.push('| Verification State | Count | Technical Impact |');
    lines.push('|---|---|---|');
    lines.push(`| 🎯 **Confirmed in IR/Binary** | ${cv.confirmedInIr} | Physical AST vulnerability retained in compiled IR/binary |`);
    lines.push(`| 🛡️ **Optimized Out by Compiler** | ${cv.optimizedOutInIr} | Stripped or dead-code eliminated at compile time |`);
    lines.push(`| ⚙️ **Binary/IR Only** | ${cv.binaryOnly} | Direct IR or WebAssembly sandbox security findings |`);
    lines.push(`| 📄 **Source AST Only** | ${cv.sourceOnly} | Static source findings awaiting binary lift |`);
  }

  if (metadata.triage) {
    const t = metadata.triage;
    lines.push('\n### AI-Assisted Exploitability & Triaging Matrix\n');
    lines.push('| Triage Priority | Count | Description |');
    lines.push('|---|---|---|');
    lines.push(`| 🚨 **P1 - Immediate Action** | ${t.p1Count} | Reachable from entry point, high controllability & impact |`);
    lines.push(`| ⚠️ **P2 - High Priority** | ${t.p2Count} | Reachable vulnerability path requiring sprint remediation |`);
    lines.push(`| 🛡️ **P3 - Defense in Depth** | ${t.p3Count} | Internal or bounded vulnerability |`);
    lines.push(`| ℹ️ **P4 - Low / Dead Code** | ${t.p4Count} | Negligible exploitability or unreachable dead code |`);
    lines.push(`\n*Average Exploitability Likelihood: **${t.averageExploitability} / 10.0***\n`);
  }

  if (metadata.fuzzing) {
    const fz = metadata.fuzzing;
    lines.push('\n### Differential Security Fuzzing & Crash Oracle Matrix\n');
    lines.push('| Fuzzing Campaign Metric | Count | Operational Rationale |');
    lines.push('|---|---|---|');
    lines.push(`| 🧪 **Functions Analyzed** | ${fz.functionsFuzzed} | Target AST functions profiled for corpus generation |`);
    lines.push(`| 📦 **Corpus Test Vectors Synthesized** | ${fz.totalCorpus} | Boundary, format string, and off-by-one test payloads |`);
    lines.push(`| 🚨 **Divergent Crashes Detected** | ${fz.divergentCrashes} | Unchecked native execution vs Sanitizer trap divergence |`);
    lines.push(`| 🛡️ **Sanitizer Confirmed Defect** | ${fz.sanitizerConfirmed} | AddressSanitizer / UBSan verified memory corruption |`);
  }

  if (metadata.hardwareSafety) {
    const hw = metadata.hardwareSafety;
    lines.push('\n### Hardware-Assisted Memory Safety & Capability Matrix (ARMv8.5-A MTE / CHERI)\n');
    lines.push('| Hardware Architectural Metric | Count | Hardware Impact |');
    lines.push('|---|---|---|');
    lines.push(`| 🏷️ **ARMv8.5-A MTE Violations** | ${hw.mteViolations} | Allocation tag vs address tag mismatch (SEGV_MTESERR / SEGV_MTEAERR) |`);
    lines.push(`| 🛡️ **CHERI Capability Violations** | ${hw.cheriViolations} | Provenance tag stripping, bounds overflow, or permission fault |`);
    lines.push(`| ⚙️ **Total Hardware Invariants Checked** | ${hw.totalHardwareViolations} | Hardware-enforced spatial and temporal memory guarantees |`);
  }

  if (metadata.hotpatch) {
    const hp = metadata.hotpatch;
    lines.push('\n### Binary Rewriting & Automated Hotpatch Synthesizer Matrix\n');
    lines.push('| Hotpatch Pipeline Metric | Count | Technical Description |');
    lines.push('|---|---|---|');
    lines.push(`| 🩹 **Synthesized Binary Patches** | ${hp.synthesizedPatches} | Automated in-memory patches replacing vulnerable call/store patterns |`);
    lines.push(`| 🪂 **Detour Trampolines Generated** | ${hp.trampolinesGenerated} | Safe detour caves with register preservation & fallback error paths |`);
    lines.push(`| ⚠️ **Hotpatch Invariant Violations** | ${hp.patchViolations} | C-SEC-023 detected W+X memory leaks or unhandled fallback handlers |`);
    lines.push(`| 🖥️ **Target Architecture** | \`${hp.targetArch}\` | Target instruction set encoding (x86_64, ARM64, WASM) |`);
  }

  if (metadata.speculation) {
    const sp = metadata.speculation;
    lines.push('\n### Microarchitectural Speculation & Side-Channel Linting Matrix (Spectre/Meltdown)\n');
    lines.push('| Speculative Analysis Metric | Count | Security & Hardware Impact |');
    lines.push('|---|---|---|');
    lines.push(`| ⚡ **Spectre-v1 Gadgets (Bounds Bypass)** | ${sp.spectreV1Gadgets} | Speculative OOB array access leaking data via dependent cache lines |`);
    lines.push(`| ⏱️ **Cache Line Timing Leaks** | ${sp.cacheTimingLeaks} | Secret-dependent table lookups or non-constant-time branching |`);
    lines.push(`| 🔄 **Speculative Store Bypass (SSB)** | ${sp.storeBypassLeaks} | Stale speculative load before store commits (Spectre-v4) |`);
    lines.push(`| 🚧 **Speculation Barriers Verified** | ${sp.barriersFound} | Hardware serializing fences (_mm_lfence, nospec) verified |`);
    lines.push(`| 🚨 **Total Speculative Violations** | ${sp.totalViolations} | Microarchitectural side-channel vulnerabilities detected |`);
  }

  if (metadata.ebpf) {
    const eb = metadata.ebpf;
    lines.push('\n### Kernel eBPF & JIT Verifier Safety Matrix\n');
    lines.push('| eBPF Verifier & JIT Metric | Count | Linux Kernel Safety Impact |');
    lines.push('|---|---|---|');
    lines.push(`| 📦 **Total eBPF Programs Audited** | ${eb.totalProgramsAudited} | In-memory abstract interpretation & verifier state exploration |`);
    lines.push(`| ✅ **Verifier Compliant Programs** | ${eb.verifierPassedCount} | Programs verified safe under kernel verifier abstract interpretation |`);
    lines.push(`| 🛑 **Verifier Invariant Rejections** | ${eb.verifierRejectedCount} | Programs triggering kernel verifier rejection (C-SEC-026) |`);
    lines.push(`| 🛡️ **JIT Privilege Violations** | ${eb.jitPrivilegeViolations} | Restricted helper execution in unprivileged context (C-SEC-027) |`);
    lines.push(`| 🎯 **Unblinded Immediate Constants** | ${eb.unblindedConstantsCount} | Suspect shellcode patterns lacking BPF_JIT_BLIND_CONSTANTS |`);
    lines.push(`| ⚠️ **Speculative JIT Hazards** | ${eb.speculativeJitHazards} | Unmasked eBPF map/array indices susceptible to speculative bypass |`);
    if (eb.lsmHooksAudited !== undefined || eb.lsmSecurityBypasses !== undefined) {
      lines.push(`| 🔒 **LSM Hooks Audited** | ${eb.lsmHooksAudited || 0} | Linux Security Module BPF hooks statically verified |`);
      lines.push(`| 🚨 **LSM Security Bypasses (C-SEC-046)** | ${eb.lsmSecurityBypasses || 0} | Positive errno return codes, leaf dentry spoofing, non-sleepable helpers |`);
      lines.push(`| 🧬 **Kernel Credential Race Hazards (C-SEC-047)** | ${eb.credMutationHazards || 0} | In-place struct cred mutation without RCU copy-on-write |`);
    }
  }

  if (metadata.crypto) {
    const cr = metadata.crypto;
    const dfa = cr.dfaSimulation || {};
    lines.push('\n### Cryptographic Constant-Time & Fault Injection Safety Matrix\n');
    lines.push('| Cryptographic & Fault Verification Metric | Count | Operational Security Impact |');
    lines.push('|---|---|---|');
    lines.push(`| ⏱️ **Non-Constant-Time Leaks (C-SEC-028)** | ${cr.constantTimeLeaks} | Variable-time comparison/branches leaking cryptographic secrets |`);
    lines.push(`| ⚡ **Fault Injection Glitch Hazards (C-SEC-029)** | ${cr.faultInjectionViolations} | Unhardened decision gates susceptible to clock/voltage glitches |`);
    lines.push(`| 🛡️ **DFA Glitch Resilience Score** | **${dfa.glitchResilienceScore ?? 100}%** | Fault model simulation resilience against branch skip & bit-flips |`);
    lines.push(`| 🔬 **Simulated Fault Injections** | ${dfa.simulatedFaults ?? 0} | Clock/voltage skip, register flip, loop truncation models tested |`);
  }

  if (metadata.confidential) {
    const cf = metadata.confidential;
    lines.push('\n### Hypervisor-Level Confidential Computing & Enclave Isolation Matrix\n');
    lines.push('| Confidential Computing Metric | Count | Enclave & Isolation Impact |');
    lines.push('|---|---|---|');
    lines.push(`| 🛡️ **Total Enclave Violations** | ${cf.totalConfidentialViolations} | Total unvalidated page state, attestation, or boundary escape findings |`);
    lines.push(`| 🔒 **Page State & Isolation Defects (C-SEC-030)** | ${cf.pageStateViolations} | Unvalidated PVALIDATE, unaccepted TDX memory, or shared aliasing |`);
    lines.push(`| 📜 **Attestation & Nonce Defects (C-SEC-031)** | ${cf.attestationViolations} | Static nonces, unchecked attestation returns, or unverified digests |`);
    lines.push(`| 🖥️ **Enclave Architecture Target** | \`${cf.enclaveArch || 'ALL'}\` | AMD SEV-SNP, Intel TDX, ARM CCA Realm, or Hybrid |`);
  }

  if (metadata.pqc) {
    const pq = metadata.pqc;
    lines.push('\n### Post-Quantum Cryptography (PQC) & Lattice Parameter Matrix\n');
    lines.push('| Post-Quantum Cryptography Metric | Count | PQC Migration & Cryptographic Impact |');
    lines.push('|---|---|---|');
    lines.push(`| ⚛️ **Total PQC Violations** | ${pq.totalPqcViolations} | Total quantum-vulnerable primitive, parameter, or timing findings |`);
    lines.push(`| ⏳ **PQC Migration & Deprecations (C-SEC-032)** | ${pq.pqcMigrationViolations} | Classical RSA/ECC deprecation, FIPS 203 implicit rejection, or norm errors |`);
    lines.push(`| ⚡ **Lattice NTT Side-Channel Leaks (C-SEC-033)** | ${pq.latticeNttViolations} | Variable-time modular reduction or branching centered reduction branches |`);
    lines.push(`| 🎯 **Target PQC Scheme** | \`${pq.pqcScheme || 'ALL'}\` | ML-KEM (Kyber), ML-DSA (Dilithium), SLH-DSA (SPHINCS+), or Hybrid |`);
  }

  if (metadata.enclave) {
    const enc = metadata.enclave;
    lines.push('\n### Enclave Transient Execution & Controlled-Channel Side-Channel Matrix\n');
    lines.push('| Enclave & Side-Channel Metric | Count | Architectural & Confidential Impact |');
    lines.push('|---|---|---|');
    lines.push(`| 🛡️ **Total Enclave Side-Channel Violations** | ${enc.totalEnclaveViolations} | Total AEP controlled-channel, register leakage, or SMC defects |`);
    lines.push(`| ⚡ **AEP Controlled-Channel Leakage (C-SEC-034)** | ${enc.aepLeakageViolations} | Secret-dependent branch/table access inducing page faults |`);
    lines.push(`| 🗝️ **TrustZone World Transition Defects (C-SEC-035)** | ${enc.trustzoneTransitionViolations} | Unscrubbed registers on SMC return or unvalidated NS memory pointers |`);
    lines.push(`| 🖥️ **Target Enclave Model** | \`${enc.enclaveModel || 'ALL'}\` | Intel SGX, ARM TrustZone, Open Enclave, or Hybrid |`);
  }

  if (metadata.qkd) {
    const qk = metadata.qkd;
    lines.push('\n### Quantum Key Distribution (QKD) & Photonic Entropy Matrix\n');
    lines.push('| QKD & Photonic Security Metric | Count | Quantum & Optical Security Impact |');
    lines.push('|---|---|---|');
    lines.push(`| ⚛️ **Total QKD & Photonic Violations** | ${qk.totalQkdPhotonicViolations} | Total QBER bypasses, unpurged test bits, or optical entropy defects |`);
    lines.push(`| ⚡ **QBER Threshold Bypass Violations (C-SEC-036)** | ${qk.qberAbortViolations} | Missing or unasserted QBER aborts prior to reconciliation |`);
    lines.push(`| 📶 **Reconciliation Leakage Violations (C-SEC-048)** | ${qk.reconciliationLeakViolations || 0} | Public syndrome/parity exchange without Leak_IR accounting or unbounded loops |`);
    lines.push(`| 🧮 **Privacy Amplification Defects (C-SEC-049)** | ${qk.privacyAmplificationViolations || 0} | Insecure Toeplitz seed entropy, Leftover Hash Lemma bounds violation, or unwiped raw key |`);
    lines.push(`| 🔆 **Local Oscillator Intensity Flaws (C-SEC-060)** | ${qk.loIntensityViolations || 0} | LO intensity fluctuation, detector saturation, or phase noise calibration omission |`);
    lines.push(`| 📊 **Quadrature Excess Noise Violations (C-SEC-061)** | ${qk.excessNoiseThresholdViolations || 0} | Excess noise parameter estimation without null-key abort, or uncalibrated SNU |`);
    lines.push(`| 🔑 **Unpurged Disclosed Test Bits** | ${qk.testBitsLeakViolations} | Public test bits retained in key buffer prior to privacy amplification |`);
    lines.push(`| 📡 **Decoy-State Yield Violations** | ${qk.decoyYieldViolations} | Unbounded or negative single-photon yield estimates |`);
    lines.push(`| 🏥 **SP 800-90B Health Test Omissions (C-SEC-037)** | ${qk.missingHealthTestViolations} | Missing online Repetition Count / Adaptive Proportion tests |`);
    lines.push(`| 🎲 **Unconditioned Photonic Bias** | ${qk.unconditionedBiasViolations} | Raw optical noise passed without algorithmic/cryptographic extraction |`);
    lines.push(`| 🔬 **Target Protocol / Scheme** | \`${qk.qkdProtocol || 'ALL'}\` | BB84, Decoy-State, E91, COW, or Photonic QRNG |`);
  }

  if (metadata.neural) {
    const nu = metadata.neural;
    lines.push('\n### Formally-Verified Neural Weights & AI Model Sandboxing Matrix\n');
    lines.push('| AI Model Security & Sandboxing Metric | Count | Technical & Runtime Memory Impact |');
    lines.push('|---|---|---|');
    lines.push(`| 🧠 **Total Neural & AI Violations** | ${nu.totalNeuralAiViolations} | Total tensor dimension overflows and runtime sandbox escape defects |`);
    lines.push(`| 📐 **Tensor Dimension Overflows (C-SEC-038)** | ${nu.tensorDimOverflowViolations} | Unchecked element multiplications inducing allocation wrap & heap overflow |`);
    lines.push(`| 📦 **Quantization Stride Defects** | ${nu.quantizationStrideViolations} | Stride/block calculation lacking element alignment and overflow guards |`);
    lines.push(`| 🎯 **Adversarial Dequantization OOB** | ${nu.adversarialDequantViolations} | Unmasked/unclamped codebook lookup reading out-of-bounds heap memory |`);
    lines.push(`| 🛡️ **AI Sandbox Escapes (C-SEC-039)** | ${nu.aiSandboxViolations} | Total custom op loading, host memory pointer escapes, and syscall defects |`);
    lines.push(`| 🔌 **Unsigned Custom Op Dynamic Loads** | ${nu.customOpLoadViolations} | Dynamic loading of custom operator DSO/DLL without signature or whitelist |`);
    lines.push(`| 🚨 **Host Memory Arena Escapes** | ${nu.hostMemoryEscapeViolations} | Kernel writes to host memory pointers without sandbox arena boundary verification |`);
    lines.push(`| ⚙️ **Unrestricted Kernel Syscalls** | ${nu.unrestrictedSyscallViolations} | Arbitrary OS syscall execution (system, exec, socket) from inference graph |`);
    lines.push(`| 🔬 **Target AI Framework** | \`${nu.aiFramework || 'ALL'}\` | ONNX, GGUF/GGML, TensorRT, TFLite, or Generic AI Runtime |`);
  }

  if (metadata.microcode) {
    const mc = metadata.microcode;
    lines.push('\n### Microcode Hardware Fault & BootROM Glitch Matrix\n');
    lines.push('| Microcode & BootROM Fault Metric | Count | Technical & Physical Execution Impact |');
    lines.push('|---|---|---|');
    lines.push(`| ⚡ **Total Microcode & Glitch Violations** | ${mc.totalMicrocodeBootromViolations} | Total transient execution and clock/voltage glitch injection defects |`);
    lines.push(`| 🔬 **Microcode Fault Susceptibility (C-SEC-040)** | ${mc.microcodeFaultViolations} | Unprotected MSR sequences, instruction skips, and serialization omissions |`);
    lines.push(`| 💥 **Instruction Skip Susceptible** | ${mc.instructionSkipSusceptible} | Critical branch/check susceptible to clock glitch or laser EMFI pulse |`);
    lines.push(`| 🔌 **Voltage-Droop Register Flips** | ${mc.voltageDroopSusceptible} | Intermediate register or round calculation vulnerable to voltage glitching |`);
    lines.push(`| 🛡️ **BootROM Glitch Windows (C-SEC-041)** | ${mc.bootromGlitchViolations} | Single-check branch gates, unprotected fuse loops, and timing windows |`);
    lines.push(`| 🚪 **Single Check Decision Gates** | ${mc.singleCheckGates} | Critical auth decision without dual-rail inverted validation or step locks |`);
    lines.push(`| 🔄 **Unprotected Fuse Loops** | ${mc.unprotectedFuseLoops} | Hardware eFuse readout loop susceptible to loop counter glitch truncation |`);
    lines.push(`| 🪙 **Trivial Status Variables** | ${mc.trivialStatusVariables} | Binary (0/1) state tokens lacking high Hamming distance protection |`);
    lines.push(`| ⏱️ **Missing Temporal Jitter** | ${mc.missingTemporalJitter} | Deterministic execution timing enabling synchronized physical trigger window |`);
    lines.push(`| 📊 **Glitch Vulnerability Score (GVS)** | \`${mc.glitchVulnerabilityScore}/100.0\` | Composite vulnerability exposure score based on glitchable gates |`);
    lines.push(`| 💻 **Detected Architecture** | \`${mc.detectedArch || 'ALL'}\` | x86_64, ARM64, RISC-V, or Generic Hardware |`);
  }

  if (metadata.gpu) {
    const g = metadata.gpu;
    lines.push('\n### Heterogeneous Compute & GPU Shader Memory Bounds Matrix\n');
    lines.push('| GPU Shader & Heterogeneous Metric | Count | Technical & Architectural Execution Impact |');
    lines.push('|---|---|---|');
    lines.push(`| ⚡ **Total GPU Violations** | ${g.totalGpuViolations} | Total shared memory bounds, race hazard, and subgroup remnant defects |`);
    lines.push(`| 🛡️ **GPU Shared Memory Bounds (C-SEC-042)** | ${g.gpuBoundsViolations} | Workgroup bounds overflows, unsynchronized shared races, and bank conflicts |`);
    lines.push(`| 💥 **Shared Memory Bounds Overflows** | ${g.sharedBoundsOverflows} | Workgroup thread indices exceeding declared shared/local array extent |`);
    lines.push(`| ⚠️ **Unsynchronized Shared Race Hazards** | ${g.unsynchronizedSharedHazards} | Cross-thread read following write without workgroup barrier synchronization |`);
    lines.push(`| 🔄 **32-Way Shared Bank Conflicts** | ${g.bankConflictHazards} | Power-of-2 strided access causing warp execution serialization & timing side-channels |`);
    lines.push(`| 🔒 **Subgroup Data Remnants (C-SEC-043)** | ${g.subgroupLeakViolations} | Uninitialized cooperative matrix fragments, cross-thread shuffles, VRAM leaks |`);
    lines.push(`| 🧩 **Uninitialized Cooperative Matrix Fragments** | ${g.uninitializedRemnants} | Tensor core / WMMA fragment consumed without explicit zeroing or load initialization |`);
    lines.push(`| 🔀 **Warp Cross-Thread Register Leaks** | ${g.crossThreadLeaks} | Warp shuffle executed with unconditional full mask across divergent threads |`);
    lines.push(`| 🧹 **Uncleared GPU Device Buffers** | ${g.deviceBufferNonZeroized} | Sensitive cryptographic device memory freed without prior zeroization (cudaMemset) |`);
    lines.push(`| 🎮 **Target GPU Framework** | \`${g.detectedFramework || 'ALL'}\` | CUDA, OpenCL, Vulkan SPIR-V, Metal, or Generic GPU Compute |`);
  }

  if (metadata.zk) {
    const z = metadata.zk;
    lines.push('\n### Cryptographic Zero-Knowledge Circuit & Constraint Matrix\n');
    lines.push('| ZK Circuit & Constraint Metric | Count | Cryptographic Soundness & Proof Integrity Impact |');
    lines.push('|---|---|---|');
    lines.push(`| 🔐 **Total ZK Violations** | ${z.totalZkViolations} | Total under-constrained gates, division bugs, and witness desyncs |`);
    lines.push(`| 📐 **Under-Constrained Polynomial Gates (C-SEC-044)** | ${z.zkConstraintViolations} | Missing non-zero divisors, unconstrained polynomial gates, and degree overflows |`);
    lines.push(`| ➗ **Under-Constrained Field Divisions** | ${z.underconstrainedDivisions} | Finite field division or inversion without non-zero divisor constraint assertion |`);
    lines.push(`| 🚪 **Unconstrained Polynomial Gates** | ${z.unconstrainedGates} | Intermediate or output polynomial products assigned without R1CS constraint matrix addition |`);
    lines.push(`| 📈 **High-Degree Gate Overflows** | ${z.highDegreeOverflows} | Custom gate degree exceeding prover quotient polynomial splitting limit |`);
    lines.push(`| 🧬 **Prover Witness Soundness Defects (C-SEC-045)** | ${z.witnessSoundnessViolations} | Bit-level desyncs, unconstrained private signals, and unsound branching |`);
    lines.push(`| 🔀 **Witness vs Constraint Desyncs** | ${z.witnessConstraintDesyncs} | Bitwise extraction or modulo ops in witness calculation without range proof |`);
    lines.push(`| 🔑 **Unconstrained Private Signals** | ${z.unconstrainedPrivateSignals} | Private boolean input lacking R1CS boolean constraint (x * (1 - x) === 0) |`);
    lines.push(`| 🌿 **Unsound Witness Branches** | ${z.unsoundWitnessBranches} | Non-deterministic conditional branching in witness generation without circuit multiplexing |`);
    lines.push(`| 📜 **Target ZK Framework** | \`${z.detectedFramework || 'ALL'}\` | Circom R1CS, Halo2, PlonK, Bellman, or Generic ZK Prover |`);
  }

  if (metadata.rot) {
    const r = metadata.rot;
    lines.push('\n### Hardware Root-of-Trust SPI/I3C Bus & TPM Command State Matrix\n');
    lines.push('| Hardware RoT & TPM 2.0 Metric | Count | Physical & Attestation Security Impact |');
    lines.push('|---|---|---|');
    lines.push(`| 🔐 **Total Hardware RoT Violations** | ${r.totalRotViolations} | Total SPI/I3C bus cryptographic interception and TPM 2.0 command state desync defects |`);
    lines.push(`| 🔌 **Bus Cryptographic Interceptions (C-SEC-054)** | ${r.busInterceptionViolations} | Unencrypted bus traffic, missing HMAC auth, replay windows, or physical tamper gaps |`);
    lines.push(`| 🔓 **Unencrypted Bus Transfers** | ${r.unencryptedTransferViolations} | Plaintext secrets/PCR/TPM payloads sent over exposed SPI/I3C bus without SPDM/AES encryption |`);
    lines.push(`| 🛡️ **Missing HMAC Authentication** | ${r.missingHmacAuthViolations} | Bus frames or firmware commands processed without constant-time HMAC-SHA256 verification |`);
    lines.push(`| 🔁 **Command Replay Windows** | ${r.commandReplayViolations} | Bus transactions lacking monotonic sequence counters, rolling nonces, or anti-replay tracking |`);
    lines.push(`| ⚡ **Physical Tamper Unchecked** | ${r.physicalTamperViolations} | Missing bus integrity check, tamper pin/glitch detection, or fault response zeroization |`);
    lines.push(`| 🧩 **TPM 2.0 State Desyncs (C-SEC-055)** | ${r.tpmStateViolations} | Stale quote nonces, out-of-order command sequences, unverified policies, or handle leaks |`);
    lines.push(`| 🎲 **Stale TPM Quote Nonces** | ${r.staleQuoteNonceViolations} | Static or reused qualifyingData nonces in Esys_Quote / TPM2_Quote attestation requests |`);
    lines.push(`| 🔀 **Command Sequence Desyncs** | ${r.commandSequenceDesyncViolations} | Out-of-order TPM 2.0 command lifecycle (Quote/Sign before CreatePrimary/PolicyAuthorize) |`);
    lines.push(`| 📜 **Unverified PolicyAuthorize** | ${r.policyAuthorizeUnverifiedViolations} | Unchecked return codes or missing policy digest verification on Esys_PolicyAuthorize |`);
    lines.push(`| 🧹 **TPM Handle / Context Leaks** | ${r.handleLeakViolations} | Transient/session handles allocated without Esys_FlushContext cleanup on all paths |`);
    lines.push(`| 📡 **Detected Bus Protocol** | \`${r.rotProtocol || 'ALL'}\` | SPI, I3C, eSPI, LPC, SPDM, or Generic Hardware Bus |`);
  }

  if (metadata.shs) {
    const s = metadata.shs;
    lines.push('\n### Stateful Hash-Based Signature (LMS/XMSS) Parameter & Persistence Matrix\n');
    lines.push('| Stateful Hash-Based Signature Metric | Count | Quantum-Resistant Integrity & State Security Impact |');
    lines.push('|---|---|---|');
    lines.push(`| 🌲 **Total SHS Violations** | ${s.totalShsViolations} | Total LMS/XMSS one-time signature key reuse, exhaustion, and state persistence defects |`);
    lines.push(`| 🔑 **OTS Key Reuse & Parameter Violations (C-SEC-056)** | ${s.otsKeyReuseViolations} | Catastrophic one-time key reuse, signature counter exhaustion, or invalid Winternitz/height parameters |`);
    lines.push(`| 🛑 **Counter Exhaustion Omissions** | ${s.counterExhaustionViolations} | Signature index 'q' advanced without verifying q < (1ULL << h) tree capacity limits |`);
    lines.push(`| ⚙️ **Parameter Mismatches** | ${s.parameterMismatchViolations} | Invalid LM-OTS Winternitz parameter (w not in 1,2,4,8) or invalid tree height (h) |`);
    lines.push(`| 📌 **Static Signing Indexes** | ${s.staticSigningIndexViolations} | Static or constant zero leaf index passed to stateful signature routine |`);
    lines.push(`| 💾 **State Persistence Race Hazards (C-SEC-057)** | ${s.statePersistenceViolations} | Volatile counter advance without non-volatile storage commit, non-atomic file flush, or race hazard |`);
    lines.push(`| ⚠️ **State Persistence Omissions** | ${s.statePersistenceOmissionViolations} | Monotonic index updated in volatile memory only without non-volatile disk/NVRAM commit |`);
    lines.push(`| ⚡ **Non-Atomic State Flushes** | ${s.nonAtomicFlushViolations} | State file persisted without fsync()/fdatasync() or atomic temporary file rename() |`);
    lines.push(`| 🏎️ **Concurrent Signing Races** | ${s.concurrentSigningRaceViolations} | Multi-threaded signature generation mutating private key without mutex or atomic operations |`);
    lines.push(`| ⏳ **Pre-Commit Release Violations** | ${s.preCommitViolations} | Signature released to callers prior to confirmed non-volatile storage write |`);
    lines.push(`| 🏷️ **Detected SHS Scheme** | \`${s.shsScheme || 'ALL'}\` | LMS (RFC 8554), HSS, XMSS (RFC 8391), XMSS-MT, or Generic SHS |`);
  }

  if (metadata.cxl) {
    const c = metadata.cxl;
    lines.push('\n### PCIe CXL Coherent Memory & Link Encryption Matrix\n');
    lines.push('| PCIe CXL & IDE Security Metric | Count | Hardware Coherence & Link Encryption Impact |');
    lines.push('|---|---|---|');
    lines.push(`| ⚡ **Total CXL/IDE Violations** | ${c.totalCxlViolations} | Total coherent cache invalidation bypasses and PCIe IDE key epoch desyncs |`);
    lines.push(`| 🔄 **Cache Invalidation Violations (C-SEC-058)** | ${c.cacheInvalidationViolations} | Coherent memory modified without clwb/cxl_cache_invalidate, stale directory snoop, or bias race |`);
    lines.push(`| 🔐 **PCIe IDE Key Desync Violations (C-SEC-059)** | ${c.pcieIdeKeyDesyncViolations} | IDE key epoch rollover races without stream pause/drain, unencrypted sideband, or non-constant MAC |`);
    lines.push(`| 🏷️ **Target Protocol** | \`${c.cxlProtocol || 'ALL'}\` | CXL.io, CXL.cache, CXL.mem, PCIe IDE, or All |`);
  }

  if (metadata.ucie) {
    const u = metadata.ucie;
    lines.push('\n### Silicon Die-to-Die UCIe Chiplet Interconnect & Attestation Matrix\n');
    lines.push('| UCIe Chiplet Security Metric | Count | Interconnect Security & Attestation Impact |');
    lines.push('|---|---|---|');
    lines.push(`| ⚡ **Total UCIe Violations** | ${u.totalUcieViolations} | Total link encryption/replay defects and multi-die attestation/debug bypasses |`);
    lines.push(`| 🔐 **Link Encryption & Replay Violations (C-SEC-062)** | ${u.ucieLinkViolations} | Unencrypted aperture flits, sequence IV rollover exhaustion, or missing MAC verification |`);
    lines.push(`| 🛡️ **Multi-Die Attestation & Debug Violations (C-SEC-063)** | ${u.dieAttestationViolations} | Missing SPDM/DICE chain checks, cross-chiplet DMA aperture omissions, or unguarded JTAG/DCI unlocks |`);
    lines.push(`| 🏷️ **Target Protocol** | \`${u.ucieProtocol || 'ALL'}\` | UCIe Raw, Streaming, PCIe, CXL, or All |`);
  }

  if (metadata.neuromorphic) {
    const n = metadata.neuromorphic;
    lines.push('\n### Neuromorphic Synaptic Spike Weight Invariant & Analog Memristor Drift Matrix\n');
    lines.push('| Neuromorphic & Memristor Security Metric | Count | SNN & Analog In-Memory Compute Impact |');
    lines.push('|---|---|---|');
    lines.push(`| 🧠 **Total Neuromorphic Violations** | ${n.totalNeuromorphicViolations} | Total spike integration potential overflows and memristor conductance drift defects |`);
    lines.push(`| ⚡ **Spike Integration Potential Overflows (C-SEC-064)** | ${n.spikeViolations} | Unbounded LIF membrane potential, refractory period bypass, or missing reset logic |`);
    lines.push(`| 📈 **Memristor Conductance State Drift (C-SEC-065)** | ${n.memristorViolations} | Unchecked temporal drift, HRS/LRS state collapse, open-loop write pulses, or unbounded STDP |`);
    lines.push(`| 🏷️ **Target Neuromorphic Model** | \`${n.neuromorphicModel || 'ALL'}\` | LIF, ALIF, Izhikevich, Memristor Crossbar, or All |`);
  }

  if (findings.length === 0) {
    lines.push('\n> ✅ **Zero Vulnerabilities Detected**: The target codebase passed all C/C++ memory safety and SCA supply chain security rules with 0 findings.');
    return lines.join('\n');
  }

  lines.push('\n## Detailed Findings\n');
  if (hasTriage || hasCrossVerify || hasFormal || hasFuzz) {
    const headerCols = ['#', 'Rule ID / CVE'];
    if (hasTriage) headerCols.push('Triage', 'Exploit');
    if (hasCrossVerify) headerCols.push('IR Verify');
    if (hasFormal) headerCols.push('SMT Proof');
    if (hasFuzz) headerCols.push('Fuzz Oracle');
    headerCols.push('Severity', 'Location', 'Call Path / Title', 'Description');

    lines.push(`| ${headerCols.join(' | ')} |`);
    lines.push(`|${headerCols.map(() => '---').join('|')}|`);

    findings.forEach((f, idx) => {
      const id = f.ruleId || f.cve;
      const sev = f.cvss?.severity || f.severity || 'MEDIUM';
      const loc = f.file ? `\`${f.file}:${f.line}\`` : `Line ${f.line}`;
      let callPathOrTitle = (f.title || '').replace(/\|/g, '\\|');
      if (f.reachability?.path && f.reachability.path.length > 1) {
        callPathOrTitle = `\`${f.reachability.path.map((p) => p.function).join(' -> ')}\``;
      }
      let desc = (f.crossVerification?.detail || f.triage?.rationale || f.message || f.description || '')
        .replace(/\|/g, '\\|')
        .replace(/\r?\n/g, ' ');
      if (f.formalVerification?.counterexample) {
        desc += ` [Model: ${JSON.stringify(f.formalVerification.counterexample)}]`;
      }

      const rowCols = [`${idx + 1}`, id];
      if (hasTriage) {
        rowCols.push(f.triage?.badge || 'N/A');
        rowCols.push(f.exploitability?.score !== undefined ? `${f.exploitability.score}/10` : 'N/A');
      }
      if (hasCrossVerify) {
        const cvStatus = f.crossVerification?.status || 'N/A';
        rowCols.push(`\`${cvStatus}\``);
      }
      if (hasFormal) {
        const fvStatus = f.formalVerification?.status || 'N/A';
        rowCols.push(`\`${fvStatus}\``);
      }
      if (hasFuzz) {
        const fuzzVal = f.sanitizerVerdict ? `\`${f.sanitizerVerdict}\`` : (f.fuzzCorpus ? '`TESTED`' : 'N/A');
        rowCols.push(fuzzVal);
      }
      rowCols.push(sev, loc, callPathOrTitle, desc);

      lines.push(`| ${rowCols.join(' | ')} |`);
    });
  } else {
    lines.push('| # | Rule ID / CVE | Severity | CVSS | CWE | Location | Title | Description |');
    lines.push('|---|---|---|---|---|---|---|---|');

    findings.forEach((f, idx) => {
      const id = f.ruleId || f.cve;
      const sev = f.cvss?.severity || f.severity || 'MEDIUM';
      const score = f.cvss?.score || 'N/A';
      const cwe = f.cwe || 'N/A';
      const loc = f.file ? `\`${f.file}:${f.line}\`` : `Line ${f.line}`;
      const title = (f.title || '').replace(/\|/g, '\\|');
      const desc = (f.message || f.description || '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');

      lines.push(`| ${idx + 1} | ${id} | ${sev} | ${score} | ${cwe} | ${loc} | ${title} | ${desc} |`);
    });
  }

  lines.push('\n---\n*Report generated by [c-vulncore](https://github.com/WebSec-Nexus/c-vulncore)*');
  return lines.join('\n');
}
