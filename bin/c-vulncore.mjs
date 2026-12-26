#!/usr/bin/env node
// Enterprise C/C++ AST SAST & SCA Engine CLI
// Zero external runtime dependencies - pure Node.js ESM

import fs from 'node:fs';
import path from 'node:path';
import {
  audit,
  formatConsoleReport,
  formatJsonReport,
  formatMarkdownReport,
  formatSarifReport,
  startLspStdio,
  PatchAuditor,
} from '../src/index.mjs';

const args = process.argv.slice(2);

function showHelp() {
  console.log(`
c-vulncore v4.6.0
Enterprise C/C++ (C11/C23, C++20) AST Static Application Security Testing (SAST)
& vcpkg/Conan/CMake Supply Chain (SCA) & LLVM IR/Wasm Cross-Verification & Hardware MTE/CHERI Safety Engine
& In-Memory Binary Rewriting & Automated Hotpatch Synthesizer
& Microarchitectural Speculation & Side-Channel (Spectre/Meltdown) Static Linting
& Kernel eBPF Bytecode Verifier & JIT Safety Engine
& Cryptographic Constant-Time & Fault Injection Static Verification
& Hypervisor-Level Confidential Computing & Memory Isolation Verifier
& Post-Quantum Cryptography (PQC) Migration & Lattice Parameter Static Auditor
& Enclave Transient Execution & Controlled-Channel Side-Channel Auditor
& Quantum Key Distribution (QKD) & Photonic Entropy Source Auditor
& Autonomous Optical & Photonic QKD Bit-Level Error Correction & Privacy Amplification Verifier Engine
& Continuous-Variable QKD (CV-QKD) Phase Noise & Local Oscillator Verifier Engine
& Formally-Verified Neural Weights & AI Model Sandboxing & Autonomous Neural Kernel Formal Synthesis Engine
& Autonomous Real-Time Microcode Hardware Fault Injector & Transient Architectural Fuzzing Engine
& Autonomous Heterogeneous Compute & GPU Shader Memory Bounds Verifier Engine
& Autonomous Cryptographic Zero-Knowledge Circuit & Arithmetic Constraint Verifier Engine
& Autonomous Real-Time eBPF LSM Security Boundary & Kernel Hook Verifier Engine
& Hardware Root-of-Trust SPI/I3C Bus & TPM 2.0 Command State Verifier
& Silicon Die-to-Die UCIe Chiplet Interconnect Encryption & Die Attestation Verifier
& Neuromorphic Synaptic Spike Weight Invariant & Analog Memristor Drift Verifier

Usage:
  c-vulncore [path] [options]
  c-vulncore scan [path] [options]
  c-vulncore lsp [options]

Subcommands:
  scan [path]                    Execute SAST and SCA security audit on target path
  lsp                            Start Language Server Protocol (LSP 3.17) daemon over stdio

Options:
  --format, -f <type>            Output format: table (default), json, markdown, sarif
  --output, -o <file>            Write report directly to specified file
  --compile-commands, -p <path>  Parse compilation database (compile_commands.json)
  --ir <file>                    Ingest LLVM IR text (.ll) or bitcode (.bc) for cross-verification
  --wasm <file>                  Ingest WebAssembly binary (.wasm) or text (.wat) module
  --cross-verify, -x             Cross-verify source AST findings with compiled binary/IR symbols
  --formal, -F                   Enable path-sensitive SMT invariant solver & bounds verification
  --smt-dump                     Print mathematical SMT invariant proofs and Presburger formulas
  --fuzz, -z                     Enable coverage-guided differential fuzzing & sanitizer crash oracle
  --fuzz-iterations <n>          Number of corpus mutation iterations (default: 50)
  --asan-log <file>              Ingest AddressSanitizer/UBSan crash log for correlation
  --poc-dir <dir>                Export compilable C PoC harnesses for crash reproduction
  --hardware, -H                 Enable hardware-assisted memory safety audit (MTE & CHERI)
  --mte                          Audit ARMv8.5-A Memory Tagging Extension invariants
  --cheri                        Audit CHERI capability bounds and provenance safety
  --patch, -P                    Enable automated in-memory hotpatch synthesis for findings
  --patch-arch <arch>            Target architecture for hotpatch encoding (x86_64, arm64, wasm)
  --patch-out <dir>              Directory to export hotpatch manifests, C stubs, and hex diffs
  --hotpatch-verify <spec>       Statically audit binary hotpatch specification for trampoline safety
  --speculation, -S              Enable microarchitectural speculation & side-channel linting
  --spectre-v1                   Audit Spectre-v1 speculative bounds check bypass gadgets
  --cache-timing                 Audit secret-dependent cache line timing & store bypass
  --ebpf, -E                     Enable Linux Kernel eBPF bytecode verifier & JIT safety audit
  --ebpf-verifier                Audit eBPF packet bounds, stack limit, and register safety
  --ebpf-jit                     Audit eBPF JIT privilege boundaries and constant blinding
  --ebpf-lsm, -L                 Enable Linux Kernel eBPF LSM security boundary & hook audit
  --kernel-cred                  Audit kernel credential mutation race hazards and task struct RCU
  --lsm-hook <hook>              Target specific LSM hook (file_open, bprm_check, capable, all)
  --crypto, -C                   Enable cryptographic constant-time & fault injection verification
  --constant-time                Audit cryptographic constant-time secret flow & timing leaks
  --fault-injection              Audit DFA glitch simulation and instruction corruption vulnerability
  --glitch-simulate              Run in-memory DFA glitch injection simulation and print resilience score
  --confidential, -K             Enable hypervisor-level confidential computing & memory isolation audit
  --page-state                   Audit AMD SEV-SNP PVALIDATE, Intel TDX memory accept, & ARM CCA RIPAS
  --attestation                  Audit remote attestation nonce freshness, status checks, & golden digests
  --cloaking, --enclave-cloaking Audit confidential enclave memory cloaking hazards & page fault invariants
  --gpa-aliasing                 Audit hypervisor private GPA aliasing defects & page size desync
  --enclave-pf                   Audit confidential exception / page fault handlers (#VC, #VE, Realm abort)
  --enclave-type <type>          Target confidential computing enclave architecture (sev-snp, tdx, cca, all)
  --pqc, -Q                      Enable Post-Quantum Cryptography (PQC) & Lattice Parameter audit
  --pqc-migration                Audit PQC migration and quantum-vulnerable primitive deprecation
  --lattice-ntt                  Audit lattice polynomial NTT side-channel & variable-time reduction
  --pqc-scheme <scheme>          Target PQC algorithm scheme (ml-kem, ml-dsa, slh-dsa, all)
  --enclave, -N                  Enable Enclave Transient Execution & Controlled-Channel Side-Channel audit
  --aep-leakage                  Audit Intel SGX / Enclave AEP address leakage and page fault side-channels
  --trustzone-smc                Audit ARM TrustZone SMC world transition register remnants & NS buffer bounds
  --enclave-model <model>        Target enclave security model (sgx, trustzone, all)
  --qkd                          Enable Quantum Key Distribution (QKD) & Photonic Entropy audit
  --qber-check                   Audit QKD sifting protocols and QBER threshold assertions
  --photonic-health              Audit optical/photonic entropy drivers and NIST SP 800-90B continuous health testing
  --qkd-reconciliation           Audit Cascade/LDPC reconciliation leakage & syndrome defects
  --privacy-amplification        Audit Toeplitz hash matrices & privacy amplification bounds
  --cv-qkd                       Enable Continuous-Variable QKD (CV-QKD) Local Oscillator & Homodyne verifier
  --lo-monitor                   Audit Trusted Local Oscillator (TLO) intensity fluctuations and detector saturation
  --excess-noise                 Audit quadrature excess noise parameter estimation and SNU calibration
  --qkd-protocol <proto>         Target QKD protocol / entropy scheme (bb84, decoy, e91, cow, cv-qkd, gmcs, gg02, qrng, all)
  --neural, -A                   Enable formally-verified neural weights & AI model sandboxing audit
  --tensor-overflow              Audit tensor dimension integer overflows and quantization stride defects
  --ai-sandbox                   Audit AI execution runtime sandbox escapes and custom op dynamic loading
  --neural-kernel                Audit tensor operator kernel loop strides, reduction overflow & SMT bounds
  --tensor-sandbox               Audit tensor execution non-interference, workspace isolation & pointer alias
  --ai-framework <framework>     Target AI framework (onnx, gguf, tensorrt, tflite, all)
  --microcode, -U                Enable microcode hardware fault & embedded bootrom glitch audit
  --microcode-fuzz               Audit transient microcode instruction skipping & MSRs
  --bootrom-glitch               Audit embedded bootrom single-check gates & fuse loops
  --microcode-arch <arch>        Target microarchitecture (x86, arm, riscv, all; default: all)
  --gpu, -G                      Enable GPU shader memory bounds & heterogeneous compute audit
  --gpu-bounds                   Audit GPU shared memory bounds & bank conflict race hazards
  --subgroup-leak                Audit subgroup cooperative matrix & warp shuffle remnant leaks
  --gpu-framework <framework>    Target GPU framework (cuda, opencl, vulkan, all; default: all)
  --zk, -Z                       Enable cryptographic zero-knowledge circuit & constraint audit
  --zk-constraints               Audit ZK under-constrained polynomial division & gate completeness
  --witness-soundness            Audit prover witness generation soundness & constraint desync
  --zk-framework <framework>     Target ZK framework (circom, halo2, plonk, bellman, all; default: all)
  --rot, -R                      Enable Hardware Root-of-Trust SPI/I3C bus & TPM 2.0 command state audit
  --bus-crypto                   Audit SPI/I3C/eSPI hardware bus encryption, HMAC auth, replay & tamper guards
  --tpm-state                    Audit TPM 2.0 command sequence, quote nonce freshness, policy auth & handle leaks
  --rot-protocol <proto>         Target hardware bus protocol (spi, i3c, espi, lpc, spdm, all; default: all)
  --shs, -S                      Enable Quantum-Resistant Stateful Hash-Based Signature (LMS/XMSS) audit
  --ots-reuse                    Audit LMS/XMSS one-time signature key reuse, static index & counter exhaustion
  --state-persistence            Audit stateful signature state persistence, non-atomic flushes & concurrency races
  --shs-scheme <scheme>          Target stateful signature scheme (lms, hss, xmss, xmss-mt, all; default: all)
  --cxl, -X                      Enable Hardware PCIe CXL Coherent Memory & Link Encryption audit
  --cxl-cache                    Audit CXL.cache/CXL.mem coherent cache invalidation bypass & directory state leaks
  --pcie-ide                     Audit PCIe IDE link key rollover races & unencrypted sideband transactions
  --cxl-protocol <protocol>      Target CXL/PCIe protocol (cxl.io, cxl.cache, cxl.mem, pcie.ide, all; default: all)
  --ucie, -I                     Enable Silicon Die-to-Die UCIe Chiplet Interconnect Encryption & Attestation audit
  --ucie-link                    Audit UCIe flit AES-GCM link encryption, key epoch rollover & replay counters
  --die-attestation              Audit multi-die SPDM/DICE attestation chains, DMA apertures & debug unlock gates
  --ucie-protocol <protocol>     Target UCIe protocol (raw, streaming, pcie, cxl, all; default: all)
  --neuromorphic, -M             Enable Neuromorphic Synaptic & Memristor Safety audit
  --spike-overflow               Audit LIF spike potential integration overflow & refractory period bypass
  --memristor-drift              Audit memristor conductance drift, HRS/LRS collapse & unbounded STDP
  --neuromorphic-model <model>   Target neuromorphic model (lif, alif, izhikevich, memristor_crossbar, all; default: all)
  --triage, -t                   Enable AI-assisted exploitability likelihood & priority triage
  --call-graph, -g               Generate inter-procedural call graph & reachability chains
  --min-exploitability <score>   Filter findings below exploitability threshold (0.0 - 10.0)
  --fail-on-triage <tier>        Exit with code 1 if findings meet or exceed triage tier:
                                 p1, p2, p3
  --fail-on <level>              Exit with code 1 if findings meet or exceed severity:
                                 critical, high, medium, low
  --sast-only                    Run only C/C++ source code SAST analysis
  --sca-only                     Run only package manifest SCA analysis
  --stdio                        Run LSP server over stdio (default for lsp command)
  --version, -v                  Show engine version
  --help, -h                     Show this help screen
`);
  process.exit(0);
}

if (args.includes('--help') || args.includes('-h') || args[0] === 'help') {
  showHelp();
}

if (args.includes('--version') || args.includes('-v')) {
  console.log('c-vulncore v4.6.0');
  process.exit(0);
}

// Language Server Protocol daemon mode
if (args[0] === 'lsp' || args.includes('--lsp')) {
  process.stdin.resume();
  startLspStdio();
} else {
  let targetPath = '.';
  let format = 'table';
  let outputFile = null;
  let compileCommands = null;
  let irFile = null;
  let wasmFile = null;
  let crossVerify = false;
  let formal = false;
  let smtDump = false;
  let fuzz = false;
  let fuzzIterations = 50;
  let asanLog = null;
  let pocDir = null;
  let hardware = false;
  let mte = false;
  let cheri = false;
  let patch = false;
  let patchArch = 'x86_64';
  let patchOut = null;
  let hotpatchVerify = null;
  let speculation = false;
  let spectreV1 = false;
  let cacheTiming = false;
  let ebpf = false;
  let ebpfVerifier = false;
  let ebpfJit = false;
  let ebpfLsm = false;
  let kernelCred = false;
  let lsmHook = 'all';
  let crypto = false;
  let constantTime = false;
  let faultInjection = false;
  let glitchSimulate = false;
  let confidential = false;
  let pageState = false;
  let attestation = false;
  let cloaking = false;
  let gpaAliasing = false;
  let enclavePf = false;
  let enclaveType = 'all';
  let pqc = false;
  let pqcMigration = false;
  let latticeNtt = false;
  let pqcScheme = 'all';
  let enclave = false;
  let aepLeakage = false;
  let trustzoneSmc = false;
  let enclaveModel = 'all';
  let qkd = false;
  let qberCheck = false;
  let photonicHealth = false;
  let qkdReconciliation = false;
  let privacyAmplification = false;
  let cvQkd = false;
  let loMonitor = false;
  let excessNoise = false;
  let qkdProtocol = 'all';
  let neural = false;
  let tensorOverflow = false;
  let aiSandbox = false;
  let neuralKernel = false;
  let tensorSandbox = false;
  let aiFramework = 'all';
  let microcode = false;
  let microcodeFuzz = false;
  let bootromGlitch = false;
  let microcodeArch = 'all';
  let gpu = false;
  let gpuBounds = false;
  let subgroupLeak = false;
  let gpuFramework = 'all';
  let zk = false;
  let zkConstraints = false;
  let witnessSoundness = false;
  let zkFramework = 'all';
  let rot = false;
  let busCrypto = false;
  let tpmState = false;
  let rotProtocol = 'all';
  let shs = false;
  let otsReuse = false;
  let statePersistence = false;
  let shsScheme = 'all';
  let cxl = false;
  let cxlCache = false;
  let pcieIde = false;
  let cxlProtocol = 'all';
  let ucie = false;
  let ucieLink = false;
  let dieAttestation = false;
  let ucieProtocol = 'all';
  let neuromorphic = false;
  let spikeOverflow = false;
  let memristorDrift = false;
  let neuromorphicModel = 'all';
  let failOn = null;
  let failOnTriage = null;
  let triage = false;
  let callGraph = false;
  let minExploitability = null;
  let sastOnly = false;
  let scaOnly = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === 'scan') continue;

    if (arg === '--format' || arg === '-f') {
      format = args[++i] || 'table';
    } else if (arg === '--output' || arg === '-o') {
      outputFile = args[++i];
    } else if (arg === '--compile-commands' || arg === '-p') {
      compileCommands = args[++i];
    } else if (arg === '--ir') {
      irFile = args[++i];
      crossVerify = true;
    } else if (arg === '--wasm') {
      wasmFile = args[++i];
      crossVerify = true;
    } else if (arg === '--cross-verify' || arg === '-x') {
      crossVerify = true;
    } else if (arg === '--formal' || arg === '-F') {
      formal = true;
    } else if (arg === '--smt-dump') {
      formal = true;
      smtDump = true;
    } else if (arg === '--fuzz' || arg === '-z') {
      fuzz = true;
    } else if (arg === '--fuzz-iterations') {
      fuzz = true;
      fuzzIterations = parseInt(args[++i] || '50', 10);
    } else if (arg === '--asan-log') {
      asanLog = args[++i];
      fuzz = true;
    } else if (arg === '--poc-dir') {
      pocDir = args[++i];
      fuzz = true;
    } else if (arg === '--hardware' || arg === '-H') {
      hardware = true;
    } else if (arg === '--mte') {
      hardware = true;
      mte = true;
    } else if (arg === '--cheri') {
      hardware = true;
      cheri = true;
    } else if (arg === '--patch' || arg === '-P') {
      patch = true;
    } else if (arg === '--patch-arch') {
      patch = true;
      patchArch = args[++i] || 'x86_64';
    } else if (arg === '--patch-out') {
      patch = true;
      patchOut = args[++i];
    } else if (arg === '--hotpatch-verify') {
      hotpatchVerify = args[++i];
    } else if (arg === '--speculation' || arg === '-S') {
      speculation = true;
    } else if (arg === '--spectre-v1') {
      speculation = true;
      spectreV1 = true;
    } else if (arg === '--cache-timing') {
      speculation = true;
      cacheTiming = true;
    } else if (arg === '--ebpf' || arg === '-E') {
      ebpf = true;
    } else if (arg === '--ebpf-verifier') {
      ebpf = true;
      ebpfVerifier = true;
    } else if (arg === '--ebpf-jit') {
      ebpf = true;
      ebpfJit = true;
    } else if (arg === '--ebpf-lsm' || arg === '-L') {
      ebpf = true;
      ebpfLsm = true;
    } else if (arg === '--kernel-cred') {
      ebpf = true;
      kernelCred = true;
    } else if (arg === '--lsm-hook') {
      ebpf = true;
      ebpfLsm = true;
      lsmHook = (args[++i] || 'all').toLowerCase();
    } else if (arg === '--crypto' || arg === '-C') {
      crypto = true;
    } else if (arg === '--constant-time') {
      crypto = true;
      constantTime = true;
    } else if (arg === '--fault-injection') {
      crypto = true;
      faultInjection = true;
    } else if (arg === '--glitch-simulate') {
      crypto = true;
      glitchSimulate = true;
    } else if (arg === '--confidential' || arg === '-K') {
      confidential = true;
    } else if (arg === '--page-state') {
      confidential = true;
      pageState = true;
    } else if (arg === '--attestation') {
      confidential = true;
      attestation = true;
    } else if (arg === '--cloaking' || arg === '--enclave-cloaking') {
      confidential = true;
      cloaking = true;
    } else if (arg === '--gpa-aliasing') {
      confidential = true;
      gpaAliasing = true;
    } else if (arg === '--enclave-pf') {
      confidential = true;
      enclavePf = true;
    } else if (arg === '--enclave-type') {
      enclaveType = (args[++i] || 'all').toLowerCase();
      confidential = true;
    } else if (arg === '--pqc' || arg === '-Q') {
      pqc = true;
    } else if (arg === '--pqc-migration') {
      pqc = true;
      pqcMigration = true;
    } else if (arg === '--lattice-ntt') {
      pqc = true;
      latticeNtt = true;
    } else if (arg === '--pqc-scheme') {
      pqcScheme = (args[++i] || 'all').toLowerCase();
      pqc = true;
    } else if (arg === '--enclave' || arg === '-N') {
      enclave = true;
    } else if (arg === '--aep-leakage') {
      enclave = true;
      aepLeakage = true;
    } else if (arg === '--trustzone-smc') {
      enclave = true;
      trustzoneSmc = true;
    } else if (arg === '--enclave-model') {
      enclaveModel = (args[++i] || 'all').toLowerCase();
      enclave = true;
    } else if (arg === '--qkd') {
      qkd = true;
    } else if (arg === '--qber-check') {
      qberCheck = true;
      qkd = true;
    } else if (arg === '--photonic-health') {
      photonicHealth = true;
      qkd = true;
    } else if (arg === '--qkd-reconciliation') {
      qkdReconciliation = true;
      qkd = true;
    } else if (arg === '--privacy-amplification') {
      privacyAmplification = true;
      qkd = true;
    } else if (arg === '--cv-qkd') {
      cvQkd = true;
      qkd = true;
    } else if (arg === '--lo-monitor') {
      loMonitor = true;
      cvQkd = true;
      qkd = true;
    } else if (arg === '--excess-noise') {
      excessNoise = true;
      cvQkd = true;
      qkd = true;
    } else if (arg === '--qkd-protocol') {
      qkdProtocol = (args[++i] || 'all').toLowerCase();
      qkd = true;
    } else if (arg === '--neural' || arg === '-A') {
      neural = true;
    } else if (arg === '--tensor-overflow') {
      tensorOverflow = true;
      neural = true;
    } else if (arg === '--ai-sandbox') {
      aiSandbox = true;
      neural = true;
    } else if (arg === '--neural-kernel') {
      neuralKernel = true;
      neural = true;
    } else if (arg === '--tensor-sandbox') {
      tensorSandbox = true;
      neural = true;
    } else if (arg === '--ai-framework') {
      aiFramework = (args[++i] || 'all').toLowerCase();
      neural = true;
    } else if (arg === '--microcode' || arg === '-U') {
      microcode = true;
    } else if (arg === '--microcode-fuzz') {
      microcode = true;
      microcodeFuzz = true;
    } else if (arg === '--bootrom-glitch') {
      microcode = true;
      bootromGlitch = true;
    } else if (arg === '--microcode-arch') {
      microcodeArch = (args[++i] || 'all').toLowerCase();
      microcode = true;
    } else if (arg === '--gpu' || arg === '-G') {
      gpu = true;
    } else if (arg === '--gpu-bounds') {
      gpu = true;
      gpuBounds = true;
    } else if (arg === '--subgroup-leak') {
      gpu = true;
      subgroupLeak = true;
    } else if (arg === '--gpu-framework') {
      gpuFramework = (args[++i] || 'all').toLowerCase();
      gpu = true;
    } else if (arg === '--zk' || arg === '-Z') {
      zk = true;
    } else if (arg === '--zk-constraints') {
      zk = true;
      zkConstraints = true;
    } else if (arg === '--witness-soundness') {
      zk = true;
      witnessSoundness = true;
    } else if (arg === '--zk-framework') {
      zkFramework = (args[++i] || 'all').toLowerCase();
      zk = true;
    } else if (arg === '--rot' || arg === '-R') {
      rot = true;
    } else if (arg === '--bus-crypto') {
      busCrypto = true;
      rot = true;
    } else if (arg === '--tpm-state') {
      tpmState = true;
      rot = true;
    } else if (arg === '--rot-protocol') {
      rotProtocol = (args[++i] || 'all').toLowerCase();
      rot = true;
    } else if (arg === '--shs' || arg === '-S') {
      shs = true;
    } else if (arg === '--ots-reuse') {
      otsReuse = true;
      shs = true;
    } else if (arg === '--state-persistence') {
      statePersistence = true;
      shs = true;
    } else if (arg === '--shs-scheme') {
      shsScheme = (args[++i] || 'all').toLowerCase();
      shs = true;
    } else if (arg === '--cxl' || arg === '-X') {
      cxl = true;
    } else if (arg === '--cxl-cache') {
      cxlCache = true;
      cxl = true;
    } else if (arg === '--pcie-ide') {
      pcieIde = true;
      cxl = true;
    } else if (arg === '--cxl-protocol') {
      cxlProtocol = (args[++i] || 'all').toLowerCase();
      cxl = true;
    } else if (arg === '--ucie' || arg === '-I') {
      ucie = true;
    } else if (arg === '--ucie-link') {
      ucieLink = true;
      ucie = true;
    } else if (arg === '--die-attestation') {
      dieAttestation = true;
      ucie = true;
    } else if (arg === '--ucie-protocol') {
      ucieProtocol = (args[++i] || 'all').toLowerCase();
      ucie = true;
    } else if (arg === '--neuromorphic' || arg === '-M') {
      neuromorphic = true;
    } else if (arg === '--spike-overflow') {
      spikeOverflow = true;
      neuromorphic = true;
    } else if (arg === '--memristor-drift') {
      memristorDrift = true;
      neuromorphic = true;
    } else if (arg === '--neuromorphic-model') {
      neuromorphicModel = (args[++i] || 'all').toLowerCase();
      neuromorphic = true;
    } else if (arg === '--fail-on') {
      failOn = (args[++i] || '').toUpperCase();
    } else if (arg === '--fail-on-triage') {
      failOnTriage = (args[++i] || '').toUpperCase();
      triage = true;
    } else if (arg === '--triage' || arg === '-t') {
      triage = true;
    } else if (arg === '--call-graph' || arg === '-g') {
      callGraph = true;
    } else if (arg === '--min-exploitability') {
      minExploitability = parseFloat(args[++i] || '0');
      triage = true;
    } else if (arg === '--sast-only') {
      sastOnly = true;
    } else if (arg === '--sca-only') {
      scaOnly = true;
    } else if (!arg.startsWith('-')) {
      targetPath = arg;
    }
  }

  if (hotpatchVerify) {
    const specPath = path.resolve(process.cwd(), hotpatchVerify);
    if (!fs.existsSync(specPath)) {
      console.error(`[Error] Hotpatch specification file not found: ${specPath}`);
      process.exit(1);
    }
    try {
      const content = fs.readFileSync(specPath, 'utf8');
      const patchSpec = JSON.parse(content);
      const auditor = new PatchAuditor();
      const auditResult = auditor.auditPatch(patchSpec);
      console.log(`\n=== Hotpatch Trampoline Safety Audit: ${patchSpec.id || specPath} ===`);
      console.log(`Valid: ${auditResult.valid ? 'YES' : 'NO'} | Violations: ${auditResult.violationCount}`);
      if (auditResult.violations.length > 0) {
        for (const v of auditResult.violations) {
          console.log(`  [${v.severity}] ${v.type}: ${v.message}`);
        }
        process.exit(1);
      } else {
        console.log('  [PASS] All trampoline detour invariants, alignment, and fallback handlers verified.');
        process.exit(0);
      }
    } catch (err) {
      console.error(`[Error] Failed to audit hotpatch spec: ${err.message}`);
      process.exit(1);
    }
  }

  const resolvedPath = path.resolve(process.cwd(), targetPath);
  if (!compileCommands && !fs.existsSync(resolvedPath)) {
    console.error(`[Error] Target path not found: ${resolvedPath}`);
    process.exit(1);
  }

  try {
    const auditOpts = {
      sastOnly,
      scaOnly,
      compileCommands,
      irFile,
      wasmFile,
      crossVerify,
      formal,
      fuzz,
      fuzzIterations,
      asanLog,
      pocDir,
      hardware,
      mte,
      cheri,
      patch,
      patchArch,
      patchOut,
      speculation,
      spectreV1,
      cacheTiming,
      ebpf,
      ebpfVerifier,
      ebpfJit,
      ebpfLsm,
      kernelCred,
      lsmHook,
      crypto,
      constantTime,
      faultInjection,
      glitchSimulate,
      confidential,
      pageState,
      attestation,
      cloaking,
      gpaAliasing,
      enclavePf,
      enclaveType,
      pqc,
      pqcMigration,
      latticeNtt,
      pqcScheme,
      enclave,
      aepLeakage,
      trustzoneSmc,
      enclaveModel,
      qkd,
      qberCheck,
      photonicHealth,
      qkdReconciliation,
      privacyAmplification,
      cvQkd,
      loMonitor,
      excessNoise,
      qkdProtocol,
      neural,
      tensorOverflow,
      aiSandbox,
      neuralKernel,
      tensorSandbox,
      aiFramework,
      microcode,
      microcodeFuzz,
      bootromGlitch,
      microcodeArch,
      gpu,
      gpuBounds,
      subgroupLeak,
      gpuFramework,
      zk,
      zkConstraints,
      witnessSoundness,
      zkFramework,
      rot,
      busCrypto,
      tpmState,
      rotProtocol,
      shs,
      otsReuse,
      statePersistence,
      shsScheme,
      cxl,
      cxlCache,
      pcieIde,
      cxlProtocol,
      ucie,
      ucieLink,
      dieAttestation,
      ucieProtocol,
      neuromorphic,
      spikeOverflow,
      memristorDrift,
      neuromorphicModel,
      triage,
      callGraph,
      minExploitability,
    };

    const result = await audit(resolvedPath, auditOpts);
    const findings = result.allFindings;

    let formattedOutput = '';
    switch (format.toLowerCase()) {
      case 'json':
        formattedOutput = formatJsonReport(findings, result.summary);
        break;
      case 'markdown':
      case 'md':
        formattedOutput = formatMarkdownReport(findings, result.summary);
        break;
      case 'sarif':
        formattedOutput = formatSarifReport(findings);
        break;
      case 'table':
      default:
        formattedOutput = formatConsoleReport(findings, result.summary);
        if (callGraph && result.callGraph) {
          formattedOutput += '\n\n' + result.callGraph.toAsciiGraph();
        }
        if (smtDump && result.formalProofs) {
          formattedOutput += '\n\n=== Formal Verification SMT Proofs & Invariants ===\n';
          for (const p of result.formalProofs) {
            const ceStr = p.counterexample ? ` | Model: ${JSON.stringify(p.counterexample)}` : '';
            formattedOutput += `  [${p.status}] line ${p.line || '?'} ${p.target} (${p.type})${ceStr}\n`;
          }
        }
        if (glitchSimulate && result.summary.crypto?.dfaSimulation) {
          const dfa = result.summary.crypto.dfaSimulation;
          formattedOutput += '\n\n=== Differential Fault Analysis (DFA) Glitch Simulation ===\n';
          formattedOutput += `  Simulated Faults Injected: ${dfa.simulatedFaults}\n`;
          formattedOutput += `  Bypassed Critical Checks:  ${dfa.bypassedChecks}\n`;
          formattedOutput += `  Glitch Resilience Score:   ${dfa.glitchResilienceScore}%\n`;
          if (Array.isArray(dfa.vulnerableGates) && dfa.vulnerableGates.length > 0) {
            formattedOutput += '  Susceptible Decision Gates:\n';
            for (const gate of dfa.vulnerableGates) {
              formattedOutput += `    - [${gate.faultModel}] ${gate.file}:${gate.line} in '${gate.function}()'\n`;
            }
          }
        }
        break;
    }

    if (outputFile) {
      fs.writeFileSync(path.resolve(process.cwd(), outputFile), formattedOutput, 'utf8');
      console.log(`[OK] Report written to ${outputFile}`);
    } else {
      console.log(formattedOutput);
    }

    // Determine exit code based on failOn
    if (failOn) {
      const SEV_WEIGHT = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
      const threshold = SEV_WEIGHT[failOn] || 3;
      const hasBreachingFindings = findings.some((f) => {
        const sev = (f.cvss?.severity || f.severity || 'MEDIUM').toUpperCase();
        return (SEV_WEIGHT[sev] || 0) >= threshold;
      });

      if (hasBreachingFindings) {
        process.exit(1);
      }
    }

    // Determine exit code based on failOnTriage
    if (failOnTriage) {
      const TRIAGE_WEIGHT = {
        P4: 1,
        P3: 2,
        P2: 3,
        P1: 4,
        P4_LOW_OR_DEAD_CODE: 1,
        P3_DEFENSE_IN_DEPTH: 2,
        P2_HIGH_PRIORITY: 3,
        P1_IMMEDIATE_ACTION: 4,
      };
      const threshold = TRIAGE_WEIGHT[failOnTriage] || 4;
      const hasBreachingTriage = findings.some((f) => {
        const priority = f.triage?.priority || 'P4_LOW_OR_DEAD_CODE';
        return (TRIAGE_WEIGHT[priority] || 0) >= threshold;
      });

      if (hasBreachingTriage) {
        process.exit(1);
      }
    }

    process.exit(0);
  } catch (err) {
    console.error(`[Error] Analysis failed: ${err.message}`);
    process.exit(1);
  }
}
