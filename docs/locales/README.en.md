# c-vulncore

[![CI](https://img.shields.io/badge/CI-passing-brightgreen.svg)](#)
[![Version](https://img.shields.io/badge/version-4.6.0-blue.svg)](../../package.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../../LICENSE-MIT)
[![Node.js](https://img.shields.io/badge/node-%3E%3D18.0.0-informational.svg)](../../package.json)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-success.svg)](../../package.json)
[![OWASP 2026 Compliant](https://img.shields.io/badge/OWASP%20Top%2010-2026%20Compliant-orange.svg)](#)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0%20OASIS-purple.svg)](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning)

> **Enterprise C/C++ (C11/C23, C++20) AST Static Application Security Testing (SAST), `vcpkg`/`Conan`/`CMake` Supply Chain (SCA), Multi-Target LLVM IR/WebAssembly Lift, Path-Sensitive SMT Invariant Verification, Differential Security Fuzzing, Hardware-Assisted Memory Tagging (ARMv8.5-A MTE / CHERI), In-Memory Binary Hotpatch Synthesizer, Microarchitectural Speculation Linting, Kernel eBPF JIT Verifier, Cryptographic Constant-Time / Fault Injection, Hypervisor-Level Confidential Computing, Post-Quantum Cryptography (PQC: ML-KEM, ML-DSA, SLH-DSA), Enclave Transient Execution & Quantum Key Distribution (QKD) & Photonic Entropy Source & Formally-Verified Neural Weights & AI Model Sandboxing & Real-Time Microcode Hardware Fault Injector & Heterogeneous Compute & GPU Shader Memory Bounds & Cryptographic Zero-Knowledge Circuit & Constraint Verifier & Real-Time eBPF LSM Security Boundary & Kernel Hook Verifier & Hardware Enclave Page Fault Invariant & Microarchitectural Memory Cloaking Verifier & Neural Kernel Formal Synthesis & Verified Tensor Execution Sandbox & Hardware Root-of-Trust SPI/I3C Bus Cryptographic Interceptor & TPM 2.0 Command State Verifier & Quantum-Resistant Stateful Hash-Based Signature (LMS/XMSS) Parameter & One-Time Key Reuse Verifier & Hardware PCIe CXL Coherent Memory Cache Pollution & Link Encryption Verifier & Continuous-Variable Quantum Key Distribution (CV-QKD) Phase Noise & Local Oscillator Verifier & Silicon Die-to-Die UCIe Chiplet Interconnect Encryption & Die Attestation Verifier & Autonomous Neuromorphic Synaptic Spike Weight Invariant & Analog Memristor Drift Verifier Engine**
> Pure Node.js ESM implementation with **zero third-party runtime dependencies**.

---

## 🌐 Language Documentation / 다국어 문서

<details open>
<summary><b>Select Language / 언어 선택</b></summary>

| Language | Document | Language | Document |
|---|---|---|---|
| 🇬🇧 **English** (Default) | [README.md](../../README.md) | 🇰🇷 **한국어 (Korean)** | [README.ko.md](README.ko.md) |
| 🇯🇵 **日本語 (Japanese)** | [README.ja.md](README.ja.md) | 🇨🇳 **简体中文 (Chinese)** | [README.zh-CN.md](README.zh-CN.md) |
| 🇪🇸 **Español (Spanish)** | [README.es.md](README.es.md) | 🇫🇷 **Français (French)** | [README.fr.md](README.fr.md) |
| 🇩🇪 **Deutsch (German)** | [README.de.md](README.de.md) | 🇷🇺 **Русский (Russian)** | [README.ru.md](README.ru.md) |
| 🇸🇦 **العربية (Arabic)** | [README.ar.md](README.ar.md) | 🇮🇳 **हिन्दी (Hindi)** | [README.hi.md](README.hi.md) |

</details>

---

## 1. Overview & Key Tenets

Native C and C++ form the foundational substrate of high-performance operating systems, Linux kernel subsystems, networking stacks, web servers (Nginx, Envoy), databases (PostgreSQL, SQLite), and cryptography engines (OpenSSL). Over 70% of historical critical vulnerabilities in native systems stem from memory safety failures.

`c-vulncore` provides high-speed, compiler-independent static analysis for C and C++ source code alongside deep dependency audit across modern C/C++ package managers:

1. **Zero External Runtime Dependencies**: Built entirely using Node.js built-in standard modules (`fs`, `path`, `crypto`, `node:test`). Requires zero compiler toolchain installations (`clang`/`gcc`/`msvc`) to execute full security audits.
2. **Dedicated C/C++ Lexer & Pratt AST Parser**: Handles preprocessor directives (`#include`, `#define`, `#ifdef`), macros, typedefs, structs, unions, pointers, and memory operations.
3. **Inter-Procedural Memory Flow & Pointer Lifecycle State Machine**: Tracks pointer states (`ALLOCATED`, `FREED`, `NULL_CHECKED`, `SAFE_NULL`, `TAINTED_LENGTH`, `UNINITIALIZED`) across function bodies.
4. **65 Core Security Rules**: Detects classic and modern memory corruption patterns, C++ smart pointer and move defects, Linux Kernel concurrency/sleep violations, eBPF bounds defects, SMT-verified array index violations, differential fuzzing crash divergence, ARMv8.5-A MTE tag desynchronization, CHERI capability provenance stripping, hotpatch trampoline invariant violations, microarchitectural speculation side-channel leaks (Spectre-v1, Spectre-v4), eBPF bytecode verifier / JIT privilege boundaries, cryptographic non-constant-time secret flow (timing oracles), physical fault injection / DFA glitch susceptibility, confidential computing enclave memory isolation defects (AMD SEV-SNP PVALIDATE, Intel TDX accept, ARM CCA RIPAS, and remote attestation nonce replay), Post-Quantum Cryptography migration & parameter defects (classical crypto deprecation, FIPS 203 implicit rejection, FIPS 204 norm bound checks, and lattice polynomial NTT variable-time modular reduction), Enclave Transient Execution & Controlled-Channel Side-Channels (Intel SGX AEP address leakage on secret branching and multi-page table accesses, alongside ARM TrustZone SMC world switch register remnant leaks and unvalidated Non-Secure buffer pointers), Quantum Key Distribution (QKD) & Photonic Entropy Defects (BB84/decoy sifting protocol QBER threshold abort bypasses, unpurged classical test bits leaks, and optical detector SP 800-90B continuous health test omissions), Formally-Verified Neural Weights & AI Model Sandboxing Defects (tensor dimension multiplication integer overflows, quantization block stride misalignments, adversarial dequantization table out-of-bounds, unsigned custom operator shared object loading, host memory pointer escapes, and unrestricted inference system calls), Real-Time Microcode Hardware Fault Injector & Transient Architectural Fuzzing Defects (unprotected MSR execution sequences, instruction skip fault injection, single-check bootrom gates, and unprotected eFuse readout loops), Heterogeneous Compute & GPU Shader Memory Bounds Defects (workgroup shared memory bounds overflows, unsynchronized shared memory cross-thread race hazards, 32-way shared memory bank conflicts, uninitialized cooperative matrix/WMMA fragment remnants, and unchecked full-mask warp shuffles), Cryptographic Zero-Knowledge Circuit & Arithmetic Constraint Defects (under-constrained polynomial division gates, missing non-zero divisor constraints, unconstrained intermediate polynomial gates, prover witness generation soundness defects, range proof omissions, unconstrained private boolean signals, and dynamic branching desyncs), Real-Time eBPF LSM Security Boundary & Kernel Hook Defects (positive errno return code bypasses, leaf dentry path traversal spoofing without bpf_d_path(), sleepable helper violations in non-sleepable LSM hooks, in-place kernel struct cred mutations without RCU prepare_creds()/commit_creds(), and container namespace capability escalation without &init_user_ns verification), Hardware Enclave Page Fault Invariant & Microarchitectural Memory Cloaking Defects (servicing page faults without private GPA bounds checking or RMP/SEPT validated state, unscrubbed architectural registers in exception return, dynamic page conversions lacking cache flush and atomic pvalidate/tdg_mem_page_accept synchronization, and unvalidated hypervisor memory cloaking remappings; alongside hardcoded GPA shared-bit masking defects lacking dynamic CPU physical bits derivation, unhandled page size mismatches in pvalidate/tdg_mem_page_accept, double validation desynchronization, and multi-mapping GPA aliasing hazards), Neural Kernel Formal Synthesis & Verified Tensor Execution Sandbox Defects (unbounded loop strides and dilation steps, unproven multidimensional linear buffer dereferences, reduction loop accumulator overflows, tensor pointer aliasing violating execution non-interference, shared static workspace contamination across tenants, and sensitive weight-dependent branch timing side-channels), Hardware Root-of-Trust SPI/I3C Bus Cryptographic Interception & TPM 2.0 Command State Defects (cleartext SPI/I3C secret transfers without SPDM/AES-GCM encryption, unauthenticated RoT frames missing HMAC-SHA256 and `MAX_BUS_FRAME` bounds checks, privileged bus command replay, unchecked physical tamper/status registers, static/unverified TPM 2.0 `TPM2_Quote` qualifying nonces, command sequence and `TPM2_RH_NULL` hierarchy desyncs, unverified `TPM2_PolicyAuthorize` checkTickets, and un-flushed transient TPM handle leaks), Quantum-Resistant Stateful Hash-Based Signature (LMS/XMSS) Defects (one-time signature key reuse under static indexes, signature counter exhaustion prior to signing $q \ge 2^h$, invalid Winternitz and tree height parameters, volatile index updates lacking non-volatile persistence commit, non-atomic state file writes without `fsync()` or atomic `rename()`, concurrent signing race hazards lacking mutex protection, and premature signature release before disk write), Hardware PCIe CXL Coherent Memory Cache Pollution & Link Encryption Defects (coherent memory stores lacking writeback/invalidation barriers, Host/Device bias transition races without transaction drainage, directory snoop leaks lacking back-invalidation, speculative coherent cache buffer fills without fences, PCIe IDE key epoch rollover races without stream pause/drainage, cleartext sideband transmission, unvalidated stream ID configurations, and timing-vulnerable variable-time MAC comparisons), Continuous-Variable Quantum Key Distribution (CV-QKD) Phase Noise & Local Oscillator Defects (unmonitored transmitted local oscillator power tampering, balanced homodyne photodiode voltage saturation clipping, uncompensated pilot-tone phase noise drift, static/hardcoded shot noise unit calibration, channel excess noise bound threshold abort omissions, and negative asymptotic secret key distillation capacity), Silicon Die-to-Die UCIe Chiplet Interconnect Encryption & Die Attestation Defects (unencrypted chiplet aperture flit transmissions, sequence/IV counter exhaustion without key epoch rollover, ingress flit MAC and sliding replay window omissions, multi-die SPDM/DICE certificate chain verification bypasses, cross-chiplet DMA aperture Die-ID mask omissions, and unauthenticated JTAG/DCI hardware debug unlocks bypassing security fuses), and Neuromorphic Synaptic Spike Weight Invariant & Analog Memristor Drift Defects (spiking neural network LIF/ALIF membrane potential integer overflows, refractory period countdown bypasses, post-spike membrane reset omissions, synaptic weight quantization overflows, analog memristive crossbar temporal conductance drift calibration omissions, HRS/LRS state ratio collapse, closed-loop write-and-verify programming pulse omissions, and Spike-Timing-Dependent Plasticity unbounded weight updates).
5. **Multi-Manifest Supply Chain (SCA) Engine**: Audits `vcpkg.json`, `conanfile.txt`, `conan.lock`, and CMake `FetchContent_Declare`/`find_package`.
6. **FIRST.org CVSS v3.1 Exact Scoring Engine**: Mathematical scoring precision with Scope Changed/Unchanged formulas.
7. **Multi-Format Export**: Terminal ASCII table, machine-readable JSON, executive Markdown, and OASIS SARIF 2.1.0 standard compliant with GitHub Code Scanning.
8. **Real-Time Language Server Protocol (LSP 3.17)**: Native daemon over stdio providing in-editor diagnostics, rich hover documentation with CWE/CVSS details, and automated QuickFix refactorings for VS Code, Neovim, and Helix.
9. **AI-Assisted Exploitability & Intelligent Triaging**: Inter-procedural AST call graph constructor, BFS shortest reachability analysis from entry points (`main`, `init_module`, network handlers), and 5-factor exploitability scoring with 4-tier triage prioritization (`P1-Immediate` to `P4-Dead Code`).
10. **Multi-Target Binary & Intermediate Representation (IR) Lift**: Pure Node.js ingestion for LLVM IR text (`.ll`) and bitcode (`.bc`) Single Static Assignment (SSA) instructions alongside WebAssembly binary (`.wasm`) and text (`.wat`) linear memory decoders, with automated cross-layer symbol verification (`CONFIRMED_IN_IR`, `OPTIMIZED_OUT_IN_IR`, `BINARY_ONLY`).
11. **Path-Sensitive SMT Invariant Solver**: Pure Node.js Presburger / QF_LIA linear integer arithmetic SMT solver, symbolic path constraint accumulation, mathematical array bounds verification (`0 <= index < capacity`), integer overflow wrap check, and counterexample model synthesis.
12. **Differential Security Fuzzing & Crash Oracle**: In-memory coverage-guided corpus synthesizer (boundary integers, format strings, buffer overflows, delimiter payloads), AddressSanitizer (ASan) and UndefinedBehaviorSanitizer (UBSan) crash trace correlation and in-memory defect oracle, differential execution divergence detection, and automated compilable C Proof-of-Concept (`poc.c`) harness generation.
13. **Hardware-Assisted Memory Safety (MTE & CHERI)**: Pure Node.js static and symbolic verification for ARMv8.5-A Memory Tagging Extension (MTE) 16-byte granule alignment, process tagged address control (`PR_SET_TAGGED_ADDR_CTRL`), allocation tag commitment (`__arm_mte_set_tag`), and CHERI 128-bit capability monotonicity, provenance preservation, and bounds checking.
14. **In-Memory Binary Rewriting & Automated Hotpatch Synthesizer**: Pure Node.js instruction set encoding for x86_64, ARM64, and WebAssembly, non-disruptive trampoline detour caves with complete register preservation and fallback error paths, transactional in-memory byte rewriting with CRC32/SHA-256 verification, atomic rollback journals, and compilable C hotpatch stubs.
15. **Microarchitectural Speculation & Side-Channel Linting (Spectre/Meltdown)**: Pure Node.js static detection for Spectre-v1 bounds check bypass gadgets (`if (x < size) { y = arr2[arr1[x] * 512]; }`), speculation serializing barrier verification (`_mm_lfence()`, `csdb`, `array_index_nospec()`), cache line timing leaks in cryptographic table/S-box lookups, and Speculative Store Bypass (SSB / Spectre-v4) hazards.
16. **Autonomous Kernel eBPF JIT & Sandboxed Bytecode Verifier**: Pure Node.js in-memory abstract interpretation simulating the Linux kernel BPF verifier (`kernel/bpf/verifier.c`), register states (`r0`-`r10`), 512-byte stack bounds, unaligned memory detection, packet bounds check verification against `data_end`, JIT constant blinding validation (`BPF_JIT_BLIND_CONSTANTS`), and privilege boundary auditing.
17. **Cryptographic Constant-Time & Fault Injection (DFA) Verification**: Pure Node.js static verification detecting variable-time buffer comparison timing oracles (OpenSSL/libsodium `memcmp`), early-exit comparison loops, and secret-dependent branching, coupled with Differential Fault Analysis (DFA) glitch simulation, single-check decision gate detection, multi-bit Hamming state validation, and RSA-CRT Bellcore counter-verification.
18. **Hypervisor-Level Confidential Computing & Memory Isolation Verifier**: Pure Node.js static verification of AMD SEV-SNP Reverse Map Table (RMP) page state validation (`pvalidate()`), Intel TDX private GPA memory acceptance (`TDG_MEM_PAGE_ACCEPT`), ARM CCA Realm Services Interface (`rsi_ipa_state_set`), shared/private memory pointer confusion in host hypercalls, and remote attestation nonce replay / measurement integrity auditing.
19. **Post-Quantum Cryptography (PQC) Migration & Lattice Parameter Static Auditor**: Pure Node.js static verification of NIST FIPS 203 (ML-KEM / Kyber), FIPS 204 (ML-DSA / Dilithium), and FIPS 205 (SLH-DSA / SPHINCS+) implementations. Enforces FIPS 203 Section 7.3 constant-time implicit rejection on decapsulation failure (preventing Fujisaki-Okamoto chosen-ciphertext timing attacks), FIPS 204 Section 6.2 signature vector $z$ infinity norm bound verification, lattice polynomial Number Theoretic Transform (NTT) branchless modular reduction, and branchless centered reduction.
20. **Enclave Transient Execution & Controlled-Channel Side-Channel Auditor**: Pure Node.js static verification of Intel SGX and ARM TrustZone enclave isolation boundaries. Audits Asynchronous Enclave Page Faults (AEP) for address leakage on secret-dependent control flow divergence and multi-page lookup tables (`C-SEC-034`), alongside Secure Monitor Call (`smc`) world transition register zeroization, Non-Secure buffer boundary validation against Confused Deputy attacks, and world state transition serialization (`C-SEC-035`).
21. **Quantum Key Distribution (QKD) & Photonic Entropy Source Auditor**: Pure Node.js static verification of BB84, decoy-state QKD, and optical entropy source drivers. Audits post-processing pipelines for missing or unasserted Quantum Bit Error Rate (QBER) abort thresholds prior to error reconciliation (`C-SEC-036`), publicly disclosed test bits residual leakage, and decoy-state single-photon yield bound violations, alongside NIST SP 800-90B continuous health tests (Repetition Count Test & Adaptive Proportion Test), unconditioned optical noise bias, and SPAD afterpulse correlation window omissions (`C-SEC-037`).
22. **Formally-Verified Neural Weights & AI Model Sandboxing Engine**: Pure Node.js static and formal verification of embedded ONNX, GGUF/GGML, and TensorRT runtime C/C++ memory layouts. Audits tensor dimension element products for integer overflow wraparound (`__builtin_mul_overflow`), quantization block stride alignment, and adversarial dequantization codebook access bounds (`C-SEC-038`), alongside dynamic custom operator signature and whitelist enforcement, sandboxed host memory arena clipping, and unrestricted inference system call restriction (`C-SEC-039`).
23. **Autonomous Real-Time Microcode Hardware Fault Injector & Transient Architectural Fuzzing Engine**: Pure Node.js in-memory x86/ARM microcode transient gadget fuzzer detecting speculative instruction sequence anomalies, unprotected MSR sequences, and un-fenced mode transitions (`C-SEC-040`), alongside static symbolic clock-glitch and voltage-droop fault vulnerability analysis for embedded bootroms detecting single-check decision gates, unprotected eFuse readout loops, trivial status variables, and deterministic timing windows (`C-SEC-041`).
24. **Autonomous Heterogeneous Compute & GPU Shader Memory Bounds Verifier**: Pure Node.js static formal and symbolic verifier for Vulkan SPIR-V, CUDA PTX, and OpenCL kernel local/shared memory bounds (`__shared__`, `__local`), workgroup race hazards, and 32-way bank conflicts (`C-SEC-042`), alongside cooperative matrix fragment zeroization and warp cross-thread remnant leak auditing (`C-SEC-043`).
25. **Autonomous Cryptographic Zero-Knowledge Circuit & Arithmetic Constraint Verifier**: Pure Node.js static formal and symbolic verification of Circom, Halo2, and PlonK R1CS arithmetic constraint systems in C/C++ provers. Detects under-constrained polynomial division gates and missing non-zero divisor constraints (`C-SEC-044`), alongside prover witness generation soundness defects, range proof omissions, unconstrained private boolean signals, and dynamic branching desyncs (`C-SEC-045`).
26. **Autonomous Real-Time eBPF LSM Security Boundary & Kernel Hook Verifier**: Pure Node.js static and symbolic verification of Linux Security Module (LSM) BPF hooks (`SEC("lsm/...")`, `SEC("lsm.s/...")`, `bpf_lsm_*`). Detects positive errno or inverted return codes that silently grant permission, leaf dentry path inspection bypasses lacking canonical `bpf_d_path()` resolution (`C-SEC-046`), alongside direct in-place `struct cred` mutations lacking RCU copy-on-write lifecycle (`prepare_creds()` / `commit_creds()`), and unscoped container capability overrides in `bpf_lsm_capable()` lacking initial user namespace (`&init_user_ns`) enforcement (`C-SEC-047`).
27. **Autonomous Optical & Photonic QKD Bit-Level Error Correction & Privacy Amplification Verifier**: Pure Node.js static verification of Cascade, Winnow, and LDPC error reconciliation protocols alongside Toeplitz universal hash matrix privacy amplification. Audits public syndrome/parity exchanges across classical channels for untracked cumulative leakage ($Leak_{IR}$) (`C-SEC-048`), variable-time `memcmp` syndrome comparison timing oracles, unbounded iterative correction loops, and unchecked dynamic block sizes, alongside weak PRNG seeds (`rand()`, `srand()`), Leftover Hash Lemma compression bound violations, and raw sifted key memory buffer wiping omissions (`C-SEC-049`).
28. **Autonomous Hardware Enclave Page Fault Invariant & Microarchitectural Memory Cloaking Verifier**: Pure Node.js static formal verification of AMD SEV-SNP, Intel TDX, and ARM CCA page fault exception handlers (`#VC`, `#VE`, Realm abort). Audits private GPA bounds verification and RMP validated state assertions (`C-SEC-050`), unscrubbed architectural register leaks, and dynamic page conversion synchronization, alongside CPU physical bits dynamic shared-bit derivation and page size mismatch handling (`C-SEC-051`).
29. **Neural Kernel Formal Synthesis & Verified Tensor Execution Sandbox Engine**: Pure Node.js static formal verification of C/C++ tensor operator kernels (Conv2D, GEMM, depthwise convolution, pooling, softmax). Audits loop strides and dilation steps for compile-time bounded assertions (`assert(stride > 0 && stride <= MAX_STRIDE)`), validates multidimensional linear buffer dereferences with SMT-proven capacity assertions against out-of-bounds corruption, and verifies reduction dimension invariants (`C-SEC-052`). Concurrently enforces execution non-interference by auditing pointer arguments for C99/C11 `restrict` qualifiers and runtime disjointness assertions (`assert(ai_tensors_are_disjoint(in, len, out, len))`), eliminates shared static workspace contamination across tenants, and prevents sensitive weight-dependent branch timing side-channels (`C-SEC-053`).
30. **Hardware Root-of-Trust SPI/I3C Bus Cryptographic Interceptor & TPM 2.0 Command State Verifier**: Pure Node.js static symbolic verification across SPI, I3C, eSPI, and MCTP-over-SPDM Root-of-Trust hardware buses alongside TSS2/ESAPI TPM 2.0 command state machines. Detects unencrypted sensitive SPI/I3C bus transfers lacking SPDM/AES-GCM/`TPMA_SESSION_ENCRYPT` encryption, missing HMAC-SHA256 frame authentication tags and `MAX_BUS_FRAME` bounds checks, unauthenticated command replay without monotonic `seq_num` verification, and unchecked physical tamper/status registers or unscrubbed DMA scratch buffers (`C-SEC-054`). Simultaneously models TPM 2.0 state transitions (`IDLE -> PRIMARY_CREATED -> SESSION_STARTED -> POLICY_BOUND -> QUOTED_OR_UNSEALED -> FLUSHED`) to catch stale `TPM2_Quote` qualifying nonces, missing constant-time `extraData` checks, `TPM2_RH_NULL` hierarchy and sequence desyncs, unverified `TPM2_PolicyAuthorize` checkTickets, and un-flushed transient TPM handle leaks (`C-SEC-055`).
31. **Quantum-Resistant Stateful Hash-Based Signature (LMS/XMSS) Parameter & One-Time Key Reuse Verifier**: Pure Node.js static formal verification of RFC 8554 (LMS/HSS) and RFC 8391 (XMSS/XMSS-MT) implementations in C/C++. Detects catastrophic one-time signature (OTS) key reuse under static indexes, signature counter exhaustion prior to signing ($q \ge 2^h$), and invalid Winternitz/tree height parameters (`C-SEC-056`), alongside volatile counter advance lacking non-volatile persistence commit, non-atomic state file writes without `fsync()` or atomic `rename()`, concurrent signing race hazards lacking mutex protection, and premature signature release (`C-SEC-057`).
32. **Hardware PCIe CXL Coherent Memory Cache Pollution & Link Encryption Verifier**: Pure Node.js static formal verification of Compute Express Link (CXL.io, CXL.cache, CXL.mem) coherent memory flushes, cache pollution, and stale directory state leaks (`C-SEC-058`), alongside PCI-SIG PCIe 6.0 IDE (Integrity and Data Encryption) cryptographic link session key desynchronization, stream pause/drainage, unencrypted sideband channels, and constant-time MAC verification (`C-SEC-059`).
33. **Autonomous Photonic Continuous-Variable Quantum Key Distribution (CV-QKD) Phase Noise & Local Oscillator Verifier**: Pure Node.js static formal and symbolic verification of Gaussian-modulated coherent states (GMCS), transmitted and local Local Oscillator (TLO/LLO) optical systems, and balanced homodyne detection routines. Audits real-time LO optical intensity monitoring bounds and photodiode saturation limits against optical blinding and intensity tampering attacks (`C-SEC-060`), alongside dynamic vacuum shot noise unit ($N_0$) calibration, electronic thermal noise subtraction, channel excess noise bound assertions ($\xi \le \xi_{\text{threshold}}$), and asymptotic secret key distillation capacity validation ($K = \beta I(A; B) - \chi(B; E) > 0$) (`C-SEC-061`).
34. **Autonomous Silicon Die-to-Die UCIe Chiplet Interconnect Encryption & Die Attestation Verifier**: Pure Node.js static formal and symbolic verification of Universal Chiplet Interconnect Express (UCIe 1.1/2.0) die-to-die (`D2D`) links and 2.5D/3D multi-chiplet System-in-Package (SiP) trust boundaries (`C-SEC-062`, `C-SEC-063`). Audits UCIe protocol stacks (PCIe, CXL, Streaming) and 256-bit/68-byte Flit header security bit configuration (`AES-GCM-256` link encryption), monotonic 64-bit Flit replay-protection sequence verification, key epoch rotation prior to rollover exhaustion, and sideband management lane integrity (`C-SEC-062`), alongside SPDM/DICE certificate chain signature verification during die bring-up, constant-time measurement digest checks, inter-chiplet DMA/MMIO memory aperture ACL enforcement, and production JTAG/DCI debug-fuse locking across physical chiplets (`C-SEC-063`).
35. **Autonomous Neuromorphic Synaptic Spike Weight Invariant & Analog Memristor Drift Verifier**: Pure Node.js static formal and symbolic verification of Spiking Neural Network (SNN) Leaky Integrate-and-Fire (LIF / ALIF / Izhikevich) membrane potential accumulation, saturating arithmetic overflow boundaries, refractory period countdown guards, post-spike membrane potential reset logic, synaptic weight quantization bounds, analog memristive crossbar temporal conductance drift calibration, HRS/LRS state collapse prevention, closed-loop write-and-verify programming loops, and Spike-Timing-Dependent Plasticity (STDP) hard weight bounds clipping (`C-SEC-064`, `C-SEC-065`).

---

## 2. 65 Core Security Rules Matrix

| Rule ID | CWE | OWASP 2026 | Vulnerability Name | Vulnerable Pattern | Safe Pattern |
|---|---|---|---|---|---|
| **`C-SEC-001`** | `CWE-120` | `A08:2026` | Buffer Overflow | `strcpy(dest, src); sprintf(buf, ...);` | `strncpy(dest, src, sizeof(dest)-1); snprintf(...)` |
| **`C-SEC-002`** | `CWE-416` | `A08:2026` | Use-After-Free (UAF) | `free(ptr); int val = ptr->data;` | `free(ptr); ptr = NULL;` |
| **`C-SEC-003`** | `CWE-415` | `A08:2026` | Double Free | `free(ptr); ... free(ptr);` | `free(ptr); ptr = NULL;` |
| **`C-SEC-004`** | `CWE-134` | `A05:2026` | Format String | `printf(user_str); syslog(pri, str);` | `printf("%s", user_str); syslog(pri, "%s", str);` |
| **`C-SEC-005`** | `CWE-190` | `A08:2026` | Integer Overflow in Alloc | `malloc(n * sizeof(int));` | `if (n > SIZE_MAX / sizeof(int)) return NULL;` |
| **`C-SEC-006`** | `CWE-78` | `A03:2026` | Command Injection | `system(cmd_buf); popen(cmd, "r");` | `execve("/bin/safe", args, envp);` |
| **`C-SEC-007`** | `CWE-22` | `A01:2026` | Path Traversal / TOCTOU | `fopen(user_path, "r");` | `realpath(path, res); open(..., O_NOFOLLOW);` |
| **`C-SEC-008`** | `CWE-798` | `A07:2026` | Hardcoded Secrets | `const char* key = "AIzaSy...";` | `getenv("API_KEY");` |
| **`C-SEC-009`** | `CWE-338` | `A02:2026` | Insecure PRNG | `rand(); srand(time(NULL));` | `getrandom(buf, sz, 0); arc4random();` |
| **`C-SEC-010`** | `CWE-476` | `A08:2026` | Null Pointer Dereference | `char* p = malloc(10); *p = 'A';` | `if (!p) return ENOMEM; *p = 'A';` |
| **`C-SEC-011`** | `CWE-125` | `A08:2026` | Out-of-Bounds Read | `memcpy(dest, src, tainted_len);` | `if (len > sizeof(src)) return -1; memcpy(...);` |
| **`C-SEC-012`** | `CWE-377` | `A01:2026` | Insecure Temp File | `tmpnam(buf); mktemp(buf);` | `mkstemp(template);` |
| **`C-SEC-013`** | `CWE-672` | `A08:2026` | Smart Pointer Raw Escape | `auto raw = u_ptr.get(); delete raw;` | `Keep unique_ptr ownership / use std::move` |
| **`C-SEC-014`** | `CWE-672` | `A08:2026` | Use-After-Move | `auto b = std::move(a); a.method();` | `Do not access moved-from object state` |
| **`C-SEC-015`** | `CWE-667` | `A04:2026` | Kernel Sleep in Atomic Context | `spin_lock(&lock); msleep(10);` | `Use mutex or move sleep outside spinlock` |
| **`C-SEC-016`** | `CWE-772` | `A04:2026` | Kernel Lock Balance Exit | `if (err) return err; /* lock held */` | `goto out_unlock; / release lock on err` |
| **`C-SEC-017`** | `CWE-125` | `A08:2026` | eBPF Bounds / Stack Overflow | `void *data = (void *)(long)ctx->data;` | `if (data + 8 > data_end) return XDP_DROP;` |
| **`C-SEC-018`** | `CWE-416` | `A08:2026` | sk_buff Tailroom & UAF | `kfree_skb(skb); skb->len = 0;` | `skb_put() bounds check & zero after free` |
| **`C-SEC-019`** | `CWE-129` | `A08:2026` | Formal Array Index Out of Bounds | `arr[i] = val; /* unproven branch bounds */` | `SMT-proven invariant: 0 <= i < capacity` |
| **`C-SEC-020`** | `CWE-754` | `A08:2026` | Differential Fuzzing Sanitizer Crash | `Branch divergence across ASan / UBSan` | `Guaranteed non-divergent boundary behavior` |
| **`C-SEC-021`** | `CWE-119` | `A08:2026` | ARMv8.5-A MTE Tag Desynchronization | `Untagged dereference / unaligned granule` | `16-byte alignment & __arm_mte_set_tag()` |
| **`C-SEC-022`** | `CWE-682` | `A08:2026` | CHERI Capability Bounds / Provenance | `intptr_t cast stripping capability tag` | `cheri_bounds_set() & capability preservation` |
| **`C-SEC-023`** | `CWE-682` | `A08:2026` | Hotpatch Trampoline Invariant Violation | `Direct jump cave lacking register safety` | `Atomic 5-byte/12-byte detour with push/pop` |
| **`C-SEC-024`** | `CWE-1037` | `A08:2026` | Speculative Bounds Check Bypass (Spectre-v1) | `if (x < size) y = arr2[arr1[x] * 512];` | `_mm_lfence() / array_index_nospec(x, size)` |
| **`C-SEC-025`** | `CWE-1037` | `A02:2026` | Speculative Store Bypass & Cache Timing | `Secret S-box lookup with timing oracle` | `Constant-time bit-slice / speculative barrier` |
| **`C-SEC-026`** | `CWE-119` | `A08:2026` | eBPF Bytecode Verifier Invariant Violation | `Packet read without data_end check` | `Explicit data + offset > data_end bounds gate` |
| **`C-SEC-027`** | `CWE-862` | `A05:2026` | eBPF JIT Privilege Boundary & Constant Blind | `Immediate spray without JIT blinding` | `BPF_JIT_BLIND_CONSTANTS / privileged helper gate` |
| **`C-SEC-028`** | `CWE-208` | `A02:2026` | Cryptographic Non-Constant-Time Flow | `memcmp(sig, expected, 32) != 0` | `CRYPTO_memcmp() / constant-time loop` |
| **`C-SEC-029`** | `CWE-1256` | `A04:2026` | Fault Injection Glitch Susceptibility | `if (auth_ok) grant(); /* single gate */` | `Double check & multi-bit state validation` |
| **`C-SEC-030`** | `CWE-119` | `A04:2026` | Confidential VM Unvalidated Page State | `pvalidate() unchecked / TDX accept omitted` | `Strict PVALIDATE check & TDG_MEM_PAGE_ACCEPT` |
| **`C-SEC-031`** | `CWE-294` | `A02:2026` | Attestation Measurement Divergence | `Reused attestation nonce / static report` | `Fresh CSPRNG nonce & measurement verification` |
| **`C-SEC-032`** | `CWE-326` | `A02:2026` | Post-Quantum Cryptography Deprecation | `RSA-1024 / ECC secp256r1 in 2026+ context` | `Migrate to ML-KEM / ML-DSA / SLH-DSA` |
| **`C-SEC-033`** | `CWE-208` | `A02:2026` | Lattice Cryptography Polynomial NTT Leak | `Variable-time Barrett / Montgomery red` | `Branchless constant-time centered reduction` |
| **`C-SEC-034`** | `CWE-208` | `A02:2026` | Enclave Asynchronous Page Fault Leakage | `Secret-dependent branch / multi-page table` | `Branchless oblivious lookup & single-page layout` |
| **`C-SEC-035`** | `CWE-668` | `A01:2026` | TrustZone World Transition State Desync | `smc lacking register scrub / NS buffer unchecked` | `Zero registers on world exit & validate NS bounds` |
| **`C-SEC-036`** | `CWE-754` | `A04:2026` | QKD Sifting Protocol & QBER Threshold Bypass | `qber >= QBER_THRESHOLD continue` | `qber >= QBER_THRESHOLD abort & zeroize` |
| **`C-SEC-037`** | `CWE-338` | `A02:2026` | Photonic Entropy Source Predictability | `Unverified SPAD detector noise / no RCT/APT` | `NIST SP 800-90B health tests & afterpulse guard` |
| **`C-SEC-038`** | `CWE-190` | `A08:2026` | Neural Weight Tensor Dimension Overflow | `dim0 * dim1 * sizeof(float)` | `__builtin_mul_overflow() checked allocation` |
| **`C-SEC-039`** | `CWE-862` | `A05:2026` | AI Execution Runtime Sandbox Escape | `dlopen(custom_op_so); host memory pointer escape` | `Op whitelist & memory arena bounds enforcement` |
| **`C-SEC-040`** | `CWE-1256` | `A04:2026` | Transient Microcode Fault Injection Hazard | `Unprotected MSR write / instruction skip window` | `Architectural serializing barrier & dual-rail check` |
| **`C-SEC-041`** | `CWE-1256` | `A04:2026` | BootROM Glitch Window Exposure | `if (boot_status == 0) unlock_device();` | `Hamming multi-bit state & random jitter delay` |
| **`C-SEC-042`** | `CWE-129` | `A08:2026` | GPU Shared Memory Workgroup Bounds Violation | `__shared__ int tile[256]; tile[threadIdx.x] = ...;` | `assert(threadIdx.x < 256); __syncthreads();` |
| **`C-SEC-043`** | `CWE-200` | `A02:2026` | Heterogeneous Compute Subgroup Data Remnant Leak | `cooperative_matrix fragment without zeroization` | `Explicit fragment memset_s & masked warp shuffles` |
| **`C-SEC-044`** | `CWE-682` | `A04:2026` | ZK Under-Constrained Polynomial Gate Vulnerability | `q * b === a; /* missing non-zero divisor constraint */` | `b * b_inv === 1; q * b === a;` |
| **`C-SEC-045`** | `CWE-345` | `A08:2026` | Prover Witness Soundness Defect | `v === (x >> 1); /* missing boolean / range proof */` | `v * (1 - v) === 0; bit range decomposition` |
| **`C-SEC-046`** | `CWE-862` | `A05:2026` | eBPF LSM Security Hook Bypass & Unsanitized Return | `return 1; / path traversal without bpf_d_path()` | `return -EPERM; bpf_d_path() canonical resolution` |
| **`C-SEC-047`** | `CWE-362` | `A04:2026` | Kernel Credential Mutation Race & Unsafe Task Struct | `current->cred->uid = 0; ns_capable() bypass` | `prepare_creds() / commit_creds() & &init_user_ns` |
| **`C-SEC-048`** | `CWE-200` | `A02:2026` | QKD Information Reconciliation Leakage & Syndrome Defect | `untracked syndrome exchange / variable-time memcmp` | `track cumulative Leak_IR & constant-time parity check` |
| **`C-SEC-049`** | `CWE-338` | `A02:2026` | Privacy Amplification Toeplitz Matrix Defect & Unpurged Entropy | `seed[i] = rand(); / out = in;` | `qrng_read() / m <= n(1-h) - leak - 2s / memset_s` |
| **`C-SEC-050`** | `CWE-119` | `A04:2026` | Confidential Enclave Memory Cloaking Hazard | `service_page(regs->cr2); vmmcall();` | `if (!is_private_gpa(cr2) || !rmp_check(cr2)) abort();` |
| **`C-SEC-051`** | `CWE-682` | `A04:2026` | Hypervisor GPA Aliasing Defect | `gpa | (1ULL << 51); pvalidate(...);` | `gpa | (1ULL << (phys_bits - 1)); SIZEMISMATCH split` |
| **`C-SEC-052`** | `CWE-129` | `A08:2026` | Neural Kernel Formal Bound Invariant Violation | `for (h=0; h<H; h+=stride) out[h*W+w] = ...;` | `assert(stride <= MAX_STRIDE); assert(idx < cap);` |
| **`C-SEC-053`** | `CWE-862` | `A01:2026` | Tensor Execution Non-Interference Failure | `static float scratchpad[1024]; kernel(in, out);` | `restrict pointers / assert(is_disjoint(in, out));` |
| **`C-SEC-054`** | `CWE-319` | `A02:2026` | Hardware Bus Cryptographic Interception & Tampering Hazard | `spi_sync(dev, &plain_key_msg); rot_recv_frame(f);` | `spdm_secured_message(); hmac_verify(); seq_num > last_seq` |
| **`C-SEC-055`** | `CWE-345` | `A08:2026` | TPM 2.0 Command State Desynchronization & Quote Replay Defect | `Esys_Quote(ctx, h, static_nonce); /* no FlushContext */` | `Esys_VerifySignature(); Esys_PolicyAuthorize(); Esys_FlushContext();` |
| **`C-SEC-056`** | `CWE-326` | `A02:2026` | Stateful Hash-Based Signature OTS Key Reuse & Counter Exhaustion | `lms_sign(priv, msg, len, 0); key->q++;` | `if (key->q >= (1ULL << key->h)) return -1; reserved_q = key->q++;` |
| **`C-SEC-057`** | `CWE-362` | `A04:2026` | Stateful Signature State Persistence Non-Atomic Flush Race Hazard | `key->q++; return sig; / fopen("state", "w");` | `pthread_mutex_lock(); commit_state_atomic_fsync(); pthread_mutex_unlock();` |
| **`C-SEC-058`** | `CWE-662` | `A04:2026` | CXL Coherent Memory Cache Invalidation Bypass & Directory State Leak | `cxl_mem_write(dev, addr, val, len); cxl_dev_bias_flip(dev, BIAS_DEV);` | `_mm_clwb(addr); _mm_sfence(); cxl_cache_invalidate(); cxl_drain_transactions();` |
| **`C-SEC-059`** | `CWE-320` | `A02:2026` | PCIe IDE Link Session Key Desynchronization & Unencrypted Sideband Defect | `pcie_ide_key_refresh(stream, key, epoch); pcie_send_sideband(...);` | `pcie_ide_pause_stream(); pcie_ide_drain_stream(); cxl_ide_constant_time_memcmp();` |
| **`C-SEC-060`** | `CWE-319` | `A02:2026` | CV-QKD Local Oscillator Intensity Tampering & Phase Noise Drift | `cv_qkd_read_lo(dev); homodyne_read(dev);` | `cv_qkd_monitor_lo_intensity(); cv_qkd_compensate_phase_noise();` |
| **`C-SEC-061`** | `CWE-326` | `A02:2026` | CV-QKD Channel Excess Noise Bound & Shot Noise Uncalibrated | `snu = 1.0; if (calc_xi() > 0) distill();` | `cv_qkd_calibrate_shot_noise(); cv_qkd_abort_excess_noise();` |
| **`C-SEC-062`** | `CWE-319` | `A02:2026` | UCIe Chiplet Link Unencrypted Flit, Replay & Epoch Rollover | `ucie_configure_link(0); ucie_send_flit(hdr, seq);` | `ucie_enable_aes_gcm_link(UCIE_FLIT_256B); ucie_verify_flit_replay();` |
| **`C-SEC-063`** | `CWE-345` | `A07:2026` | Multi-Die Attestation Bypass, Unisolated DMA & Open Debug Fuse | `if (accept_die()) set_dma_aperture(ALL);` | `spdm_verify_dice_chain(); lock_die_debug_fuses();` |
| **`C-SEC-064`** | `CWE-190` | `A03:2026` | Neuromorphic Spike Integration Potential Overflow & Refractory Bypass | `v_mem += weight * spike; if (v_mem >= V_TH) emit();` | `if (refractory > 0) return; __builtin_add_overflow(...); v_mem = V_RESET;` |
| **`C-SEC-065`** | `CWE-399` | `A02:2026` | Synaptic Memristor Conductance State Drift & STDP Unbounded Updates | `g = read_raw(); apply_pulse(); w += delta_w;` | `g = crossbar_drift_compensate(); program_and_verify(); w = clamp(w);` |

---

## 3. Installation & Usage

### 3.1. CLI Invocation

```bash
# Clone repository
git clone https://github.com/WebSec-Nexus/c-vulncore.git
cd c-vulncore

# Scan current workspace directory
node bin/c-vulncore.mjs scan .

# Scan specific C/C++ project with compile_commands.json database
node bin/c-vulncore.mjs -p build/compile_commands.json --format sarif -o results.sarif

# Cross-verify C source findings with compiled LLVM IR or Bitcode
node bin/c-vulncore.mjs scan . --ir build/output.ll --cross-verify

# Ingest and audit WebAssembly binary (.wasm) or text (.wat) modules
node bin/c-vulncore.mjs scan . --wasm dist/app.wasm --cross-verify

# Run path-sensitive SMT formal verification and print mathematical proofs
node bin/c-vulncore.mjs scan . --formal --smt-dump

# Run coverage-guided differential fuzzing and generate standalone C PoCs
node bin/c-vulncore.mjs scan . --fuzz --fuzz-iterations 200 --poc-dir ./fuzz_pocs

# Correlate Clang/GCC AddressSanitizer crash dumps with AST findings
node bin/c-vulncore.mjs scan . --asan-log ./asan_crash.log

# Export report to OASIS SARIF 2.1.0 for GitHub Code Scanning
node bin/c-vulncore.mjs scan . --format sarif --output results.sarif

# Export executive Markdown report
node bin/c-vulncore.mjs scan . --format markdown --output report.md

# Run AI-assisted exploitability triage and call graph analysis
node bin/c-vulncore.mjs scan . --triage --call-graph

# Filter findings below exploitability score and enforce CI break on P1 risks
node bin/c-vulncore.mjs scan . --triage --min-exploitability 7.5 --fail-on-triage p1

# Enforce CI break on High or Critical vulnerabilities
node bin/c-vulncore.mjs scan . --fail-on high

# Run hardware-assisted memory safety audit for ARMv8.5-A MTE and CHERI
node bin/c-vulncore.mjs scan . --hardware

# Focus hardware safety audit on ARMv8.5-A MTE or CHERI capabilities
node bin/c-vulncore.mjs scan . --mte
node bin/c-vulncore.mjs scan . --cheri

# Synthesize non-disruptive binary hotpatches and generate C remediation stubs
node bin/c-vulncore.mjs scan . --patch --patch-arch x86_64 --patch-out ./hotpatches
node bin/c-vulncore.mjs scan . --hotpatch-verify

# Run microarchitectural speculation & Spectre/Meltdown side-channel linting
node bin/c-vulncore.mjs scan . --speculation

# Focus speculation audit on Spectre-v1 gadgets or cache timing leaks
node bin/c-vulncore.mjs scan . --spectre-v1
node bin/c-vulncore.mjs scan . --cache-timing

# Run autonomous kernel eBPF bytecode verifier & JIT safety audit
node bin/c-vulncore.mjs scan . --ebpf

# Focus eBPF audit on register safety bounds or JIT privilege boundaries
node bin/c-vulncore.mjs scan . --ebpf-verifier
node bin/c-vulncore.mjs scan . --ebpf-jit

# Run cryptographic constant-time & fault injection (DFA) verification
node bin/c-vulncore.mjs scan . --crypto

# Focus crypto audit on constant-time memcmp timing oracles specifically
node bin/c-vulncore.mjs scan . --constant-time

# Focus crypto audit on DFA glitch simulation & single-check decision gates
node bin/c-vulncore.mjs scan . --fault-injection --glitch-simulate

# Run hypervisor-level confidential computing & memory isolation audit
node bin/c-vulncore.mjs scan . --confidential

# Focus confidential computing audit on page validation or remote attestation
node bin/c-vulncore.mjs scan . --page-state
node bin/c-vulncore.mjs scan . --attestation

# Filter confidential computing audit by enclave architecture (sev-snp, tdx, cca, all)
node bin/c-vulncore.mjs scan . --confidential --enclave-type tdx

# Run post-quantum cryptography (PQC) migration & parameter audit
node bin/c-vulncore.mjs scan . --pqc

# Focus PQC audit on classical cryptography deprecation specifically
node bin/c-vulncore.mjs scan . --pqc-migration

# Focus PQC audit on lattice polynomial NTT modular reduction leaks specifically
node bin/c-vulncore.mjs scan . --lattice-ntt

# Filter PQC audit by scheme (ml-kem, ml-dsa, slh-dsa, all)
node bin/c-vulncore.mjs scan . --pqc --pqc-scheme ml-kem

# Run enclave transient execution & controlled-channel side-channel audit
node bin/c-vulncore.mjs scan . --enclave

# Audit Intel SGX / Enclave AEP address leakage and page fault channels specifically
node bin/c-vulncore.mjs scan . --aep-leakage

# Audit ARM TrustZone SMC world transition register remnants and NS buffer bounds specifically
node bin/c-vulncore.mjs scan . --trustzone-smc --enclave-model trustzone

# Run quantum key distribution (QKD) & photonic entropy audit
node bin/c-vulncore.mjs scan . --qkd

# Audit QKD sifting protocols and QBER threshold assertions specifically
node bin/c-vulncore.mjs scan . --qber-check --qkd-protocol bb84

# Audit optical entropy sources and NIST SP 800-90B continuous health testing specifically
node bin/c-vulncore.mjs scan . --photonic-health

# Audit QKD Cascade/LDPC error reconciliation leakage and syndrome defects specifically
node bin/c-vulncore.mjs scan . --qkd-reconciliation

# Audit Toeplitz hash matrices, Leftover Hash Lemma bounds, and key buffer zeroization specifically
node bin/c-vulncore.mjs scan . --privacy-amplification

# Run formally-verified neural weights & AI model sandboxing audit
node bin/c-vulncore.mjs scan . --neural

# Audit tensor dimension integer overflow and quantization stride defects specifically
node bin/c-vulncore.mjs scan . --tensor-overflow

# Audit AI runtime sandbox escapes, custom op dynamic loading, and host memory boundaries specifically
node bin/c-vulncore.mjs scan . --ai-sandbox

# Filter neural safety audit by AI framework (onnx, gguf, tensorrt, tflite, all)
node bin/c-vulncore.mjs scan . --neural --ai-framework onnx

# Run microcode hardware fault & embedded bootrom glitch audit
node bin/c-vulncore.mjs scan . --microcode

# Audit transient microcode instruction skipping & MSR sequences specifically
node bin/c-vulncore.mjs scan . --microcode-fuzz

# Audit embedded bootrom single-check gates & fuse loops specifically
node bin/c-vulncore.mjs scan . --bootrom-glitch

# Run GPU shader memory bounds & heterogeneous compute audit
node bin/c-vulncore.mjs scan . --gpu

# Audit GPU shared memory bounds & bank conflict race hazards specifically
node bin/c-vulncore.mjs scan . --gpu-bounds

# Audit subgroup cooperative matrix & warp shuffle remnant leaks specifically
node bin/c-vulncore.mjs scan . --subgroup-leak

# Run cryptographic zero-knowledge circuit & arithmetic constraint audit
node bin/c-vulncore.mjs scan . --zk

# Audit ZK under-constrained polynomial division & missing non-zero divisors specifically
node bin/c-vulncore.mjs scan . --zk-constraints

# Audit prover witness generation soundness & constraint desyncs specifically
node bin/c-vulncore.mjs scan . --witness-soundness --zk-framework circom

# Run Linux kernel eBPF LSM security boundary & hook audit
node bin/c-vulncore.mjs scan . --ebpf-lsm

# Audit kernel credential mutation race hazards and task struct RCU specifically
node bin/c-vulncore.mjs scan . --kernel-cred --lsm-hook file_open

# Audit neural operator kernel bounded strides, SMT capacity invariants & tensor non-interference
node bin/c-vulncore.mjs scan . --neural-kernel --tensor-sandbox

# Run Hardware Root-of-Trust SPI/I3C bus cryptographic interception & TPM 2.0 state machine audit
node bin/c-vulncore.mjs scan . --rot

# Focus Hardware RoT audit on SPI/I3C bus framing & anti-replay or TPM 2.0 command state specifically
node bin/c-vulncore.mjs scan . --bus-crypto --rot-protocol spi
node bin/c-vulncore.mjs scan . --tpm-state

# Run Quantum-Resistant Stateful Hash-Based Signature (LMS/XMSS) security audit
node bin/c-vulncore.mjs scan . --shs

# Focus Stateful Hash-Based Signature audit on OTS key reuse or state persistence specifically
node bin/c-vulncore.mjs scan . --ots-reuse --shs-scheme lms
node bin/c-vulncore.mjs scan . --state-persistence

# Run Hardware PCIe CXL Coherent Memory & Link Encryption security audit
node bin/c-vulncore.mjs scan . --cxl

# Focus CXL audit on coherent cache invalidation or PCIe IDE link key rollover specifically
node bin/c-vulncore.mjs scan . --cxl-cache --cxl-protocol cxl.cache
node bin/c-vulncore.mjs scan . --pcie-ide

# Run Continuous-Variable QKD (CV-QKD) Phase Noise & Local Oscillator security audit
node bin/c-vulncore.mjs scan . --cv-qkd

# Focus CV-QKD audit on Local Oscillator intensity tampering or shot noise/excess noise calibration specifically
node bin/c-vulncore.mjs scan . --lo-monitor --cv-qkd-scheme llo
node bin/c-vulncore.mjs scan . --excess-noise

# Run Silicon Die-to-Die UCIe Chiplet Interconnect Encryption & Die Attestation audit
node bin/c-vulncore.mjs scan . --ucie

# Focus UCIe audit on Flit link encryption/replay (`C-SEC-062`) or SPDM/DICE die attestation & DMA apertures (`C-SEC-063`)
node bin/c-vulncore.mjs scan . --ucie-link --ucie-protocol pcie
node bin/c-vulncore.mjs scan . --die-attestation

# Run Neuromorphic Synaptic Spike Weight Invariant & Analog Memristor Drift audit
node bin/c-vulncore.mjs scan . --neuromorphic

# Focus Neuromorphic audit on LIF spike potential overflow (`C-SEC-064`) or Memristor drift & STDP (`C-SEC-065`)
node bin/c-vulncore.mjs scan . --spike-overflow --neuromorphic-model lif
node bin/c-vulncore.mjs scan . --memristor-drift
```

### 3.2. Programmatic API

```javascript
import { audit, formatConsoleReport, formatSarifReport, startLspStdio } from 'c-vulncore';

const results = await audit('./src', {
  irFile: './build/module.ll',
  crossVerify: true,
  fuzz: true,
  fuzzIterations: 100,
  patch: true,
  patchArch: 'x86_64',
  ebpf: true,
  crypto: true,
  confidential: true,
  pqc: true,
  enclave: true,
  qkd: true,
  cvQkd: true,
  neural: true,
  microcode: true,
  gpu: true,
  zk: true,
  rot: true,
  shs: true,
  cxl: true,
  ucie: true,
  triage: true,
  callGraph: true,
});

console.log(formatConsoleReport(results.allFindings, results.summary));
```

### 3.3. Language Server Protocol (LSP 3.17) Mode

```bash
# Start Language Server Protocol daemon over stdio
node bin/c-vulncore.mjs lsp
```

---

## 4. Architecture & Mechanics

```
┌────────────────────────────────────────────────────────────────────────┐
│                        c-vulncore Architecture                         │
└────────────────────────────────────────────────────────────────────────┘
                                    │
          ┌─────────────────────────┴────────────────────────┐
          ▼                                                  ▼
┌──────────────────┐                              ┌──────────────────┐
│   CLI Runner     │                              │    LSP Daemon    │
│ (bin/c-vulncore) │                              │  (JSON-RPC 2.0)  │
└─────────┬────────┘                              └─────────┬────────┘
          │                                                  │
          └─────────────────────────┬────────────────────────┘
                                    ▼
                     ┌──────────────────────────────┐
                     │   Static Analysis Pipeline   │
                     │       (src/index.mjs)        │
                     └──────────────┬───────────────┘
                                    │
       ┌────────────────────────────┼───────────────────────────┐
       ▼                            ▼                           ▼
┌──────────────┐             ┌──────────────┐            ┌──────────────┐
│  C/C++ Lexer │             │ Memory Flow  │            │  63 Security │
│ & AST Parser │────────────▶│  & Pointer   │───────────▶│    Rules     │
│ (Pratt Engine│             │ State Machine│            │ (OWASP 2026) │
└──────────────┘             └──────────────┘            └──────┬───────┘
                                                                │
                                    ┌───────────────────────────┘
                                    ▼
                     ┌──────────────────────────────┐
                     │ Multi-Format Report Exporter │
                     │  (ASCII, JSON, MD, SARIF)    │
                     └──────────────────────────────┘
```

---

## 5. Security Policy

Please review [SECURITY.md](SECURITY.md) for vulnerability disclosure procedures.

---

## 6. License

This project is licensed under the **MIT License** - see the [LICENSE-MIT](LICENSE-MIT) file for details.
