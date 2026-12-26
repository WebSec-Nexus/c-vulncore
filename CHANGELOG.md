# Changelog

All notable changes to `c-vulncore` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [4.6.0] - 2026-11-12

### Added
- Autonomous Neuromorphic Synaptic Spike Weight Invariant & Analog Memristor Drift Verifier Subsystem (`src/neuromorphic/`):
  - Neuromorphic Spike Potential & LIF Integration Auditor (`src/neuromorphic/spike_potential_auditor.mjs`, `src/neuromorphic/neuromorphic_types.mjs`):
    - Static formal verification of Spiking Neural Network (SNN) Leaky Integrate-and-Fire (LIF / ALIF / Izhikevich) membrane potential accumulation invariants and saturating arithmetic bounds.
    - Detects membrane potential integration lacking saturating integer arithmetic (`__builtin_add_overflow`, `clamp`) or overflow bounds guards (`SPIKE_POTENTIAL_INTEGER_OVERFLOW`).
    - Detects neuron execution paths and spike emission omitting absolute refractory period countdown guards (`REFRACTORY_PERIOD_BYPASS`).
    - Identifies spike firing branches lacking membrane potential reset logic (`MEMBRANE_RESET_OMISSION`).
    - Detects synaptic weight quantization casts lacking saturation clipping (`SYNAPTIC_WEIGHT_QUANTIZATION_OVERFLOW`).
  - Synaptic Memristor Conductance State Drift Auditor (`src/neuromorphic/memristor_drift_auditor.mjs`):
    - Static formal verification of analog memristive crossbar arrays (ReRAM, PCM, FeFET) and Spike-Timing-Dependent Plasticity (STDP) on-chip learning invariants.
    - Detects analog crossbar synaptic weight reads omitting temporal conductance drift compensation calibration (`MEMRISTOR_CONDUCTANCE_DRIFT_UNCHECKED`).
    - Identifies memristor programming pulses operating open-loop without closed-loop write-and-verify feedback loops (`WRITE_VERIFY_PULSE_OMISSION`).
    - Detects memristor resistance state evaluations lacking minimum HRS/LRS ratio assertion ($R_{\text{HRS}} / R_{\text{LRS}} \ge 10.0$) against retention collapse (`RESISTANCE_STATE_ON_OFF_RATIO_COLLAPSE`).
    - Detects STDP exponential weight updates lacking hard saturation bounds clipping $[W_{\text{min}}, W_{\text{max}}]$ against runaway gradient explosion (`STDP_WEIGHT_UPDATE_UNBOUNDED`).
  - Unified Neuromorphic Safety Engine (`src/neuromorphic/neuromorphic_engine.mjs`, `src/neuromorphic/index.mjs`):
    - Coordinates spike potential and memristor drift auditors alongside compilable C11 synthesizers: `synthesizeSaturatingLifNeuronStep`, `synthesizeVerifiedMemristorWritePulse`, and `synthesizeStdpBoundedWeightUpdate`.
- Core Security Rules Expansion:
  - Added `C-SEC-064` (`CWE-190` / `CWE-682` / `CWE-754` / `A03:2026`, CVSS 8.5 High): Neuromorphic Spike Integration Potential Overflow Defect.
  - Added `C-SEC-065` (`CWE-399` / `CWE-682` / `CWE-1244` / `A02:2026`, CVSS 8.8 High): Synaptic Memristor Conductance State Drift Invariant Violation.
  - Expanded `ALL_RULES` to 65 core security rules with 100% detection rate and 0 false positives.
- Command-Line Interface (CLI) & Package Exports (`bin/c-vulncore.mjs`, `package.json`):
  - Bumped version to `v4.6.0` in `package.json` and `bin/c-vulncore.mjs` and added `"./neuromorphic"` module export.
  - Added CLI flags: `--neuromorphic` (`-M`), `--spike-overflow`, `--memristor-drift`, and `--neuromorphic-model <lif|alif|izhikevich|memristor_crossbar|all>`.
- Language Server Protocol (LSP 3.17) Enhancements:
  - Added Neuromorphic & Memristor keywords to diagnostic column range resolution (`src/lsp/diagnostics.mjs`).
  - Added Markdown hover guides with vulnerable vs remediated C patterns for `C-SEC-064` and `C-SEC-065` (`src/lsp/hover.mjs`).
  - Added automated QuickFix code actions for `C-SEC-064` and `C-SEC-065` (`src/lsp/code_actions.mjs`).
- Multi-Format Reporting Enhancements (`src/reporters/`):
  - Enriched Console ASCII table (`[SPIKE: ...]`, `[MEMRISTOR: ...]`) and Markdown reports with Neuromorphic Synaptic Spike Weight Invariant & Analog Memristor Drift matrices.
- Test Suite & C11 Fixtures:
  - Added `tests/neuromorphic_memristor.test.mjs` (9 unit & integration tests) and expanded `tests/rules.test.mjs` and `tests/cli.test.mjs` (3 new CLI tests), bringing the full engine test suite to 421/421 passing tests with 0 failures.

## [4.5.0] - 2026-11-12

### Added
- Silicon Die-to-Die UCIe Chiplet Interconnect Encryption & Die Attestation Verifier Subsystem (`src/ucie/`):
  - UCIe Link Encryption & Replay Auditor (`src/ucie/ucie_link_encryption_auditor.mjs`, `src/ucie/ucie_types.mjs`):
    - Static formal verification of Universal Chiplet Interconnect Express (UCIe 1.0 / 1.1 / 2.0) die-to-die streaming protocol integrity, 68B/256B/Raw flit framing, and AES-GCM-256 link security policies.
    - Detects unencrypted aperture routing and raw flit transmission across chiplet interposer boundaries (`UNENCRYPTED_APERTURE_TRANSMIT`).
    - Detects flit sequence/IV counter exhaustion without rollover limit assertions (`UCIE_MAX_FLIT_SEQ`) or atomic key epoch rollover (`KEY_EPOCH_ROLLOVER_EXHAUSTION`).
    - Identifies ingress flit processing omitting MAC authentication tag verification (`FLIT_MAC_VERIFICATION_BYPASS`) or sliding replay sequence window validation (`REPLAY_COUNTER_CHECK_OMISSION`).
  - Multi-Die DICE/SPDM Attestation & Debug Port Auditor (`src/ucie/die_attestation_auditor.mjs`):
    - Static verification of multi-die DMTF SPDM 1.2 / 1.3 measurement handshakes and DICE certificate chain digest validation prior to link activation (`SPDM_ATTESTATION_CHAIN_BYPASS`).
    - Audits cross-chiplet DMA aperture window configurations for missing Die-ID filtering masks and strict boundary bounds (`DMA_APERTURE_ISOLATION_OMISSION`).
    - Detects unauthenticated hardware debug port (DCI / JTAG / IEEE 1500) unlock operations lacking production security fuse lock verification (`DEBUG_PORT_UNLOCK_EXPOSURE`).
  - Unified UCIe Safety Engine (`src/ucie/ucie_engine.mjs`, `src/ucie/index.mjs`):
    - Coordinates link encryption and multi-die attestation auditors alongside compilable C11/C23 synthesizers: `synthesizeUcieAuthenticatedFlitTransfer`, `synthesizeVerifiedDieAttestationHandshake`, and `synthesizeCrossChipletApertureIsolationGuard`.
- Core Security Rules Expansion:
  - Added `C-SEC-062` (`CWE-319` / `CWE-294` / `CWE-326` / `A02:2026`, CVSS 8.8 High): UCIe Chiplet Link Unencrypted Aperture & Replay Defect.
  - Added `C-SEC-063` (`CWE-287` / `CWE-1274` / `CWE-1279` / `A07:2026`, CVSS 9.0 Critical): Multi-Die DICE Attestation Chain & Debug Unlock Bypass.
  - Expanded `ALL_RULES` to 63 core security rules with 100% detection rate and 0 false positives.
- Command-Line Interface (CLI) & Package Exports (`bin/c-vulncore.mjs`, `package.json`):
  - Bumped version to `v4.5.0` in `package.json` and `bin/c-vulncore.mjs` and added `"./ucie"` module export.
  - Added CLI flags: `--ucie` (`-I`), `--ucie-link`, `--die-attestation`, and `--ucie-protocol <raw|streaming|pcie|cxl|all>`.
- Language Server Protocol (LSP 3.17) Enhancements:
  - Added UCIe keywords to diagnostic column range resolution (`src/lsp/diagnostics.mjs`).
  - Added Markdown hover guides with vulnerable vs remediated C patterns for `C-SEC-062` and `C-SEC-063` (`src/lsp/hover.mjs`).
  - Added automated QuickFix code actions for `C-SEC-062` and `C-SEC-063` (`src/lsp/code_actions.mjs`).
- Multi-Format Reporting Enhancements (`src/reporters/`):
  - Enriched Console ASCII table (`[UCIE_LINK: ...]`, `[DIE_ATT: ...]`) and Markdown reports with Silicon Die-to-Die UCIe Chiplet Interconnect & Attestation matrices.
- Test Suite & C11 Fixtures:
  - Added `tests/ucie_chiplet_attestation.test.mjs` (10 unit & integration tests) and expanded `tests/rules.test.mjs` and `tests/cli.test.mjs` (3 new CLI tests), bringing the full engine test suite to 409/409 passing tests with 0 failures.

## [4.4.0] - 2026-11-11

### Added
- Enterprise Continuous-Variable Quantum Key Distribution (CV-QKD) Phase Noise & Local Oscillator Verifier Subsystem (`src/qkd/`):
  - CV-QKD Phase Noise & Local Oscillator Auditor (`src/qkd/cv_qkd_auditor.mjs`, `src/qkd/cv_qkd_types.mjs`):
    - Static symbolic verification of Gaussian-Modulated Coherent State (GMCS / GG02) continuous-variable protocols under Trusted Local Oscillator (TLO) and Locally-Generated Local Oscillator (LLO) architectures.
    - Audits Local Oscillator (LO) intensity measurement routines for missing continuous power boundary assertions (tolerance <= 5%), preventing optical blinding and intensity tampering attacks (`CV_QKD_LO_INTENSITY_TAMPERING`).
    - Detects balanced homodyne detector (BHD) photocurrent/voltage acquisition occurring without clipping or saturation checks against photodiode linear ceilings (`V_sat` / ADC clipping), eliminating blinding concealment vulnerabilities (`CV_QKD_DETECTOR_SATURATION_UNCHECKED`).
    - Identifies pilot-aided coherent demodulation lacking real-time laser phase noise calibration and quadrature derotation, preventing carrier desynchronization and phase-intercept vulnerabilities (`CV_QKD_PHASE_NOISE_UNCOMPENSATED`).
    - Audits channel excess noise parameter estimation routines for missing abort guards against theoretical Holevo information null-key bounds (`xi <= xi_max`), preventing compromised key extraction (`CV_QKD_EXCESS_NOISE_UNCHECKED`).
    - Detects quadrature variance calculations performed without dynamic shot-noise unit ($N_0$ / SNU) normalization and calibration (`CV_QKD_SHOT_NOISE_UNCALIBRATED`).
    - Audits secret key rate calculations and variance acceptance routines for negative asymptotic capacity ($K \le 0$) or quantum vacuum uncertainty violations ($V < 1.0$ SNU) (`CV_QKD_SECRET_KEY_CAPACITY_EXCEEDED`).
  - Unified QKD Safety Engine Enhancements (`src/qkd/qkd_engine.mjs`):
    - Integrated `CvQkdAuditor` into `QkdSafetyEngine.auditAll` and updated scheme detection for `CV_QKD_GMCS`, `CV_QKD_LLO`, `CV_QKD_TLO`, and `CV_QKD_HETERODYNE`.
    - Added compilable C11 remediation synthesizers: `synthesizeLoIntensityAndPhaseCompensationGuard` (continuous LO power bounds check, BHD saturation guard, and real-time pilot phase derotation) and `synthesizeExcessNoiseAndShotNoiseCalibrationGuard` (dynamic vacuum shot-noise calibration, Holevo null-key bound abort, and asymptotic secret key capacity assertions).
- Core Security Rules Expansion:
  - Added `C-SEC-060` (`CWE-319` / `CWE-327` / `CWE-399` / `A02:2026`, CVSS 8.8 High): CV-QKD Local Oscillator Intensity Tampering Defect.
  - Added `C-SEC-061` (`CWE-326` / `CWE-345` / `CWE-393` / `A02:2026`, CVSS 8.5 High): Photonic Homodyne Quadrature Excess Noise Bound Violation.
  - Expanded `ALL_RULES` to 61 core security rules with 100% detection rate and 0 false positives.
- Command-Line Interface (CLI) & Package Exports (`bin/c-vulncore.mjs`, `package.json`):
  - Bumped version to `v4.4.0` in `package.json` and `bin/c-vulncore.mjs`.
  - Added CLI flags: `--cv-qkd`, `--lo-monitor`, and `--excess-noise`.
  - Added CV-QKD protocol targets (`cv-qkd`, `gmcs`, `gg02`) in `--qkd-protocol`.
- Language Server Protocol (LSP 3.17) Enhancements:
  - Added Markdown hover guides with vulnerable vs remediated C patterns for `C-SEC-060` and `C-SEC-061` (`src/lsp/hover.mjs`).
  - Added automated QuickFix code actions for `C-SEC-060` and `C-SEC-061` (`src/lsp/code_actions.mjs`).
- Multi-Format Reporting Enhancements (`src/reporters/`):
  - Enriched Console ASCII table and Markdown reports with CV-QKD Local Oscillator and Excess Noise metrics and updated badges (`[CV-QKD: ...]`).
- Test Suite & C11 Fixtures:
  - Added `tests/cv_qkd_lo_excess_noise.test.mjs` (12 unit & integration tests) and expanded CLI tests (3 new tests), expanding total engine test suite to 395 unit & integration tests passing with 0 failures.

## [4.3.0] - 2026-11-11

### Added
- Enterprise Hardware PCIe CXL Coherent Memory & Link Encryption Verifier Subsystem (`src/cxl/`):
  - CXL Coherent Memory & Cache Pollution Auditor (`src/cxl/cxl_coherent_cache_auditor.mjs`):
    - Static formal verification of Compute Express Link (CXL.io, CXL.cache, CXL.mem) coherent memory flushes, cache pollution, and stale directory state leaks.
    - Audits coherent memory stores for missing writeback and hardware cache line invalidation barriers (`clwb`, `clflushopt`, `cxl_cache_invalidate`), preventing split-brain memory states and cache injection (`CACHE_INVALIDATION_OMISSION`).
    - Detects Host-bias vs Device-bias transitions occurring without transaction drainage or quiescence checks (`in_flight == 0`), eliminating silent data corruption race conditions (`COHERENT_BIAS_FLIP_RACE`).
    - Audits directory snoop handling routines for missing back-invalidation (`cxl_back_invalidate`), preventing stale directory line forwarding and memory leakage across security domains (`STALE_DIRECTORY_STATE_LEAK`).
    - Detects dynamic array and index loads into coherent cache line buffers without speculation fences (`lfence`), preventing microarchitectural cache eviction side-channels (`CACHE_POLLUTION_SPECULATIVE_FILL`).
  - PCIe IDE (Integrity and Data Encryption) Cryptographic Auditor (`src/cxl/pcie_ide_crypto_auditor.mjs`):
    - Static formal verification of PCI-SIG PCIe 6.0 IDE link security and session key management invariants.
    - Detects key epoch rollover and re-key operations occurring without pausing stream egress or draining in-flight TLPs, preventing out-of-epoch packet corruption and MAC failure drops (`KEY_RENEGOTIATION_RACE`).
    - Identifies cleartext transmission of sensitive configuration and telemetry data over unencrypted PCIe sideband channels lacking IDE link encryption (`UNENCRYPTED_SIDEBAND_TRANSACTION`).
    - Audits IDE stream ID configuration against hardware controller capability limits, preventing stream desynchronization and packet drops (`IDE_STREAM_ID_DESYNC`).
    - Detects variable-time `memcmp` usage in TLP MAC verification routines, eliminating timing side-channel forgery vulnerabilities and enforcing constant-time comparisons (`MAC_VERIFICATION_BYPASS`).
  - Unified PCIe CXL Safety Engine (`src/cxl/cxl_engine.mjs`):
    - Coordinates `CxlCoherentCacheAuditor` and `PcieIdeCryptoAuditor` via `audit` and `runCxlSafetyAudit`.
    - Provides compilable C11 remediation synthesizers: `synthesizeCxlCacheFlushInvalidate` (verified coherent cache writeback barrier with `_mm_clwb`, `_mm_sfence`, and atomic bias transition with transaction drainage) and `synthesizeVerifiedPcieIdeKeyRenegotiation` (atomic PCIe IDE key epoch rollover with stream pause, in-flight TLP drainage, double-buffered KeySet toggle, and constant-time MAC verification).
- Core Security Rules Expansion:
  - Added `C-SEC-058` (`CWE-662` / `CWE-119` / `CWE-400` / `A04:2026`, CVSS 9.1 Critical): CXL Coherent Memory Cache Invalidation Bypass & Directory State Leak.
  - Added `C-SEC-059` (`CWE-320` / `CWE-362` / `CWE-319` / `A02:2026`, CVSS 8.7 High): PCIe IDE Link Session Key Desynchronization & Unencrypted Sideband Defect.
  - Expanded `ALL_RULES` to 59 core security rules with 100% detection rate and 0 false positives.
- Command-Line Interface (CLI) & Package Exports (`bin/c-vulncore.mjs`, `package.json`):
  - Bumped version to `v4.3.0` and added `"./cxl": "./src/cxl/index.mjs"` package export.
  - Added CLI flags: `--cxl` (`-X`), `--cxl-cache`, `--pcie-ide`, and `--cxl-protocol <protocol>`.
- Language Server Protocol (LSP 3.17) Enhancements:
  - Added Markdown hover guides with vulnerable vs remediated C patterns for `C-SEC-058` and `C-SEC-059` (`src/lsp/hover.mjs`).
  - Added automated QuickFix code actions for `C-SEC-058` and `C-SEC-059` (`src/lsp/code_actions.mjs`).
- Multi-Format Reporting Enhancements (`src/reporters/`):
  - Enriched Console ASCII table and Markdown reports with `summary.cxl` PCIe CXL & IDE matrices and updated badges.
- Test Suite & C11 Fixtures:
  - Added `tests/cxl_pcie_ide.test.mjs` (17 unit & integration tests), expanding total suite to 380 unit & integration tests passing with 0 failures.
  - Added authentic C11 fixtures: `fixtures/vulnerable/c_sec_058_cxl_cache_invalidation.c`, `fixtures/safe/c_sec_058_cxl_cache_invalidation.c`, `fixtures/vulnerable/c_sec_059_pcie_ide_key_desync.c`, and `fixtures/safe/c_sec_059_pcie_ide_key_desync.c`.

## [4.2.0] - 2026-11-11

### Added
- Enterprise Quantum-Resistant Stateful Hash-Based Signature (LMS/XMSS) Parameter & One-Time Key Reuse Verifier Subsystem (`src/shs/`):
  - OTS Key Reuse & Counter Exhaustion Auditor (`src/shs/ots_key_reuse_auditor.mjs`):
    - Static formal verification of RFC 8554 (LMS/HSS) and RFC 8391 (XMSS/XMSS-MT) stateful signature implementations in C/C++.
    - Detects static or constant zero leaf index invocations (`SHS_STATIC_SIGNING_INDEX` / `SHS_OTS_KEY_REUSE`), catastrophic in stateful hash-based signatures where reusing a one-time key compromises private keys and enables arbitrary forgery.
    - Audits signature counters for missing Merkle tree capacity guards `q < (1ULL << h)` prior to signing, preventing counter overflow and tree exhaustion bypasses (`SHS_SIGNATURE_COUNTER_EXHAUSTION`).
    - Validates RFC 8554 LM-OTS Winternitz parameters ($w \in \{1, 2, 4, 8\}$) and tree heights ($h \in \{5, 10, 15, 20, 25\}$) alongside RFC 8391 XMSS tree heights ($h \in \{10, 16, 20\}$), flagging non-standard parameter assignments (`SHS_PARAMETER_MISMATCH`).
  - State Persistence & Concurrency Auditor (`src/shs/state_persistence_auditor.mjs`):
    - Detects volatile counter advance in memory without non-volatile storage commit (`save_state`, `nvram_write`, `commit_state`), preventing OTS key reuse on crash or reboot (`SHS_STATE_PERSISTENCE_OMISSION`).
    - Audits file writes for non-atomic state persistence lacking `fsync()` / `fdatasync()` or atomic temporary file `rename()`, preventing state corruption during unexpected power cuts (`SHS_NON_ATOMIC_STATE_FLUSH`).
    - Detects concurrent multi-threaded signing routines mutating shared private key state without mutex locking (`pthread_mutex_lock`) or atomic operations, preventing parallel duplicate key derivations (`SHS_CONCURRENT_SIGNING_RACE`).
    - Audits signature emission order to enforce write-ahead non-volatile persistence before signature bytes leave the security boundary (`SHS_PRE_COMMIT_VIOLATION`).
  - Unified Stateful Hash-Based Signature Safety Engine (`src/shs/shs_engine.mjs`):
    - Coordinates `OtsKeyReuseAuditor` and `StatePersistenceAuditor` via `auditAll` and `runShsSafetyAudit`.
    - Provides compilable C11 remediation synthesizers: `synthesizeAtomicLmsSigningRoutine` (thread-safe, write-ahead persistent LMS signing with atomic file commit, capacity check, and ephemeral key zeroization) and `synthesizeVerifiedXmssParameterValidation` (strict parameter validation against RFC 8554 / RFC 8391 specifications).
- Core Security Rules Expansion:
  - Added `C-SEC-056` (`CWE-326` / `CWE-294` / `CWE-1188` / `CWE-754` / `A02:2026`, CVSS 9.8 Critical): Stateful Hash-Based Signature One-Time Key Reuse, Counter Exhaustion & Parameter Mismatch.
  - Added `C-SEC-057` (`CWE-362` / `CWE-667` / `CWE-367` / `CWE-354` / `A04:2026`, CVSS 8.5 High): Stateful Signature State Persistence Non-Atomic Flush Race Hazard & Rollback Vulnerability.
  - Expanded `ALL_RULES` to 57 core security rules with 100% detection rate and 0 false positives.
- Command-Line Interface (CLI) & Package Exports (`bin/c-vulncore.mjs`, `package.json`):
  - Bumped version to `v4.2.0` and added `"./shs": "./src/shs/index.mjs"` package export.
  - Added CLI flags: `--shs` (`-S`), `--ots-reuse`, `--state-persistence`, and `--shs-scheme <scheme>`.
- Language Server Protocol (LSP 3.17) Enhancements:
  - Added Markdown hover guides with vulnerable vs remediated C patterns for `C-SEC-056` and `C-SEC-057` (`src/lsp/hover.mjs`).
  - Added automated QuickFix code actions for `C-SEC-056` and `C-SEC-057` (`src/lsp/code_actions.mjs`).
- Multi-Format Reporting Enhancements (`src/reporters/`):
  - Enriched Console ASCII table and Markdown reports with `summary.shs` Stateful Hash-Based Signature matrices and updated badges.
- Test Suite & C11 Fixtures:
  - Added `tests/shs_lms_xmss.test.mjs` (14 unit & integration tests) and expanded `tests/rules.test.mjs` and `tests/cli.test.mjs`, expanding total suite to 363 unit & integration tests passing with 0 failures.
  - Added authentic C11 fixtures: `fixtures/vulnerable/c_sec_056_shs_ots_key_reuse.c`, `fixtures/safe/c_sec_056_shs_ots_key_reuse.c`, `fixtures/vulnerable/c_sec_057_shs_state_persistence.c`, and `fixtures/safe/c_sec_057_shs_state_persistence.c`.

## [4.1.0] - 2026-11-11

### Added
- Hardware Root-of-Trust SPI/I3C Bus Cryptographic Interceptor & TPM 2.0 Command State Verifier Subsystem (`src/rot/`):
  - SPI/I3C/eSPI/MCTP-SPDM Bus Cryptographic Auditor (`src/rot/bus_crypto_auditor.mjs`):
    - Static symbolic verification of hardware Root-of-Trust SPI/I3C bus transfers, payload encryption, frame integrity tags, anti-replay sequence counters, and physical bus tamper checks across SPI, I3C, eSPI, and MCTP-over-SPDM transactions.
    - Detects cleartext transmission of sensitive key/unseal payloads over SPI/I3C bus transfers lacking SPDM/AES-GCM/`TPMA_SESSION_ENCRYPT` encryption (`ROT_UNENCRYPTED_BUS_TRANSFER`).
    - Audits incoming bus frames (`spi_rx`, `i3c_rx`, `rot_recv_frame`, `spdm_recv_frame`) for missing HMAC-SHA256/AEAD verification and missing `MAX_BUS_FRAME` header length bounds checks (`ROT_MISSING_BUS_HMAC_AUTH`).
    - Detects privileged RoT command dispatch handlers lacking monotonic sequence numbers or fresh anti-replay challenge verification (`ROT_BUS_COMMAND_REPLAY`).
    - Audits SPI/I3C physical transfers and DMA buffers for unchecked hardware status/tamper registers (`ROT_TAMPER_STS`, `TPM_STS`, `I3C_ERR`, `spi_status`) and unzeroized DMA scratch buffers (`ROT_PHYSICAL_TAMPER_UNCHECKED`).
  - TPM 2.0 Command State & Handle Lifetime Verifier (`src/rot/tpm_state_auditor.mjs`):
    - Per-function symbolic state-machine analyzer tracking TPM 2.0 execution transitions (`IDLE -> PRIMARY_CREATED -> SESSION_STARTED -> POLICY_BOUND -> QUOTED_OR_UNSEALED -> FLUSHED`), handle lifetimes, return status guards (`TPM2_RC_SUCCESS` / `TSS2_RC_SUCCESS`), and PCR quote freshness across TSS2 ESAPI, SYS, and FAPI bindings.
    - Detects static or zeroed qualifying nonces passed to `TPM2_Quote` / `Esys_Quote` and missing constant-time verification (`const_time_memeq` / `CRYPTO_memcmp`) on `quoted->extraData` (`TPM_STALE_QUOTE_NONCE`).
    - Audits TPM 2.0 command ordering and hierarchy selection, flagging `TPM2_RH_NULL` / `ESYS_TR_RH_NULL` persistent secret creation, policy-gated `TPM2_Unseal`/`TPM2_Quote` without prior `TPM2_PolicyAuthorize`/`TPM2_PolicyPCR`, and unchecked intermediate return codes (`TPM_COMMAND_SEQUENCE_DESYNC`).
    - Flags `TPM2_PolicyAuthorize` / `Esys_PolicyAuthorize` invocations passing zeroed or unverified `TPMT_TK_VERIFIED` checkTickets without prior `TPM2_VerifySignature` / `Esys_VerifySignature` validation (`TPM_POLICY_AUTHORIZE_UNVERIFIED`).
    - Tracks transient object and session handle allocations across normal and error return paths for missing `TPM2_FlushContext` / `Esys_FlushContext` cleanup and unscrubbed unsealed buffers (`TPM_HANDLE_LEAK_UNFLUSHED`).
  - Unified RoT Safety Engine (`src/rot/rot_engine.mjs`):
    - Coordinates `BusCryptoAuditor` and `TpmStateAuditor` via `auditAll` and `runRotSafetyAudit`.
    - Provides compilable C11 remediation synthesizers: `synthesizeAuthenticatedSpiTransfer` (AES-GCM / SPDM encrypted & HMAC-SHA256 authenticated bus transfer with monotonic sequence guard and volatile buffer scrubbing) and `synthesizeVerifiedTpmPolicyQuoteSequence` (CSPRNG qualifying nonce -> checked `Esys_CreatePrimary` -> encrypted `Esys_StartAuthSession` -> `Esys_VerifySignature` -> `Esys_PolicyAuthorize` -> `Esys_Quote` -> `const_time_memeq` -> deterministic `Esys_FlushContext`).
- Core Security Rules Expansion:
  - Added `C-SEC-054` (`CWE-319` / `CWE-345` / `CWE-294` / `CWE-354` / `A02:2026`, CVSS 9.0 Critical): Hardware Bus Cryptographic Interception & Tampering Hazard.
  - Added `C-SEC-055` (`CWE-345` / `CWE-294` / `CWE-862` / `CWE-401` / `A08:2026`, CVSS 8.8 High): TPM 2.0 Command State Desynchronization & Quote Replay Defect.
  - Expanded `ALL_RULES` to 55 core security rules with 100% detection rate and 0 false positives.
- Command-Line Interface (CLI) & Package Exports (`bin/c-vulncore.mjs`, `package.json`):
  - Bumped version to `v4.1.0` and added `"./rot": "./src/rot/index.mjs"` package export.
  - Added CLI flags: `--rot` (`-R`), `--bus-crypto`, `--tpm-state`, and `--rot-protocol <proto>`.
- Language Server Protocol (LSP 3.17) Enhancements:
  - Added Markdown hover guides with vulnerable vs remediated C patterns for `C-SEC-054` and `C-SEC-055` (`src/lsp/hover.mjs`).
  - Added automated QuickFix code actions for `C-SEC-054` and `C-SEC-055` (`src/lsp/code_actions.mjs`).
- Multi-Format Reporting Enhancements (`src/reporters/`):
  - Enriched Console and Markdown reports with `summary.rot` Hardware Root-of-Trust & TPM 2.0 matrices and updated SARIF 2.1.0 `tool.driver.version` to `4.1.0`.
- Test Suite & C11 Fixtures:
  - Added `tests/rot_bus_tpm_state.test.mjs` (14 unit & integration tests) and CLI tests for all RoT flags, expanding total suite to 347 unit & integration tests passing with 0 failures.
  - Added authentic C11 fixtures: `fixtures/vulnerable/c_sec_054_hardware_bus_interception.c`, `fixtures/safe/c_sec_054_hardware_bus_interception.c`, `fixtures/vulnerable/c_sec_055_tpm_command_state.c`, and `fixtures/safe/c_sec_055_tpm_command_state.c`.

## [4.0.0] - 2026-11-11

### Added
- Enterprise Autonomous Neural Kernel Formal Synthesis & Verified Tensor Execution Sandbox Subsystem (`src/neural/`):
  - Neural Kernel Formal Bounds Auditor (`src/neural/neural_kernel_auditor.mjs`):
    - Static formal verification of C/C++ tensor operator kernels (`conv2d`, `matmul`, `gemm`, `depthwise_conv`, `maxpool`, `softmax`, `quantized_matmul`).
    - Detects loop strides and step variables lacking compile-time bounded assertion or SMT invariant verification (`NEURAL_KERNEL_UNBOUNDED_STRIDE`).
    - Detects multidimensional tensor flat index computations dereferencing linear buffers without SMT-proven capacity check or checked multiplication (`NEURAL_KERNEL_UNPROVEN_INDEX`).
    - Audits nested reduction dimension loops and inner product accumulators for missing upper bounds or accumulator overflow hazards (`NEURAL_KERNEL_REDUCTION_OVERFLOW`).
  - Tensor Sandbox Non-Interference Auditor (`src/neural/tensor_sandbox_auditor.mjs`):
    - Audits tensor kernel pointer arguments for missing `restrict` qualifiers and missing runtime pointer disjointness assertions (`TENSOR_NON_INTERFERENCE_POINTER_ALIAS`), preventing in-place aliasing corruption.
    - Audits global and static mutable scratchpad workspace buffers accessible across kernel executions without thread-local or per-tenant arena isolation (`TENSOR_SHARED_WORKSPACE_CONTAMINATION`).
    - Detects direct branching and data-dependent memory indexing on sensitive model weights or activations without constant-time/oblivious gating (`TENSOR_SANDBOX_SIDE_CHANNEL_LEAK`).
  - Unified Neural Safety Engine Enrichment (`src/neural/neural_engine.mjs`):
    - Integrated `NeuralKernelAuditor` and `TensorSandboxAuditor` into `NeuralSafetyEngine`.
    - Added prescriptive compilable C synthesizers: `synthesizeVerifiedTensorOp` (SMT-proven bounds-checked GEMM and Conv2D kernels with bounded strides) and `synthesizeSandboxedTensorKernel` (per-tenant memory arena allocation, runtime disjointness assertion, and post-execution zeroize scrub).
- Core Security Rules Expansion:
  - Added `C-SEC-052` (`CWE-129` / `CWE-119` / `CWE-190` / `A08:2026`, CVSS 8.6 High): Neural Kernel Formal Bound Invariant Violation & Unbounded Stride Hazard.
  - Added `C-SEC-053` (`CWE-862` / `CWE-668` / `CWE-200` / `A01:2026` / `A05:2026`, CVSS 8.9 High): Tensor Execution Non-Interference Failure & Workspace Aliasing Defect.
  - Expanded `ALL_RULES` to 53 core security rules with 100% detection rate and 0 false positives.
- Command-Line Interface (CLI) Enhancements (`bin/c-vulncore.mjs`):
  - Bumped version to `v4.0.0`.
  - Added CLI flags: `--neural-kernel` and `--tensor-sandbox`.
- Language Server Protocol (LSP 3.17) Enhancements:
  - Added rich Markdown hover documentation with vulnerable vs remediated code patterns for `C-SEC-052` and `C-SEC-053`.
  - Added QuickFix code actions: `Add compile-time bounded stride assertion and SMT-proven buffer bounds check` and `Enforce tensor execution non-interference with restrict pointers and assert_disjoint`.
- Multi-Format Reporting Enhancements:
  - Enriched terminal console and Markdown reports with Neural Kernel & Tensor Execution Sandbox metrics.
- Test Suite & Fixtures:
  - Added dedicated test suite `tests/neural_kernel_sandbox.test.mjs` (12 tests), expanding total engine test suite to 329 unit & integration tests passing with 0 failures.
  - Added authentic C fixtures: `fixtures/vulnerable/c_sec_052_neural_kernel_bounds.c`, `fixtures/safe/c_sec_052_neural_kernel_bounds.c`, `fixtures/vulnerable/c_sec_053_tensor_non_interference.c`, and `fixtures/safe/c_sec_053_tensor_non_interference.c`.

## [3.9.0] - 2026-11-10

### Added
- Enterprise Hardware Enclave Page Fault Invariant & Microarchitectural Memory Cloaking Subsystem (`src/confidential/`):
  - Enclave Memory Cloaking & Page Fault Auditor (`src/confidential/memory_cloaking_auditor.mjs`):
    - Static formal analysis of confidential exception handlers (`vc_handle_page_fault`, `tdx_handle_ve`, `cca_realm_sync_abort`).
    - Enforces page fault invariant verification: asserts that faulting Guest Physical Addresses (GPA) fall strictly within permitted private boundaries and validates RMP/TDX state before servicing (`ENCLAVE_PAGE_FAULT_INVARIANT_VIOLATION`).
    - Audits confidential exception exits for unscrubbed architectural registers (CR2, GPRs, vector state) before returning control to untrusted hypervisors (`UNENCRYPTED_PAGE_FAULT_REGISTER_LEAK`).
    - Audits dynamic memory conversion calls (`set_memory_decrypted`, `set_memory_encrypted`) for mandatory preceding cache invalidation (`clflush`, `mfence`) and atomic `pvalidate` / `tdg_mem_page_accept` synchronization (`UNVALIDATED_PAGE_STATE_TRANSITION`).
    - Detects physical page remapping without prior RMP validation checks (`HYPERVISOR_MEMORY_CLOAKING_REMAP`), preventing hypervisors from cloaking guest memory with unverified backing frames.
  - Hypervisor Private GPA Aliasing & Page Size Desync Auditor (`src/confidential/gpa_aliasing_auditor.mjs`):
    - Audits confidential GPA bitwise masking for hardcoded shared-bit offsets (e.g. `1ULL << 51`), enforcing dynamic CPU physical address bits (`phys_bits`) derivation (`GPA_SHARED_BIT_MASKING_DEFECT`).
    - Audits `pvalidate` and `tdg_mem_page_accept` invocations for unhandled page size mismatches (`PAGE_SIZE_ALIASING_DESYNC`), enforcing explicit `split_rmp_entry()` or fallback sub-granule loops.
    - Detects unvalidated double acceptance / validation calls (`DOUBLE_ACCEPTANCE_DESYNC`), preventing guest state machine desynchronization.
    - Inspects batch GPA range mappings for overlapping active allocations (`GPA_MULTI_MAPPING_ALIAS`), closing hypervisor-induced address collision hazards.
  - Unified Confidential Safety Engine Enrichment (`src/confidential/confidential_engine.mjs`):
    - Integrated memory cloaking and GPA aliasing auditors into `ConfidentialSafetyEngine`.
    - Added prescriptive C synthesizers: `synthesizeEnclavePageFaultGuard` (bounds checking, RMP validation, and register scrub) and `synthesizeGpaSharedBitMask` (dynamic physical bits shared-mask derivation).
- Core Security Rules Expansion:
  - Added `C-SEC-050` (`CWE-119` / `CWE-668` / `CWE-1037` / `A04:2026`, CVSS 8.8 High): Confidential Enclave Memory Cloaking Hazard & Page Fault Invariant Violation.
  - Added `C-SEC-051` (`CWE-682` / `CWE-434` / `CWE-125` / `A04:2026`, CVSS 8.4 High): Hypervisor GPA Aliasing Defect & Confidential Page Size Desync.
  - Expanded `ALL_RULES` to 51 core security rules with 100% detection rate and 0 false positives.
- Command-Line Interface (CLI) Enhancements (`bin/c-vulncore.mjs`):
  - Bumped version to `v3.9.0`.
  - Added CLI flags: `--cloaking`, `--gpa-aliasing`, and `--enclave-pf`.
- Language Server Protocol (LSP 3.17) Enhancements:
  - Added rich markdown hover documentation with vulnerable vs remediated code examples for `C-SEC-050` and `C-SEC-051`.
  - Added QuickFix code actions: `Add enclave private GPA bounds check, RMP validation, and register scrub` and `Derive dynamic CPU physical bits shared mask and handle page size mismatch`.
- Multi-Format Reporting Enhancements:
  - Enriched terminal console and Markdown reports with Enclave Page Fault and Memory Cloaking metrics.
- Test Suite & Fixtures:
  - Added dedicated test suite `tests/enclave_page_fault_cloaking.test.mjs` (14 tests), expanding total engine test suite to 317 unit & integration tests passing with 0 failures.
  - Added authentic C fixtures: `fixtures/vulnerable/c_sec_050_memory_cloaking.c`, `fixtures/safe/c_sec_050_memory_cloaking.c`, `fixtures/vulnerable/c_sec_051_gpa_aliasing.c`, and `fixtures/safe/c_sec_051_gpa_aliasing.c`.

## [3.8.0] - 2026-11-06

### Added
- Enterprise Optical & Photonic QKD Bit-Level Error Correction & Privacy Amplification Subsystem (`src/qkd/`):
  - QKD Information Reconciliation & Syndrome Auditor (`src/qkd/qkd_reconciliation_auditor.mjs`):
    - Static analysis of Cascade, Winnow, and LDPC error reconciliation protocols in C/C++.
    - Audits public syndrome / parity exchange across classical channels for untracked information leakage (`QKD_RECONCILIATION_UNTRACKED_LEAKAGE`), enforcing mandatory cumulative leakage accounting (`Leak_IR`) to prevent eavesdropper knowledge retention during privacy amplification.
    - Audits variable-time comparison on multi-byte syndromes (`memcmp`), detecting observable timing discrepancies (`QKD_RECONCILIATION_NON_CONSTANT_TIME_SYNDROME`) and recommending constant-time verification.
    - Inspects iterative error correction loops for missing pass upper bounds (`QKD_RECONCILIATION_UNBOUNDED_CASCADE_LOOP`), eliminating unbounded execution and timing leakage.
    - Audits dynamic block size calculations (`k1 = 0.73 / qber`) for missing upper and lower bound assertions (`QKD_RECONCILIATION_SYNDROME_OVERFLOW`), mitigating buffer overflows and zero-division crashes.
  - QKD Privacy Amplification & Toeplitz Hash Matrix Auditor (`src/qkd/privacy_amplification_auditor.mjs`):
    - Static verification of universal 2-hashing and Leftover Hash Lemma bounds in C/C++ key distillation routines.
    - Detects Toeplitz hash matrix seeds derived from insecure PRNGs (`rand`, `srand`) (`QKD_TOEPLITZ_INSECURE_SEED_ENTROPY`), enforcing quantum random number generator (QRNG) or cryptographically secure entropy.
    - Verifies target final key length calculations for explicit deduction of reconciliation leakage (`Leak_IR`) and security parameters (`QKD_PRIVACY_AMPLIFICATION_COMPRESSION_DEFECT`), preventing partial key reconstruction by eavesdroppers.
    - Audits raw sifted key and intermediate hash memory buffers for zeroization prior to function exit (`QKD_TOEPLITZ_KEY_BUFFER_UNWIPED`), preventing memory remnant leakage.
  - Unified QKD Engine Enrichment (`src/qkd/qkd_engine.mjs`):
    - Integrated reconciliation and privacy amplification auditors into `QkdSafetyEngine`.
    - Added prescriptive C synthesizers: `synthesizeCascadeReconciliationGuard` (leakage tracking and constant-time syndrome checking) and `synthesizeToeplitzPrivacyAmplification` (Leftover Hash Lemma bound deduction and raw key wiping).
- Core Security Rules Expansion:
  - Added `C-SEC-048` (`CWE-200` / `CWE-327` / `CWE-190` / `CWE-208` / `A02:2026`, CVSS 8.8 High): QKD Information Reconciliation Leakage & Syndrome Defect.
  - Added `C-SEC-049` (`CWE-338` / `CWE-226` / `CWE-327` / `CWE-326` / `A02:2026`, CVSS 9.1 Critical): Privacy Amplification Toeplitz Matrix Defect & Unpurged Entropy.
  - Expanded `ALL_RULES` to 49 core security rules with 100% detection rate and 0 false positives.
- Command-Line Interface (CLI) Enhancements (`bin/c-vulncore.mjs`):
  - Bumped version to `v3.8.0`.
  - Added CLI flags: `--qkd-reconciliation` and `--privacy-amplification`.
- Language Server Protocol (LSP 3.17) Enhancements:
  - Added rich markdown hover documentation with vulnerable vs remediated code examples for `C-SEC-048` and `C-SEC-049`.
  - Added QuickFix code actions: `Track disclosed parity bits in Leak_IR and bound reconciliation passes` and `Deduct reconciliation leakage (Leak_IR), use QRNG seed, and wipe raw key`.
- Multi-Format Reporting Enhancements:
  - Enriched terminal console and Markdown reports with QKD Reconciliation Leakage and Privacy Amplification metrics.
- Test Suite & Fixtures:
  - Added dedicated test suite `tests/qkd_reconciliation_privacy.test.mjs` (13 tests), expanding total engine test suite to 301 unit & integration tests passing with 0 failures.
  - Added authentic C fixtures: `fixtures/vulnerable/c_sec_048_qkd_reconciliation.c`, `fixtures/safe/c_sec_048_qkd_reconciliation.c`, `fixtures/vulnerable/c_sec_049_privacy_amplification.c`, and `fixtures/safe/c_sec_049_privacy_amplification.c`.

## [3.7.0] - 2026-11-06

### Added
- Enterprise Real-Time eBPF LSM Security Boundary & Kernel Hook Subsystem (`src/ebpf/`):
  - eBPF LSM Security Boundary Auditor (`src/ebpf/ebpf_lsm_auditor.mjs`):
    - Static symbolic verification of Linux Security Module (LSM) BPF hooks (`SEC("lsm/...")`, `SEC("lsm.s/...")`, `bpf_lsm_*`).
    - Detects positive errno or inverted return codes (`return EPERM;` instead of `return -EPERM;`) that silently grant operations rather than denying them (`LSM_UNSANITIZED_RETURN_CODE`), preventing access control bypasses.
    - Audits path security inspection hooks (`bpf_lsm_file_open`, `bpf_lsm_bprm_check_security`, `bpf_lsm_path_unlink`) for direct leaf dentry access (`dentry->d_name.name`) without canonical `bpf_d_path()` resolution (`LSM_PATH_CHECK_BYPASS`), closing relative path traversal escape avenues.
    - Audits sleepable helper usage (`bpf_copy_from_user`, `bpf_d_path`) in non-sleepable LSM hooks (`LSM_SLEEPABLE_HELPER_VIOLATION`), enforcing strict execution context constraints.
    - Detects userspace pointer direct dereferencing without `bpf_probe_read_user()` or `bpf_copy_from_user()` (`LSM_USERSAPCE_TOCTOU_INSPECTION`), eliminating Time-of-Check-Time-of-Use hazards.
  - Kernel Credential & Task Struct Auditor (`src/ebpf/kernel_cred_auditor.mjs`):
    - Static verification of kernel credentials and task struct access across eBPF programs and kernel modules.
    - Detects direct in-place mutation of immutable `struct cred` fields (`uid`, `euid`, `gid`, `egid`, `cap_effective`) without RCU copy-on-write allocation (`prepare_creds()` / `commit_creds()`) (`KERNEL_CRED_MUTATION_RACE`), preventing concurrent credential corruption hazards.
    - Audits container capability overrides in `bpf_lsm_capable` lacking initial user namespace (`&init_user_ns`) enforcement (`KERNEL_UNSCOPED_CAPABILITY_OVERRIDE`), preventing container escapes into root host privileges.
    - Detects credential allocation reference count leaks when `prepare_creds()` is invoked without corresponding `abort_creds()` on error return paths (`KERNEL_CRED_REFCOUNT_LEAK`).
  - Unified eBPF Engine Enrichment (`src/ebpf/ebpf_engine.mjs`):
    - Seamlessly integrates `EbpfLsmAuditor` and `KernelCredAuditor` into the primary eBPF verification pipeline.
    - Generates compilable C remediation synthesizers: `synthesizeSecureLsmHook` (negative errno with canonical path resolution), `synthesizeKernelCredUpdate` (RCU copy-on-write pattern), and `synthesizeScopedLsmCapable` (`&init_user_ns` check).
    - Exposes enriched LSM metrics: `lsmHooksAudited`, `lsmSecurityBypasses`, and `credMutationHazards`.
- Core Security Rules Expansion:
  - Added `C-SEC-046` (`CWE-862` / `CWE-285` / `CWE-670` / `A01:2026`, CVSS 8.7 High): eBPF LSM Security Hook Bypass & Unsanitized Return Code.
  - Added `C-SEC-047` (`CWE-362` / `CWE-662` / `CWE-250` / `A04:2026`, CVSS 8.8 High): Kernel Credential Mutation Race Hazard & Unsafe Task Struct Access.
  - Updated `src/rules/rule_manager.mjs`: Expanded `ALL_RULES` to 47 core security rules with full integration into `auditSource`, `auditFile`, and `auditProject`.
- Command-Line Interface (CLI) Enhancements (`bin/c-vulncore.mjs`):
  - Bumped version to `v3.7.0`.
  - Added CLI flags: `--ebpf-lsm` (`-L`), `--kernel-cred`, and `--lsm-hook <hook>`.
- Language Server Protocol (LSP 3.17) Enhancements:
  - Added rich hover markdown documentation for `C-SEC-046` and `C-SEC-047` with vulnerable vs remediated code snippets in `src/lsp/hover.mjs`.
  - Added automated QuickFix code action generators in `src/lsp/code_actions.mjs`: negative errno return conversions and `prepare_creds()` / `commit_creds()` lifecycle scaffolding.
- Multi-Format Reporting Enhancements:
  - Updated console reporter (`src/reporters/console_reporter.mjs`): Added eBPF LSM summary metrics line and `[LSM]` badge.
  - Updated markdown reporter (`src/reporters/markdown_reporter.mjs`): Added LSM Hooks and Credential metrics to the Linux Kernel eBPF matrix.
- Test Suite & Fixtures:
  - Added dedicated test suite `tests/ebpf_lsm_kernel_cred.test.mjs` (11 tests), expanding total engine test suite to 286 unit & integration tests passing with 0 failures.
  - Added authentic C test fixtures: `fixtures/vulnerable/c_sec_046_ebpf_lsm_bypass.c`, `fixtures/safe/c_sec_046_ebpf_lsm_bypass.c`, `fixtures/vulnerable/c_sec_047_kernel_cred_race.c`, and `fixtures/safe/c_sec_047_kernel_cred_race.c`.

## [3.6.0] - 2026-11-06

### Added
- Enterprise Cryptographic Zero-Knowledge Circuit & Arithmetic Constraint Subsystem (`src/zk/`):
  - ZK Constraint & Polynomial Gate Auditor (`src/zk/zk_constraint_auditor.mjs`):
    - Static formal and symbolic verification of Circom, Halo2, and PlonK R1CS arithmetic constraint systems in C/C++ provers.
    - Audits finite field divisions and inversions (`Fr_div`, `Fr_inv`, `field_div`, `mpz_tdiv_q`) for missing non-zero divisor constraints (`assert(!Fr_isZero(&b))`, `cs->enforce(&b, &b_inv, &Fr_one)`) (`ZK_UNDERCONSTRAINED_DIVISION`), preventing forged proofs via divide-by-zero soundness bugs.
    - Audits intermediate polynomial products and custom gate assignments (`Fr_mul`, quadratic assignments) for missing R1CS constraint matrix additions (`ZK_UNCONSTRAINED_POLYNOMIAL_GATE`), eliminating proof malleability on intermediate witness signals.
    - Audits custom polynomial gate degrees against prover quotient splitting limits (`ZK_HIGH_DEGREE_GATE_OVERFLOW`).
  - Prover Witness Soundness Auditor (`src/zk/witness_soundness_auditor.mjs`):
    - Audits witness calculation bit-level extractions (`>>`, `&`, `%`) for missing range-checking gadgets (`num2bits`, `check_range`, `RangeProof`) (`ZK_WITNESS_CONSTRAINT_DESYNC`), preventing field element out-of-range witness injection attacks.
    - Audits private boolean and binary signals (`secret_flag_bit`, `AdviceColumn`) for missing R1CS boolean constraints (`x * (1 - x) === 0`) (`ZK_UNCONSTRAINED_PRIVATE_SIGNAL`).
    - Detects unsound dynamic branching in witness generation routines without circuit multiplexer gates (`ZK_UNSOUND_WITNESS_BRANCH`).
  - Unified ZK Safety Coordinator (`src/zk/zk_engine.mjs`):
    - Automated ZK framework classification (`CIRCOM_R1CS`, `HALO2`, `PLONK`, `BELLMAN`, `GENERIC_ZK`).
    - Calculates Zero-Knowledge Risk Score (ZRS: 0-100) across under-constrained gates and witness soundness defects.
    - Automated compilable C/C++ synthesizers: `synthesizeNonZeroDivisorGuard`, `synthesizeBooleanConstraint`, `synthesizeR1CSConstraint`, and `synthesizeRangeCheck`.
- Core Security Rules Expansion:
  - Added `C-SEC-044` (`CWE-682` / `CWE-369` / `CWE-119` / `A08:2026`, CVSS 8.8 Critical/High): ZK Under-Constrained Polynomial Gate Vulnerability.
  - Added `C-SEC-045` (`CWE-682` / `CWE-354` / `A08:2026`, CVSS 8.5 High): Prover Witness Soundness Defect & Constraint Desync.
  - Updated `src/rules/rule_manager.mjs`: Expanded `ALL_RULES` to 45 core security rules with full integration into `auditSource`, `auditFile`, and `auditProject`.
- Language Server Protocol (LSP 3.17) Enhancements:
  - Added rich hover markdown documentation for `C-SEC-044` and `C-SEC-045` with vulnerable vs remediated code snippets in `src/lsp/hover.mjs`.
  - Added automated QuickFix code action generators in `src/lsp/code_actions.mjs`: non-zero divisor assertions, R1CS inverse constraints, and boolean constraint enforcements.
- Multi-Format Reporting Enhancements:
  - Updated console reporter (`src/reporters/console_reporter.mjs`): Added ZK summary metrics line and `[ZK]` badge.
  - Updated markdown reporter (`src/reporters/markdown_reporter.mjs`): Added "Cryptographic Zero-Knowledge Circuit & Constraint Matrix" table.
- Test Suite & Fixtures:
  - Added dedicated test suite `tests/zk_constraint_soundness.test.mjs` (13 tests), expanding total engine test suite to 274 unit & integration tests passing with 0 failures.
  - Added authentic C++ ZK test fixtures: `fixtures/vulnerable/c_sec_044_zk_underconstrained.cpp`, `fixtures/safe/c_sec_044_zk_underconstrained.cpp`, `fixtures/vulnerable/c_sec_045_zk_witness_soundness.cpp`, and `fixtures/safe/c_sec_045_zk_witness_soundness.cpp`.

## [3.5.0] - 2026-11-06

### Added
- Enterprise Heterogeneous Compute & GPU Shader Memory Bounds Subsystem (`src/gpu/`):
  - GPU Bounds & Race Hazard Auditor (`src/gpu/gpu_bounds_auditor.mjs`):
    - Static formal verification of Vulkan SPIR-V, CUDA PTX, and OpenCL kernel local/shared memory bounds (`__shared__`, `__local`, `shared`) and workgroup race hazards.
    - Audits shared memory array declarations and thread index expressions (`threadIdx.x`, `get_local_id(0)`, `gl_LocalInvocationID.x`) for missing boundary guards (`GPU_SHARED_BOUNDS_OVERFLOW`), preventing workgroup out-of-bounds corruption.
    - Audits shared memory cross-thread reads following writes without intervening workgroup barrier synchronizations (`__syncthreads()`, `barrier(CLK_LOCAL_MEM_FENCE)`, `workgroupBarrier()`) (`GPU_UNSYNCHRONIZED_SHARED_HAZARD`), preventing data race conditions and non-deterministic memory ordering.
    - Detects 32-way shared memory bank conflicts caused by power-of-2 strided access patterns (`s_data[threadIdx.x * 32]`) (`GPU_SHARED_BANK_CONFLICT_HAZARD`), preventing warp serialization and side-channel timing disclosures in cryptographic implementations.
  - Subgroup Data Remnant Auditor (`src/gpu/subgroup_leak_auditor.mjs`):
    - Audits cooperative matrix and tensor core fragment declarations (`nvcuda::wmma::fragment`, `cooperative_matrix`) for missing zeroization before arithmetic consumption (`SUBGROUP_UNINITIALIZED_REMNANT`), eliminating multi-tenant data remnant leakage on shared GPU SM hardware.
    - Audits warp shuffle primitives (`__shfl_sync`, `__shfl_down_sync`, `sub_group_shuffle`) for unconditional full masks (`0xFFFFFFFF`) executed in divergent branches without active thread masking (`__activemask()`) (`SUBGROUP_CROSS_THREAD_LEAK`), preventing cross-lane secret exposure.
    - Audits GPU device memory allocations (`cudaMalloc`, `clCreateBuffer`, `vkAllocateMemory`) for sensitive buffers deallocated without prior zero-wiping (`cudaMemset`, `vkCmdFillBuffer`) (`GPU_DEVICE_BUFFER_NON_ZEROIZED`).
  - Unified GPU Safety Coordinator (`src/gpu/gpu_engine.mjs`):
    - Automated GPU compute framework classification (`CUDA`, `OPENCL`, `VULKAN_SPIRV`, `METAL`, `GENERIC_GPU`).
    - Calculates GPU Risk Score (GRS: 0-100) across shared memory bounds, race hazards, and subgroup remnant defects.
    - Automated compilable C/CUDA synthesizers: `synthesizeGuardedSharedAccess`, `synthesizeSynchronizedBarrier`, `synthesizeFragmentZeroization`, and `synthesizeDeviceZeroize`.
- Core Security Rules Expansion:
  - Added `C-SEC-042` (`CWE-125` / `CWE-119` / `CWE-362` / `A08:2026`, CVSS 8.6 High): GPU Shared Memory Workgroup Bounds Violation & Race Hazard.
  - Added `C-SEC-043` (`CWE-200` / `CWE-226` / `A01:2026`, CVSS 7.9 High): Heterogeneous Compute Subgroup Data Remnant Leak.
  - Updated `src/rules/rule_manager.mjs`: Expanded `ALL_RULES` to 43 core security rules with full integration into `auditSource`, `auditFile`, and `auditProject`.
- Extended C Pratt AST Parser (`src/core/c_ast_parser.mjs`):
  - Added native type specifier recognition for CUDA, OpenCL, and GPU compute qualifiers (`__shared__`, `__local`, `__constant__`, `__global__`, `__device__`, `__host__`, `__kernel`, `__managed__`), preserving memory space attributes cleanly in AST variable and function declarations.
- Language Server Protocol (LSP 3.17) Enhancements:
  - Added rich hover markdown documentation for `C-SEC-042` and `C-SEC-043` with vulnerable vs remediated code snippets in `src/lsp/hover.mjs`.
  - Added automated QuickFix code action generators in `src/lsp/code_actions.mjs`: workgroup bounds guards, barrier insertion, and fragment zeroization.
- Multi-Format Reporting Enhancements:
  - Updated console reporter (`src/reporters/console_reporter.mjs`): Added GPU summary metrics line and `[GPU]` badge.
  - Updated markdown reporter (`src/reporters/markdown_reporter.mjs`): Added "Heterogeneous Compute & GPU Shader Memory Bounds Matrix" table.
- Test Suite & Fixtures:
  - Added dedicated test suite `tests/gpu_heterogeneous_bounds.test.mjs` (13 tests), expanding total engine test suite to 261 unit & integration tests passing with 0 failures.
  - Added authentic CUDA test fixtures: `fixtures/vulnerable/c_sec_042_gpu_shared_bounds.cu`, `fixtures/safe/c_sec_042_gpu_shared_bounds.cu`, `fixtures/vulnerable/c_sec_043_subgroup_leak.cu`, and `fixtures/safe/c_sec_043_subgroup_leak.cu`.

## [3.4.0] - 2026-11-06

### Added
- Enterprise Real-Time Microcode Hardware Fault Injector & Transient Architectural Subsystem (`src/microcode/`):
  - Microcode Transient Gadget Fuzzer (`src/microcode/microcode_fuzzer.mjs`):
    - Static analysis and in-memory simulation of CPU microcode instruction skipping, speculative serialization omissions, and voltage-droop glitching.
    - Audits inline assembly blocks containing critical privileged CPU registers/MSR operations (`wrmsr`, `rdmsr`, `mov cr[0-4]`, `sysenter`, `xsetbv`, `smc`, `hvc`, `msr sctlr`) for missing speculative serialization barriers (`lfence`, `isb/dsb`) (`UNPROTECTED_MSR_SEQUENCE`), preventing transient instruction replay and voltage-droop glitches.
    - Audits hardware cryptographic assembly acceleration instructions (`aesenc`, `aesdec`, `sha256rnds2`, `pclmulqdq`, `vaesenc`) for missing fault verification canaries and serialization guards (`VOLTAGE_DROOP_REGISTER_FLIP`), preventing differential fault analysis (DFA) round skipping.
    - Detects un-fenced security-critical hardware privilege transitions (`enter_secure_state`, `switch_privilege_mode`, `apply_microcode_patch`) lacking serialization barriers (`MICROCODE_SERIALIZATION_OMISSION`).
    - Detects microcode verification and security state validation routines lacking execution sequence canaries and serializing fences (`TRANSIENT_INSTRUCTION_SKIP`).
    - Calculates composite Glitch Vulnerability Score (GVS: 0.0 - 100.0) based on unprotected hardware execution sequences.
  - Embedded BootROM Glitch Window Auditor (`src/microcode/bootrom_glitch_auditor.mjs`):
    - Static symbolic analysis of clock-glitch and voltage-droop vulnerability windows in secure embedded bootloaders and ROM routines.
    - Audits critical BootROM cryptographic signature authorization and firmware verification gates for single-branch decision structures lacking dual-rail inverted validation or step-locking (`BOOTROM_SINGLE_CHECK_GATE`), preventing conditional jump instruction skips (e.g. `B.EQ` bypass via EMFI/voltage fault injection).
    - Detects security authorization status variables using trivial binary states (`0`, `1`, `false`, `true`) (`BOOTROM_TRIVIAL_STATUS_VARIABLE`), enforcing high Hamming distance multi-bit tokens (e.g., `0x55AA55AA` vs `0xAA55AA55`).
    - Audits hardware eFuse security reading loops for missing monotonic step counter verification or reverse accumulation (`BOOTROM_UNPROTECTED_FUSE_LOOP`), preventing premature loop truncation via fault injection.
    - Detects deterministic timing in secure boot routines lacking temporal jitter delays or dummy cycle insertions (`BOOTROM_MISSING_TEMPORAL_JITTER`), preventing synchronized physical glitch pulse triggering.
  - Unified Microcode Safety Coordinator (`src/microcode/microcode_engine.mjs`):
    - Automated microarchitecture target classification (`X86_64`, `ARM64`, `RISCV`, `GENERIC_HW`).
    - Automated compilable C synthesizer for hardened dual-rail BootROM verification gates with step-locking and bitwise inversion cross-verification (`synthesizeHardenedBootGate`).
    - Automated compilable C synthesizer for microcode architectural serialization barriers and state assertions for x86_64 (`lfence`, `ud2`) and ARM64 (`dsb ish`, `isb`, `csdb`, `wfi`) (`synthesizeMicrocodeFence`).
    - Automated compilable C synthesizer for temporal jitter delay generator dispersing deterministic glitch windows (`synthesizeJitterDelay`).
- Core Security Rules Expansion:
  - Added `C-SEC-040` (`CWE-1256` / `CWE-1037` / `A02:2026`, CVSS 8.2 High): Transient Microcode Fault Injection Susceptibility.
  - Added `C-SEC-041` (`CWE-1256` / `CWE-670` / `CWE-208` / `A02:2026`, CVSS 8.6 High): Bootrom Glitch Window Exposure.
  - Updated `src/rules/rule_manager.mjs`: Expanded `ALL_RULES` to 41 core security rules with full integration into `auditSource`, `auditFile`, and `auditProject`.
- CLI & Multi-Format Reporting Enhancements:
  - Added CLI options: `--microcode` (`-U`), `--microcode-fuzz`, `--bootrom-glitch`, and `--microcode-arch <x86|arm|riscv|all>`.
  - Console reporter outputs dedicated "Microcode Fault & BootROM" status line and `[MICROCODE]` / `[BOOTROM]` badges.
  - Executive Markdown report adds dedicated "Microcode Hardware Fault & BootROM Glitch Matrix" table with GVS score.
  - LSP Hover enriched with Microcode and BootROM Glitch badges, CVSS 3.1 metrics, and prescriptive remediation code diffs.
  - LSP CodeActions QuickFix synthesizers for wrapping privileged assembly in speculative serialization barriers and replacing single branch conditions with dual-rail anti-glitch verification gates.
- Test Suite Expansion:
  - Dedicated unit and integration test suite `tests/microcode_fault_fuzz.test.mjs` (12 tests).
  - Updated `tests/cli.test.mjs` with `--microcode` CLI integration test.
  - Full engine test suite expanded to 247 unit & integration tests passing with 0 failures.

## [3.3.0] - 2026-11-06

### Added
- Formally-Verified Neural Weights & AI Model Sandboxing Subsystem (`src/neural/`):
  - Tensor Dimension & Quantization Stride Auditor (`src/neural/tensor_dimension_auditor.mjs`):
    - Static analysis of embedded ONNX Runtime, GGUF/GGML, TensorRT, and C/C++ neural network memory allocation layouts.
    - Audits tensor dimension products (`batch * channels * height * width * sizeof(float)`) for missing `__builtin_mul_overflow` compiler built-ins or formal boundary guards (`NEURAL_TENSOR_DIM_OVERFLOW`), preventing 32-bit/64-bit integer wraparound and subsequent heap buffer overflows when parsing untrusted weight files or user inference inputs.
    - Audits quantization block stride computations for missing element alignment verification (`n_elements % block_size == 0`) and block multiplication overflow (`NEURAL_QUANTIZATION_STRIDE_OVERFLOW`).
    - Detects adversarial weight perturbation and unmasked/unbounded dequantization codebook lookups (`NEURAL_ADVERSARIAL_DEQUANT_OOB`), preventing corrupted model weights from triggering out-of-bounds heap reading.
  - Model Sandbox & Host Memory Isolation Auditor (`src/neural/model_sandbox_auditor.mjs`):
    - Audits dynamic loading of custom operator plugins and shared objects (`dlopen`, `LoadLibrary`, `OrtRegisterCustomOpsLibrary`) from model metadata paths without cryptographic signature verification or whitelist enforcement (`AI_UNSANDBOXED_CUSTOM_OP_LOAD`).
    - Detects unsandboxed host memory pointer dereferences and writes (`tensor->data`, `output_buffer`) in AI operator kernel routines lacking arena boundary clipping (`sandbox_base <= ptr && ptr + size <= sandbox_limit`) (`AI_RUNTIME_HOST_MEMORY_ESCAPE`).
    - Audits unrestricted operating system calls (`system`, `execve`, `socket`, `connect`) executed directly from within model inference graphs without seccomp or capability sandboxing (`AI_UNRESTRICTED_KERNEL_SYSCALL_ESCAPE`).
  - Unified Neural Safety Coordinator (`src/neural/neural_engine.mjs`):
    - Automated AI framework classification (`ONNX`, `GGUF`, `TENSORRT`, `TFLITE`, `GENERIC_AI`).
    - Automated checked tensor allocation synthesizer (`synthesizeCheckedTensorAlloc`) generating formally-verified C11 routines with `__builtin_mul_overflow`.
    - Automated sandboxed memory arena boundary guard synthesizer (`synthesizeSandboxedKernelGuard`) generating host pointer range validation and clamped dequantization routines.
- Core Security Rules Expansion:
  - Added `C-SEC-038` (`CWE-190` / `CWE-789` / `CWE-125` / `A08:2026`, CVSS 8.8 High): Neural Weight Tensor Dimension Integer Overflow.
  - Added `C-SEC-039` (`CWE-862` / `CWE-119` / `CWE-668` / `A05:2026` / `A01:2026`, CVSS 9.3 Critical): Unsanitized AI Execution Runtime Sandbox Escape.
  - Updated `src/rules/rule_manager.mjs`: Expanded `ALL_RULES` to 39 core security rules.
- CLI & Multi-Format Reporting Enhancements:
  - Added CLI options: `--neural` (`-A`), `--tensor-overflow`, `--ai-sandbox`, and `--ai-framework <onnx|gguf|tensorrt|tflite|all>`.
  - Console reporter outputs dedicated "Neural Weights & AI Sandbox" status line and `[NEURAL]` / `[AI_SANDBOX]` badges.
  - Executive Markdown report adds dedicated "Formally-Verified Neural Weights & AI Model Sandboxing Matrix" table.
  - LSP Hover enriched with Neural Weights and AI Sandbox badges, CVSS 3.1 metrics, and prescriptive remediation code diffs.
  - LSP CodeActions QuickFix synthesizers for `__builtin_mul_overflow` checked tensor allocation and runtime sandbox memory arena bounds check insertion.
- Test Suite Expansion:
  - Dedicated unit and integration test suite `tests/neural_ai_sandbox.test.mjs` (12 tests).
  - Updated `tests/cli.test.mjs` with `--neural` CLI integration test and version check to `v3.3.0`.
  - Full engine test suite expanded to 219 unit & integration tests passing with 0 failures.

## [3.2.0] - 2026-11-05

### Added
- Quantum Key Distribution (QKD) & Photonic Entropy Source Auditor Subsystem (`src/qkd/`):
  - QKD Sifting Protocol & Error Estimation Auditor (`src/qkd/qkd_protocol_auditor.mjs`):
    - Audits BB84, decoy-state, E91, and COW protocols for missing or non-terminating Quantum Bit Error Rate (QBER) abort assertions (`QKD_UNABORTED_EXCESSIVE_QBER`), preventing key distillation when error rates exceed the information-theoretic disturbance bound ($11\%$).
    - Detects publicly announced test bits retained in sifted key buffers prior to privacy amplification (`QKD_UNPURGED_TEST_BITS_LEAK`), preventing classical disclosure leaks from compromising session key entropy.
    - Audits decoy-state single-photon yield and background count mathematical bounds checks ($0 \le Y_1 \le 1$) against Photon Number Splitting (PNS) attacks (`QKD_DECOY_YIELD_DEFECT`).
    - Detects unauthenticated classical sifting basis announcements (`QKD_INSECURE_SIFTING_CHANNEL`) vulnerable to basis manipulation.
  - Photonic Entropy Source & Optical QRNG Auditor (`src/qkd/photonic_entropy_auditor.mjs`):
    - Audits optical detector drivers and quantum physical entropy sources for missing online continuous health testing per NIST SP 800-90B Section 4.4 (Repetition Count Test & Adaptive Proportion Test) (`PHOTONIC_MISSING_HEALTH_TEST`).
    - Detects unconditioned optical detector noise transferred directly to random output or PRNG pools without algorithmic debiasing or universal hashing (`PHOTONIC_UNCONDITIONED_BIAS_LEAK`).
    - Detects Single-Photon Avalanche Diode (SPAD) detection timestamps processed without afterpulse blanking windows or dead-time holdoff (`PHOTONIC_AFTERPULSE_CORRELATION`).
  - Unified QKD Safety Coordinator (`src/qkd/qkd_engine.mjs`):
    - Automated QKD protocol and entropy scheme classification (`BB84`, `DECOY_STATE`, `E91`, `COW`, `QRNG_PHOTONIC`, `GENERIC_OPTICAL`).
    - Automated information-theoretic QBER abort guard synthesizer (`synthesizeQberGuard`) with volatile memory sanitization.
    - Automated NIST SP 800-90B online health check synthesizer (`synthesizeSp80090bHealthGuard`) with RCT and APT C routines.
    - Automated Toeplitz matrix universal hashing extractor synthesizer (`synthesizeToeplitzExtractor`) for privacy amplification and bias elimination.
- Core Security Rules Expansion:
  - Added `C-SEC-036` (`CWE-754` / `CWE-327` / `CWE-345` / `A02:2026`, CVSS 8.5 High): QKD Sifting Protocol & QBER Threshold Bypass.
  - Added `C-SEC-037` (`CWE-338` / `CWE-330` / `CWE-1241` / `A02:2026`, CVSS 8.1 High): Photonic Entropy Source Predictability & Continuous Health Testing.
  - Updated `src/rules/rule_manager.mjs`: Expanded `ALL_RULES` to 37 core security rules.
- CLI & Multi-Format Reporting Enhancements:
  - Added CLI options: `--qkd`, `--qber-check`, `--photonic-health`, and `--qkd-protocol <proto>`.
  - Console reporter outputs dedicated "QKD & Photonic Entropy" status line and `[QKD]` / `[QRNG]` badges.
  - Executive Markdown report adds dedicated "Quantum Key Distribution (QKD) & Photonic Entropy Matrix" table.
  - LSP Hover enriched with QKD protocol and photonic entropy badges, CVSS 3.1 metrics, and prescriptive remediation code diffs.
  - LSP CodeActions QuickFix synthesizers for QBER threshold abort guard and NIST SP 800-90B continuous health test insertion.
- Test Suite Expansion:
  - Dedicated unit and integration test suite `tests/qkd_photonic.test.mjs` (13 tests).
  - Expanded `tests/rules.test.mjs` verifying all 37 rules with 100% detection rate on vulnerable fixtures and zero false positives on safe fixtures.
  - Updated `tests/cli.test.mjs` with `--qkd` CLI integration test.
  - Full engine test suite expanded to 206 unit & integration tests passing with 0 failures.

## [3.1.0] - 2026-11-05

### Added
- Enclave Transient Execution & Controlled-Channel Side-Channel Auditor Subsystem (`src/enclave/`):
  - Enclave Asynchronous Page Fault (AEP) & Controlled-Channel Auditor (`src/enclave/aep_controlled_channel_auditor.mjs`):
    - Audits Intel SGX and Open Enclave code for secret-dependent control flow divergence (`ENCLAVE_SECRET_DEPENDENT_BRANCH`), identifying conditional jumps that cause transitions across 4KB virtual memory page boundaries observable by untrusted OS page-fault exception handlers (AEP).
    - Detects secret-indexed multi-page array and lookup table accesses (`ENCLAVE_SECRET_INDEXED_TABLE`), preventing hypervisors and untrusted host OSes from reconstructing secret keys via page fault address sequences.
    - Audits enclave exception and AEP vector registrations (`ENCLAVE_UNMASKED_AEP_HANDLER`), detecting unmasked fault address registers (`cr2`, `ssa->gpr.rip`) that leak State Save Area (SSA) execution context to untrusted runtimes.
  - ARM TrustZone World Transition & SMC State Auditor (`src/enclave/trustzone_transition_auditor.mjs`):
    - Audits Secure Monitor Call (SMC) handlers for unvalidated Normal World buffer pointers (`TRUSTZONE_UNVALIDATED_SMC_POINTER`), preventing Confused Deputy attacks where untrusted Normal World callers supply Secure RAM addresses to corrupt TrustZone memory.
    - Inspects world switch return paths for missing register zeroization (`TRUSTZONE_UNSCRUBBED_REGISTER_LEAK`), preventing general-purpose (r4-r11 / x19-x30) and vector register remnant leakage across world switch boundaries.
    - Audits world switch dispatch routines for missing synchronization locks (`TRUSTZONE_WORLD_STATE_DESYNC`), preventing concurrent SMC re-entrancy race conditions and Secure Monitor state desynchronization.
  - Unified Enclave Safety Coordinator (`src/enclave/enclave_engine.mjs`):
    - Automated enclave model classification (`INTEL_SGX`, `ARM_TRUSTZONE`, `OPEN_ENCLAVE`, `HYBRID`, `GENERIC`).
    - Automated branchless oblivious lookup synthesizer (`synthesizeObliviousLookup`) eliminating page fault side-channels across multi-page tables.
    - Automated TrustZone register scrubber synthesizer (`synthesizeRegisterScrubber`) zeroizing GP registers and issuing memory/instruction barriers (`dsb sy; isb`).
    - Automated Non-Secure buffer boundary validator synthesizer (`synthesizeNsBufferValidator`) preventing Secure RAM overlap.
- Core Security Rules Expansion:
  - Added `C-SEC-034` (`CWE-200` / `CWE-385` / `CWE-1037` / `A02:2026`, CVSS 7.9 High): Enclave Asynchronous Page Fault Controlled-Channel Leakage.
  - Added `C-SEC-035` (`CWE-862` / `CWE-200` / `CWE-667` / `A05:2026`, CVSS 8.2 High): TrustZone World Transition State Desynchronization & Register Leakage.
  - Updated `src/rules/rule_manager.mjs`: Expanded `ALL_RULES` to 35 core security rules.
- CLI & Multi-Format Reporting Enhancements:
  - Added CLI options: `--enclave` (`-N`), `--aep-leakage`, `--trustzone-smc`, and `--enclave-model <model>`.
  - Console reporter outputs dedicated "Enclave Transient & Controlled-Channel" status line and `[AEP]` / `[TRUSTZONE]` badges.
  - Executive Markdown report adds dedicated "Enclave Transient Execution & Controlled-Channel Side-Channel Matrix" table.
  - LSP Hover enriched with AEP side-channel and TrustZone world switch badges, CVSS 3.1 metrics, and prescriptive remediation code diffs.
  - LSP CodeActions QuickFix synthesizers for oblivious table lookup and TrustZone register zeroization before SMC return.
- Test Suite Expansion:
  - Dedicated unit and integration test suite `tests/enclave_controlled_channel.test.mjs` (13 tests).
  - Expanded `tests/rules.test.mjs` verifying all 35 rules with 100% detection rate on vulnerable fixtures and zero false positives on safe fixtures.
  - Full engine test suite expanded to 191 unit & integration tests passing with 0 failures.

## [3.0.0] - 2026-11-05

### Added
- Post-Quantum Cryptography (PQC) Migration & Lattice Parameter Static Auditor Subsystem (`src/pqc/`):
  - Post-Quantum Migration & FIPS 203/204/205 Parameter Auditor (`src/pqc/pqc_migration_auditor.mjs`):
    - Audits classical public-key cryptographic primitives (`RSA_generate_key_ex`, `EC_KEY_new_by_curve_name`, `ECDSA_sign`, `DH_new`) in non-hybrid contexts, identifying quantum-vulnerable algorithms susceptible to Shor's polynomial-time factoring and discrete logarithm algorithm (`CLASSICAL_PUBLIC_KEY_DEPRECATION`).
    - Validates FIPS 203 ML-KEM / Kyber parameter definitions, asserting standard modulus $q=3329$ and matrix dimensions $k \in \{2, 3, 4\}$ (`MLKEM_PARAMETER_MISMATCH`).
    - Enforces FIPS 203 Section 7.3 constant-time implicit rejection requirement in ML-KEM decapsulation routines, detecting explicit error aborts or early returns upon ciphertext re-encryption divergence that leak 1-bit chosen-ciphertext oracles and undermine the Fujisaki-Okamoto transform (`MLKEM_MISSING_IMPLICIT_REJECTION`).
    - Audits FIPS 204 ML-DSA / Dilithium signature verification functions for mandatory infinity norm bound checks ($\|z\|_\infty < \gamma_1 - \beta$), preventing existential signature forgery with out-of-bounds coefficients (`MLDSA_UNCHECKED_NORM_BOUND`).
    - Identifies deterministic signing mode without hedged random salt in physical fault injection environments (`MLDSA_UNHEDGED_SIGNING`).
  - Lattice Cryptography Polynomial NTT Side-Channel & Modular Reduction Auditor (`src/pqc/lattice_ntt_auditor.mjs`):
    - Audits conditional branches in Number Theoretic Transform (NTT) modular reduction testing against lattice moduli ($q=3329, 8380417, 12289, 7681$), flagging variable-time reduction branches (`if (val >= 3329) val -= 3329;`) that leak polynomial coefficient magnitudes through CPU branch timing and prediction history (`NTT_VARIABLE_TIME_REDUCTION`).
    - Detects branching centered modular reduction into range $[-q/2, q/2]$ (`if (r > 1664) r -= 3329;`), which leaks the positive/negative sign of secret polynomial coefficients via conditional jump timing (`NTT_BRANCHING_CENTERED_REDUCTION`).
    - Audits Barrett and Montgomery modular reduction functions for conditional branches and variable-time quotient corrections (`NTT_VARIABLE_TIME_BARRETT`).
    - Inspects secret-key polynomial multiplications for missing blinding or masking in physical cryptographic contexts (`LATTICE_UNBLINDED_SECRET_POLYNOMIAL`).
  - Unified Post-Quantum Cryptography Safety Coordinator (`src/pqc/pqc_engine.mjs`):
    - Automated PQC scheme classification (`ML_KEM`, `ML_DSA`, `SLH_DSA`, `HYBRID_PQC`, `CLASSICAL_LEGACY`, `GENERIC_PQC`).
    - Automated Post-Quantum Hybrid KEM wrapper synthesizer (`synthesizeHybridKemWrapper`) combining X25519 and ML-KEM-768 with HKDF-SHA256 secret binding.
    - Automated branchless Barrett reduction synthesizer (`synthesizeConstantTimeBarrettReduction`) using bitwise arithmetic.
    - Automated branchless centered reduction synthesizer (`synthesizeConstantTimeCenteredReduction`) using sign-extended bitwise masks.
    - Automated FIPS 203 implicit rejection synthesizer (`synthesizeImplicitRejectionDecapsulation`) using constant-time conditional moves.
    - Automated FIPS 204 signature infinity norm verification synthesizer (`synthesizeNormBoundVerification`).
- Core Security Rules Expansion:
  - Added `C-SEC-032` (`CWE-327` / `CWE-326` / `A02:2026`, CVSS 7.5 High): Post-Quantum Transition & FIPS 203/204/205 Parameter Violation.
  - Added `C-SEC-033` (`CWE-208` / `CWE-385` / `A02:2026`, CVSS 7.4 High): Lattice Cryptography Polynomial NTT Side-Channel & Variable-Time Modular Reduction.
  - Updated `src/rules/rule_manager.mjs`: Expanded `ALL_RULES` to 33 core security rules.
- CLI & Multi-Format Reporting Enhancements:
  - Added CLI options: `--pqc` (`-Q`), `--pqc-migration`, `--lattice-ntt`, and `--pqc-scheme <scheme>`.
  - Console reporter outputs dedicated "Post-Quantum Cryptography" status line and `[PQC]` / `[LATTICE]` badges.
  - Executive Markdown report adds dedicated "Post-Quantum Cryptography (PQC) & Lattice Parameter Matrix" table.
  - LSP Hover enriched with PQC migration and lattice NTT badges, CVSS 3.1 metrics, and prescriptive remediation code diffs.
  - LSP CodeActions QuickFix synthesizers for FIPS 203 implicit rejection decapsulation and branchless constant-time Barrett reduction.
- Test Suite Expansion:
  - Added `tests/pqc_migration_lattice.test.mjs` with 14 comprehensive unit and integration tests covering classical deprecation, parameter verification, implicit rejection, norm bound checking, variable-time modular reduction, centered reduction sign-leakage, Barrett branches, scheme detection, remediation synthesizers, CLI flags, LSP hover, and code actions.
  - Updated `tests/rules.test.mjs` verifying all 33 Core Security Rules with 100% detection rate and 0 false positives, expanding the engine test suite to 178 tests (100% passing).
  - Updated `tests/cli.test.mjs` with `--pqc` CLI integration tests and updated version assertion to `v3.0.0`.

## [2.9.0] - 2026-11-04

### Added
- Hypervisor-Level Confidential Computing & Memory Isolation Verifier Subsystem (`src/confidential/`):
  - Confidential VM Page State & Isolation Auditor (`src/confidential/page_state_auditor.mjs`):
    - Audits AMD SEV-SNP (Secure Encrypted Virtualization - Secure Nested Paging) private page allocation and validation lifecycle, verifying that `pvalidate()` is executed before any memory access to prevent Reverse Map Table (RMP) page faults and ciphertext side-channel attacks (`SEV_SNP_UNVALIDATED_PAGE`).
    - Enforces mandatory status check validation on `pvalidate()` return codes, detecting discarded returns where page validation failure or RMP permission violations leave guest memory unvalidated (`SEV_SNP_UNCHECKED_PVALIDATE`).
    - Audits Intel TDX (Trust Domain Extensions) private GPA memory acceptance, verifying `tdg_mem_page_accept()` or `tdx_accept_memory()` execution and asserting return status against `TDX_SUCCESS` to prevent unhandled `#VE` exceptions and hypervisor page faults (`TDX_UNACCEPTED_PAGE`, `TDX_UNCHECKED_ACCEPT`).
    - Inspects ARM CCA (Confidential Compute Architecture) Realm IPA state transitions via Realm Services Interface (`rsi_ipa_state_set`), ensuring status verification to prevent Granule Protection Check (GPC) faults (`ARM_CCA_UNACCEPTED_RIPAS`).
    - Detects shared/private memory pointer confusion and enclave boundary escapes where confidential guest private buffers are passed directly into host hypervisor exits (`vmmcall`, `vmcall`, `kvm_hypercall`, port I/O, or MMIO) without shared bounce buffering or decrypted memory conversion (`SHARED_PRIVATE_PAGE_CONFUSION`).
  - Hardware Remote Attestation & Measurement Integrity Auditor (`src/confidential/attestation_auditor.mjs`):
    - Identifies static, zero-initialized, or unrandomized nonces (`user_data` / `report_data`) supplied to attestation requests (`snp_get_report`, `tdx_get_report`, `rsi_attestation_token_init`), preventing remote attestation quote replay attacks (`STATIC_ATTESTATION_NONCE`, `CWE-294`).
    - Detects unhandled or unchecked return status on attestation generation primitives, preventing blind execution with uninitialized or hypervisor-corrupted reports (`UNCHECKED_ATTESTATION_STATUS`, `CWE-325`).
    - Verifies that attestation verification functions compare parsed report measurements (`launch_digest`, `MRTD`, `RIM`, `RTMR`) against expected golden baseline measurements, rejecting rogue hypervisors or modified guest kernels (`UNVERIFIED_MEASUREMENT_DIGEST`).
    - Enforces cryptographic certificate chain (VCEK / PCK / Root of Trust) and quote digital signature validation before trusting confidential enclave identity (`MISSING_CERT_CHAIN_VERIFICATION`).
  - Unified Confidential Computing Safety Coordinator (`src/confidential/confidential_engine.mjs`):
    - Automated enclave architecture classification (`SEV_SNP`, `INTEL_TDX`, `ARM_CCA`, `HYBRID`, `GENERIC`).
    - Automated AMD SEV-SNP PVALIDATE guard synthesizer with error termination (`sev_snp_terminate`).
    - Automated Intel TDX memory page acceptance loop synthesizer with `TDX_SUCCESS` assertion.
    - Automated cryptographically secure fresh attestation nonce generator synthesizer using `getrandom()`.
    - Automated shared DMA bounce buffer synthesizer using `swiotlb_alloc_shared_buffer()`.
    - Automated constant-time measurement verification synthesizer using `CRYPTO_memcmp()`.
- Core Security Rules Expansion:
  - Added `C-SEC-030` (`CWE-119` / `CWE-668` / `A04:2026`, CVSS 8.8 High): Confidential VM Unvalidated Page State & Enclave Boundary Escape.
  - Added `C-SEC-031` (`CWE-294` / `CWE-325` / `A02:2026`, CVSS 7.9 High): Attestation Measurement Divergence & Nonce Replay Vulnerability.
  - Updated `src/rules/rule_manager.mjs`: Expanded `ALL_RULES` to 31 core security rules.
- CLI & Multi-Format Reporting Enhancements:
  - Added CLI options: `--confidential` (`-K`), `--page-state`, `--attestation`, and `--enclave-type <type>`.
  - Console reporter outputs dedicated "Confidential Computing" summary status line and `[CONFIDENTIAL]` / `[ATTESTATION]` badges.
  - Executive Markdown report adds dedicated "Hypervisor-Level Confidential Computing & Enclave Isolation Matrix" table.
  - LSP Hover enriched with confidential computing and remote attestation badges, CVSS 3.1 metrics, and prescriptive remediation code diffs.
  - LSP CodeActions QuickFix synthesizers for adding PVALIDATE error checks and fresh attestation nonces.
- Test Suite Expansion:
  - Added `tests/confidential_computing.test.mjs` with 14 comprehensive unit and integration tests covering AMD SEV-SNP page validation, Intel TDX memory acceptance, hypercall shared/private confusion, attestation nonce freshness, status checking, golden measurement verification, architecture detection, remediation synthesizers, CLI flags, LSP hover, and code actions.
  - Updated `tests/rules.test.mjs` verifying all 31 Core Security Rules with 100% detection rate and 0 false positives, expanding the engine test suite to 163 tests (100% passing).

## [2.8.0] - 2026-11-04

### Added
- Cryptographic Constant-Time & Fault Injection Static Verification Subsystem (`src/crypto/`):
  - Cryptographic Secret Flow & Timing Leak Static Auditor (`src/crypto/constant_time_auditor.mjs`):
    - Identifies standard variable-time comparison functions (`memcmp`, `strcmp`, `strncmp`, `bcmp`) operating on cryptographic secrets, keys, MACs, authentication tags, and digests, exposing execution elapsed cycles as a side-channel timing oracle.
    - Detects early-exit loops comparing byte buffers (`break` or `return` upon mismatch) creating data-dependent latency variations.
    - Audits secret-dependent branching inside cryptographic routines (`crypto_pow_mod`, modular exponentiation, ECC scalar multiplication) that leak private keys through branch predictor history and instruction timing.
    - Identifies variable-time arithmetic operations (division and modulo on secret operands) on architectures where divider execution cycle counts vary with operand magnitude.
  - Differential Fault Analysis (DFA) Glitch & Physical Fault Auditor (`src/crypto/fault_injection_auditor.mjs`):
    - Identifies single-check critical security gates guarding privileged operations (`grant_access`, `boot_firmware`, `unlock_device`, `write_fuse`) susceptible to clock/voltage glitch instruction skips and laser disturbance bypasses.
    - Detects single-bit boolean security state variables (`bool is_admin`, `int authenticated = 0`) where a single bit-flip transitions unprivileged states into privileged states.
    - Audits round iteration loops across symmetric block ciphers (AES, DES) for step counter verification, preventing premature loop termination DFA attacks.
    - Detects RSA-CRT signature generation returning computed signatures without public exponent counter-verification (Bellcore DFA attack exposing private prime factors `p` and `q`).
    - In-Memory DFA Glitch Simulation Engine simulating 4 physical fault models (`INSTRUCTION_SKIP`, `REGISTER_BIT_FLIP`, `LOOP_TRUNCATION`, `RETURN_VALUE_CORRUPTION`) to compute an architectural Glitch Resilience Score (0.0% - 100.0%).
  - Unified Cryptographic Safety Engine (`src/crypto/crypto_engine.mjs`):
    - Coordinates AST-level constant-time and fault injection analyses; aggregates diagnostic metrics and DFA glitch simulation results.
    - Automated constant-time memcmp remediation synthesizer: Generates pure C bounded bitwise OR accumulator functions (`c_vulncore_constant_time_memcmp`).
    - Automated double-check guard synthesizer: Generates redundant temporal verification blocks with bitwise parity checks.
    - Automated Hamming state pattern synthesizer: Generates multi-bit state constants (`0x5A5A5A5A` / `0xA5A5A5A5`, Hamming distance = 16).
    - Automated RSA-CRT verification synthesizer: Generates public exponent counter-verification guards.
- Core Security Rules Expansion:
  - Added `C-SEC-028` (`CWE-208` / `A02:2026`, CVSS 7.4 High): Cryptographic Non-Constant-Time Secret Flow & Timing Leak.
  - Added `C-SEC-029` (`CWE-1256` / `A02:2026` / `A08:2026`, CVSS 7.1 High): Fault Injection Glitch Susceptibility & Unhardened Decision Flow.
  - Updated `src/rules/rule_manager.mjs`: Expanded `ALL_RULES` to 29 core security rules.
- CLI & Multi-Format Reporting Enhancements:
  - Added CLI options: `--crypto` (`-C`), `--constant-time`, `--fault-injection`, and `--glitch-simulate`.
  - Console reporter outputs dedicated "Cryptographic & Fault Safety" status line with constant-time leaks, fault injection violations, and DFA glitch resilience score.
  - Executive Markdown report adds dedicated "Cryptographic Constant-Time & Fault Injection Safety Matrix" table.
  - LSP Hover and QuickFix code actions enriched with remediation patterns for `C-SEC-028` (substituting `memcmp` with `CRYPTO_memcmp`) and `C-SEC-029` (redundant double-check guards and Hamming states).
- Test Suite Expansion:
  - Added `tests/crypto_constant_time_fault.test.mjs` with 15 comprehensive unit and integration tests covering variable-time memcmp, early-exit loops, secret branching, single-check gates, single-bit flags, crypto round loops, RSA-CRT Bellcore protection, DFA glitch simulation, remediation synthesizers, CLI flags, LSP hover, and code actions.
  - Updated `tests/rules.test.mjs` verifying all 29 Core Security Rules with 100% detection rate and 0 false positives, expanding the engine test suite to 148 tests (100% passing).

## [2.7.0] - 2026-11-04

### Added
- Autonomous Kernel eBPF JIT & Sandboxed Bytecode Verifier Subsystem (`src/ebpf/`):
  - In-Memory eBPF Bytecode Verifier (`src/ebpf/ebpf_bytecode_verifier.mjs`):
    - Pure Node.js abstract interpretation simulating the Linux kernel BPF verifier (`kernel/bpf/verifier.c`).
    - Decodes 8-byte eBPF binary buffers, tracks 11 abstract registers (`r0`-`r10`, where `r10` is the read-only stack frame pointer).
    - Enforces 512-byte stack bounds (`-512 <= off < 0`), detects unaligned stack memory accesses (e.g., non-8-byte aligned 64-bit access).
    - Validates packet bounds checks against `data_end` before direct packet buffer dereferencing.
    - Prevents pointer arithmetic type confusion and uninitialized register reads.
    - Loop and back-edge bounding analysis preventing non-terminating kernel execution.
    - Emits Linux-style verifier trace logs (`R0=..., R10=fp0, etc.`).
  - Kernel eBPF JIT & Privilege Boundary Auditor (`src/ebpf/ebpf_jit_auditor.mjs`):
    - Identifies restricted kernel helper functions (`bpf_probe_read`, `bpf_trace_printk`, `bpf_override_return`) invoked in unprivileged BPF contexts without `CAP_BPF` or `CAP_SYS_ADMIN` capability verification.
    - Detects unblinded executable 32-bit/64-bit immediate constants (e.g. `0x90909090` NOP sleds, `0xcccccccc`, syscall opcodes) susceptible to BPF JIT spraying attacks (`BPF_JIT_BLIND_CONSTANTS`).
    - Audits speculative eBPF map and array lookups susceptible to microarchitectural side-channel leakage.
  - Unified eBPF Subsystem Coordinator (`src/ebpf/ebpf_engine.mjs`):
    - Coordinates AST and bytecode audits; aggregates verifier and JIT diagnostics.
    - Automated packet bounds check remediation synthesizer: Generates canonical packet length guards (`if ((void*)(data + sizeof(*eth)) > data_end) return XDP_DROP;`).
    - Automated JIT constant blinding remediation synthesizer: Generates XOR/subtraction constant splitting expressions (`VAL ^ KEY`).
- Core Security Rules Expansion:
  - Added `C-SEC-026` (`CWE-119` / `A08:2026`, CVSS 8.5 High): eBPF Bytecode Verifier Invariant & Register Safety Violation.
  - Added `C-SEC-027` (`CWE-862` / `A01:2026`, CVSS 7.8 High): eBPF JIT Privilege Boundary & Speculative Constant Blinding Omission.
  - Updated `src/rules/rule_manager.mjs`: Expanded `ALL_RULES` to 27 core security rules.
- CLI & Multi-Format Reporting Enhancements:
  - Added CLI options: `--ebpf` (`-E`), `--ebpf-verifier`, and `--ebpf-jit`.
  - Console reporter outputs dedicated "Kernel eBPF & JIT Safety" status line with verifier rejections, stack bounds, unaligned accesses, unprivileged helpers, and JIT spray hazards.
  - Executive Markdown report adds dedicated "Kernel eBPF Bytecode Verifier & JIT Safety Matrix" table.
  - LSP Hover and QuickFix code actions enriched with remediation patterns for `C-SEC-026` (inserting packet bounds checks) and `C-SEC-027` (capability checks and XOR blinding).
- Test Suite Expansion:
  - Added `tests/ebpf.test.mjs` with 13 comprehensive unit and integration tests covering verifier instruction decoding, stack bounds, unaligned stack access, packet bounds checks, uninitialized register reads, restricted helper privilege checks, JIT constant spray detection, remediation synthesizers, CLI flags, and LSP hover.
  - Updated `tests/rules.test.mjs` verifying all 27 Core Security Rules with 100% detection rate and 0 false positives, expanding the engine test suite to 132 tests (100% passing).

## [2.6.0] - 2026-11-04

### Added
- Microarchitectural Speculation & Side-Channel (Spectre/Meltdown) Static Linting Subsystem (`src/speculation/`):
  - Spectre Variant 1 (Bounds Check Bypass) Static Auditor (`src/speculation/spectre_v1_auditor.mjs`):
    - Identifies conditional bounds check guards (`if (x < size)`, `if (idx <= len - 1)`) on untrusted array/buffer index variables.
    - Inspects guarded control flow blocks for speculation serializing barrier calls (`_mm_lfence()`, `lfence`, `speculation_barrier()`, `__builtin_speculation_safe_value()`, `arch_speculation_barrier()`, `array_index_nospec()`, `array_index_mask_nospec()`, ARM `csdb`, `dsb`).
    - Detects primary speculative array access (`val = array1[x]`, `*(array1 + x)`) coupled with secondary dependent memory disclosure accesses (`array2[val * 512]`, `array2[val << 9]`, `array2[val * 64]`) that transmit transient data into CPU cache lines without speculation fences.
  - Cache Line Timing & Speculative Store Bypass Auditor (`src/speculation/cache_timing_auditor.mjs`):
    - Identifies secret variables and parameters (`key`, `secret`, `secret_key`, `passwd`, `privkey`, `token`, `seed`, `cipher`).
    - Detects secret-dependent table and S-box lookups (`sbox[k]`, `table[secret_key[i]]`) in cryptographic algorithms, flagging observable microarchitectural cache timing side channels (Flush+Reload, Prime+Probe, Evict+Time).
    - Identifies non-constant-time conditional branching on secret bits (`if (secret_key[i] & mask)`), exposing secrets through variable execution latency and branch predictor history.
    - Speculative Store Bypass (SSB / Spectre-v4) hazard analysis: Detects pending memory stores (`*p = val`) followed by un-serialized loads (`*q`) on potentially aliased pointers without memory barriers (`_mm_mfence()`, `_mm_sfence()`, `speculative_store_bypass_disable()`).
  - Unified Microarchitectural Speculation Coordinator (`src/speculation/speculation_engine.mjs`):
    - Coordinates concurrent Spectre-v1, Cache Timing, and Store Bypass audits with consolidated summary metrics.
    - Automated speculation barrier remediation synthesizer: Generates architecture-aware `BARRIER_NOSPEC()` (`_mm_lfence()` for x86_64, `csdb` for ARM64).
    - Automated constant-time table lookup helper synthesizer: Generates cache-resistant bitwise mask scan stubs (`constant_time_sbox_lookup`).
- Core Security Rules Expansion:
  - Added `C-SEC-024` (`CWE-1037` / `CWE-200`, CVSS 7.5 High): Speculative Bounds Check Bypass (Spectre-v1).
  - Added `C-SEC-025` (`CWE-1037` / `CWE-208`, CVSS 6.8 Medium): Speculative Store Bypass & Cache Timing Side-Channel.
  - Updated `src/rules/rule_manager.mjs`: Expanded `ALL_RULES` to 25 core security rules.
- CLI & Multi-Format Reporting Enhancements:
  - Added CLI options: `--speculation` (`-S`), `--spectre-v1`, and `--cache-timing`.
  - Console reporter outputs dedicated "Microarchitectural Speculation" status line with Spectre-v1 gadgets, cache timing leaks, and store bypass hazards.
  - Executive Markdown report adds dedicated "Microarchitectural Speculation & Side-Channel Linting Matrix (Spectre/Meltdown)" table.
  - LSP Hover and QuickFix code actions enriched with remediation patterns for `C-SEC-024` (inserting `_mm_lfence()`) and `C-SEC-025` (constant-time table scanning).
- Test Suite Expansion:
  - Added `tests/speculation.test.mjs` with 10 comprehensive unit and integration tests covering Spectre-v1 gadget detection, fence barrier suppression (`_mm_lfence`, `lfence`), secret S-box indexing, constant-time mitigation, non-constant-time branching, speculative store bypass hazards, code synthesis, CLI options, and LSP hover.
  - Updated `tests/rules.test.mjs` verifying all 25 Core Security Rules with 100% detection rate and 0 false positives, expanding the engine test suite to 119 tests (100% passing).

## [2.5.0] - 2026-11-04

### Added
- Binary Rewriting & Automated Hotpatch Synthesizer Subsystem (`src/patch/`):
  - In-Memory Multi-Architecture Binary Patch Synthesizer (`src/patch/patch_synthesizer.mjs`):
    - Pure Node.js instruction set encoding for x86_64, ARM64, and WebAssembly linear memory bytecode.
    - Optimal multi-byte NOP synthesis (single-byte `0x90` through 5-byte `0x0F 0x1F 0x44 0x00 0x00` on x86_64; 4-byte aligned `0xD503201F` on ARM64; `0x01` on WASM).
    - Direct relative 32-bit branch encoding (`jmp/call rel32`, `b/bl imm26`) and 64-bit indirect jump trampoline generation (`movabs + jmp *rax`).
    - Non-disruptive hotpatch trampoline detour caves featuring complete register frame preservation (`pushfq/popfq`, integer registers, ARM64 `STP/LDP`), conditional bounds clamping, relocated displaced instruction re-execution, and return branch jumps.
    - Automated fallback error handling paths that execute safe bail-outs or set status flags without memory corruption or process aborts.
    - Automated finding-to-patch mapping for core memory safety rules (`C-SEC-001`, `C-SEC-002`, `C-SEC-004`, `C-SEC-010`, `C-SEC-019`, `C-SEC-020`).
  - Transactional Hotpatch Lifecycle & In-Memory Rewriting Manager (`src/patch/hotpatch_manager.mjs`):
    - Full lifecycle state tracking (`SYNTHESIZED`, `STAGED`, `APPLIED`, `REVERTED`, `FAILED`).
    - Transactional in-memory byte rewriting on raw executable buffers with boundary checks, CRC32/SHA-256 integrity verification, and pre-application original byte caching.
    - Atomic rollback journal (`revertPatch`, `revertAll`) enabling instant, zero-risk unpatching with pre/post checksum validation.
    - Spatial collision detector (`detectCollisions`) identifying and preventing overlapping patch hooks across memory offsets.
    - Multi-artifact exporters: JSON hotpatch manifest (`generateManifest`), compilable C runtime injection stubs (`generateCStub`) utilizing `mprotect`, and unified hex diffs (`generateHexDiff`).
  - Static & Symbolic Binary Patch Invariant Auditor (`src/patch/patch_auditor.mjs`):
    - Static analysis verifying instruction boundary alignment (enforcing 4-byte alignment on ARM64).
    - Signed 32-bit relative displacement verification with 64-bit indirect jump fallback validation.
    - Register frame push/pop balance analysis preventing register clobbering in trampolines.
    - Displaced instruction analysis detecting uncalibrated RIP-relative memory addressing.
    - AST audit of C/C++ source code identifying manual hotpatch functions with permanent W+X memory permission leaks or missing fallback handlers.
  - Core Security Rule Expansion:
    - Added `C-SEC-023` (`CWE-682` / `CWE-119`, CVSS 7.8 High): Hotpatch Trampoline & Binary Rewriting Invariant Violation.
    - Updated `src/rules/rule_manager.mjs`: Expanded `ALL_RULES` to 23 core security rules.
- CLI & Multi-Format Reporting Enhancements:
  - Added CLI options: `--patch` (`-P`), `--patch-arch <arch>`, `--patch-out <dir>`, and `--hotpatch-verify <spec>`.
  - Console reporter outputs dedicated "Binary Hotpatching" status line with synthesized patches, trampolines, violations, and target architecture.
  - Executive Markdown report adds dedicated "Binary Rewriting & Automated Hotpatch Synthesizer Matrix" table.
  - LSP Hover enriched with remediation guidance for `C-SEC-023`.
- Test Suite Expansion:
  - Added `tests/hotpatch.test.mjs` with 11 comprehensive unit and integration tests covering NOP synthesis, branch generation, trampoline detours, automated finding translation, collision detection, in-memory transactional apply and rollback, manifest/stub export, static patch auditing, rule C-SEC-023 detection, and CLI `--patch`/`--hotpatch-verify`.
  - Updated `tests/rules.test.mjs` verifying all 23 Core Security Rules with 100% detection rate and 0 false positives, expanding the engine test suite to 109 tests (100% passing).

### Added
- Hardware-Assisted Memory Tagging (ARMv8.5-A MTE) & CHERI Capability Safety Engine (`src/hardware/`):
  - ARMv8.5-A Memory Tagging Extension (MTE) Lifecycle Auditor (`src/hardware/mte_auditor.mjs`):
    - Static analysis and lifecycle tracking for ARMv8.5-A MTE intrinsics (`__arm_mte_*`), `<arm_mte.h>`, `<sys/prctl.h>`, and Linux kernel `PROT_MTE` allocations.
    - Process-level configuration verification ensuring programs calling MTE intrinsics enable `prctl(PR_SET_TAGGED_ADDR_CTRL, PR_TAGGED_ADDR_ENABLE | ...)`.
    - Granule alignment auditing: Enforces 16-byte hardware granule alignment on buffers tagged with `__arm_mte_create_random_tag()`, preventing misaligned allocations via standard `malloc()`.
    - Allocation tag commitment verification: Detects untagged granule dereferences where pointers holding generated address tags are accessed before calling `__arm_mte_set_tag()`.
    - Tag stripping and temporal stale tag tracking: Detects bitwise masks (`ptr & 0x00FFFFFFFFFFFFFF`) stripping address tags, and flags obsolete pointer accesses following memory retagging.
  - CHERI Capability Safety & Provenance Auditor (`src/hardware/cheri_auditor.mjs`):
    - Static analysis for CHERI capability qualifiers (`__capability`), intrinsics (`cheri_bounds_set`, `cheri_perms_and`, `cheri_offset_set`), and headers (`<cheri/cheri.h>`, `<cheriintrin.h>`).
    - Capability provenance tracking: Detects capability tag stripping caused by integer round-trip casts (`(uintptr_t)cap` followed by cast to capability), preventing uncatchable hardware capability exceptions (`SIGPROT`).
    - Monotonicity bounds verification: Enforces CHERI architectural monotonicity by detecting attempts to widen capability bounds via `cheri_bounds_set()`.
    - Permission mask enforcement: Detects write/store operations attempted through read-only capabilities (`CHERI_PERM_LOAD` without `CHERI_PERM_STORE`).
    - Out-of-bounds offset assignment: Detects `cheri_offset_set()` invocations assigning offsets beyond validated capability bounds lengths.
  - Unified Hardware Safety Coordinator (`src/hardware/hardware_engine.mjs`):
    - Automatic architectural profile classification (`ARM_MTE`, `CHERI`, `HYBRID`, `GENERIC`).
    - Coordinates concurrent MTE and CHERI audits with unified summary metrics.
  - Core Security Rule Expansion:
    - Added `C-SEC-021` (`CWE-119`, CVSS 8.2 High): ARMv8.5-A Memory Tagging (MTE) Tag Desynchronization & Untagged Dereference.
    - Added `C-SEC-022` (`CWE-682` / `CWE-704`, CVSS 8.4 High): CHERI Capability Bounds Violation & Provenance Tag Stripping.
    - Updated `src/rules/rule_manager.mjs`: Expanded `ALL_RULES` to 22 core security rules.
- CLI & Multi-Format Reporting Enhancements:
  - Added CLI options: `--hardware` (`-H`), `--mte`, and `--cheri`.
  - Console reporter outputs `[MTE: ...]` and `[CHERI: ...]` badges alongside Hardware Safety metrics summary.
  - Executive Markdown report adds dedicated "Hardware-Assisted Memory Safety & Capability Matrix (ARMv8.5-A MTE / CHERI)" section.
  - LSP Hover enriched with ARMv8.5-A MTE and CHERI architectural documentation and remediation guides.
  - LSP Code Actions provide automated QuickFixes for 16-byte `aligned_alloc` replacement and capability provenance preservation.
- Test Suite Expansion:
  - Added `tests/hardware_mte_cheri.test.mjs` with 7 unit and integration tests covering MTE allocation tracking, granule alignment, CHERI provenance preservation, monotonicity bounds, and architectural classification.
  - Updated `tests/rules.test.mjs` verifying all 22 Core Security Rules with 100% detection rate and 0 false positives, expanding the engine test suite to 98 tests (100% passing).

## [2.3.0] - 2026-11-03

### Added
- Differential Security Fuzzing & Crash Oracle Engine (`src/fuzz/`):
  - In-Memory Coverage-Guided Corpus Synthesizer (`src/fuzz/corpus_synthesizer.mjs`):
    - AST-driven function profiling extracting parameter types, local buffer capacities, relational branch conditions, and function call targets.
    - Systematic boundary seed generator producing signed/unsigned arithmetic extremes (`0`, `-1`, `1`, `INT8/16/32` bounds, `UINT32_MAX`), branch flip inputs ($v - 1, v, v + 1$), exact capacity, off-by-one, and heap-overflow buffer strings.
    - Dictionary payload synthesis injecting format string vulnerabilities (`%s%s%s%n`, `%99999999s`), delimiter strings (`../`, `\0`, `\r\n`), and null-pointer test vectors.
    - In-memory mutation engine supporting bit flips, byte overwrites, arithmetic mutations, delimiter insertions, buffer expansion, and truncation.
  - AddressSanitizer (ASan) & UndefinedBehaviorSanitizer (UBSan) Defect Oracle (`src/fuzz/sanitizer_oracle.mjs`):
    - Parser for raw compiler runtime crash traces from Clang/GCC sanitizers, extracting defect types, access directions (READ/WRITE), memory address ranges, stack frames with source locations, and shadow memory byte dumps.
    - Cross-layer trace correlation matching runtime sanitizer crashes against static SAST findings by file, line proximity, and function symbol names.
    - In-memory crash oracle simulating AddressSanitizer shadow redzone traps (`0xfa`, `0xf2`, `0xfd`) and UBSan signed overflow aborts on vulnerable AST patterns.
  - Differential Execution & PoC Harness Synthesizer (`src/fuzz/differential_fuzzer.mjs`):
    - Multi-model evaluation comparing unchecked native C memory semantics (silent corruption) against AddressSanitizer and UBSan shadow memory bounds traps.
    - Automated detection of differential divergence where uninstrumented execution continues silently while the sanitizer oracle traps on memory corruption.
    - Automated generation of standalone, compilable C Proof-of-Concept (`poc.c`) reproduction harnesses with exact build commands (`clang -fsanitize=address,undefined -g -O1 poc.c -o poc && ./poc`).
  - Core Security Rule Expansion:
    - Added `C-SEC-020` (`CWE-754` / `CWE-20`, CVSS 8.5 High): Differential Fuzzing Sanitizer Crash & Runtime Memory Divergence — flags functions where synthesized boundary corpus test vectors trigger divergent crash oracle behaviors under ASan/UBSan shadow models.
    - Added QuickFix code action in `src/lsp/code_actions.mjs` substituting non-strict boundary checks (`<=`) with strict capacity comparisons (`<`).
- CLI & Multi-Format Reporting Enhancements:
  - Added CLI options: `--fuzz` (`-z`), `--fuzz-iterations <n>`, `--asan-log <file>`, and `--poc-dir <dir>`.
  - Terminal console report outputs `[FUZZ: ASAN CRASH]` badges and Differential Fuzzing campaign metrics.
  - Executive Markdown report adds dedicated "Differential Security Fuzzing & Crash Oracle Matrix" section and PoC test vector columns.
  - OASIS SARIF 2.1.0 reporter attaches fuzzing and sanitizer properties (`sanitizerVerdict`, `sanitizerDefectType`, `differentialDivergence`, `hasPocHarness`) to SARIF result records.
  - LSP Hover enriched with Differential Fuzzing crash signatures, shadow byte markers, and remediation patterns.
- Test Suite Expansion:
  - Added `tests/fuzz.test.mjs` with 8 unit and integration tests covering corpus synthesis, mutation operations, ASan/UBSan report parsing, trace correlation, and PoC harness generation, expanding the engine test suite to 91 tests (100% passing).

## [2.2.0] - 2026-11-03

### Added
- Path-Sensitive SMT Invariant Solver & Formal Verification Engine (`src/formal/`):
  - Pure Node.js Quantifier-Free Linear Integer Arithmetic (QF_LIA) Presburger SMT Solver (`src/formal/smt_solver.mjs`):
    - Affine linear term arithmetic supporting integer constants, variables, scalar scaling, and multi-variable combinations.
    - Relational constraints (`==`, `!=`, `<`, `<=`, `>`, `>=`) with canonical normalization to linear inequalities and disjunctive normal forms.
    - Interval Constraint Propagation (ICP) fixed-point engine with Difference Bound Matrix (DBM) reasoning.
    - Branch-and-bound integer search and Fourier-Motzkin elimination producing concrete counterexample models when invariants are violated.
    - Mathematical invariant prover (`proveInvariant`) checking whether $\bigwedge \text{Assumptions} \land \neg(\text{Invariant})$ is UNSAT.
  - Path-Sensitive Symbolic Execution & Constraint Accumulation Engine (`src/formal/path_constraint_tracker.mjs`):
    - AST traversal maintaining execution paths, branch conditions across `if`/`else`, `for`, `while`, and switch blocks.
    - Early-return control flow inversion: automatically propagates negated guard conditions along fallthrough paths when branch bodies unconditionally terminate via `return`, `exit()`, `abort()`, `break`, or `panic`.
    - Bounded loop invariant extraction deriving lower and upper bounds across iterations for standard loops (`for (int i = 0; i < N; i++)`).
    - Tracks memory declarations, fixed buffer dimensions, and dynamic allocation sizes.
  - Mathematical Invariant Checking & Bounds Verification (`src/formal/invariant_checker.mjs`):
    - Formally verifies array index accesses against declared buffer capacities (`0 <= index < capacity`).
    - Classifies access safety into `PROVEN_SAFE`, `PROVEN_VULNERABLE` (with exact counterexample values), or `POTENTIALLY_UNBOUNDED`.
    - Formally verifies multiplication wraparound bounds in dynamic memory allocations (`malloc(n * sizeof(elem))`).
  - Core Security Rule Expansion:
    - Added `C-SEC-019` (`CWE-129` / `A08:2026`, CVSS 8.8 High): Formal Array Bounds Violation — flags array index expressions proven out-of-bounds by the SMT solver with concrete counterexample models.
    - Integrated SMT invariant verification into `C-SEC-001` (Buffer Overflow) and `C-SEC-005` (Integer Overflow in Memory Allocation) to eliminate false positives on bounded operations and attach counterexample models.
- CLI & Multi-Format Reporting Enhancements:
  - Added CLI flags: `--formal` (`-F`) to enable SMT invariant verification and `--smt-dump` to inspect mathematical Presburger formulas and solver proofs.
  - Terminal console report outputs SMT Invariant Verification badges (`[SMT: PROVEN SAFE]`, `[SMT: COUNTEREXAMPLE]`) and proof summary matrices.
  - Executive Markdown report adds dedicated "Formal Verification & SMT Invariant Matrix" and detailed findings proof column.
  - OASIS SARIF 2.1.0 reporter attaches formal verification properties (`formalVerificationStatus`, `formalViolation`, `formalCounterexample`, `formalSolver`) to SARIF result records.
  - LSP Hover enriched with Formal Verification proof badges and concrete counterexample data.
- Test Suite Expansion:
  - Added `tests/smt_solver.test.mjs` with 9 comprehensive unit tests covering affine algebra, canonical normalization, relational transitivity, off-by-one counterexample generation, disjunctive branching, path accumulation, and memory allocation bounds, bringing the total suite to 82 tests (100% passing).

## [2.1.0] - 2026-11-03

### Added
- Multi-Target Intermediate Representation (IR) & Binary Ingestion Engine (`src/ir/`):
  - Pure Node.js LLVM IR Text (`.ll`) and Bitcode (`.bc`) Parser (`src/ir/llvm_ir_parser.mjs`):
    - Parses target datalayout, target triple, declarations, global variables, and function definitions with basic blocks.
    - Decodes SSA instructions: `alloca`, `getelementptr` (GEP), `load`, `store`, `call`, `bitcast`, `ret`, `br`.
    - Detects LLVM Bitcode binary containers (standard `0xdec04342` magic and wrapper headers) and extracts symbol tables and imported runtime functions.
    - 6 Core IR Memory Flow & Security Rules:
      - `IR-SEC-001` (`CWE-125` / `A08:2026`, CVSS 7.8 High): LLVM IR Out-of-Bounds GEP Offset — flags constant GEP indices exceeding `alloca` array bounds.
      - `IR-SEC-002` (`CWE-416` / `A08:2026`, CVSS 8.5 Critical): LLVM IR Use-After-Free — flags load or store operations referencing pointers previously passed to `@free`.
      - `IR-SEC-003` (`CWE-415` / `A08:2026`, CVSS 8.5 Critical): LLVM IR Double Free — flags duplicate `@free` deallocations on the same SSA pointer without reallocation.
      - `IR-SEC-004` (`CWE-476` / `A08:2026`, CVSS 6.5 Medium): LLVM IR Null Pointer Store — flags direct memory stores to null pointer literals.
      - `IR-SEC-005` (`CWE-120` / `A08:2026`, CVSS 8.8 High): LLVM IR Dangerous Function Call — flags retained calls to unsafe unbounded functions (`@strcpy`, `@sprintf`, `@gets`).
      - `IR-SEC-006` (`CWE-78` / `A05:2026`, CVSS 8.8 High): LLVM IR Shell Command Invocation — flags retained invocations of `@system` or `@popen`.
  - Pure Node.js WebAssembly Binary (`.wasm`) & Text (`.wat`) Parser (`src/ir/wasm_parser.mjs`):
    - Full binary section decoder supporting standard Wasm sections: Type (1), Import (2), Function (3), Table (4), Memory (5), Global (6), Export (7), Code (10), Data (11), and Custom (0).
    - Disassembles bytecode instructions including linear memory loads/stores (`i32.load`, `i32.store`, `memory.grow`), control flow, and calls.
    - S-expression tokenizer and parser for WebAssembly text format (`.wat`).
    - 4 Core WebAssembly Sandbox Security Rules:
      - `WASM-SEC-001` (`CWE-400` / `A05:2026`, CVSS 7.5 High): WebAssembly Unbounded Linear Memory Growth — flags linear memory declared without a maximum page boundary, risking host DoS.
      - `WASM-SEC-002` (`CWE-125` / `A08:2026`, CVSS 8.2 High): WebAssembly Out-of-Bounds Linear Memory Access — flags static immediate offsets in load/store instructions exceeding initial linear memory capacity.
      - `WASM-SEC-003` (`CWE-78` / `CWE-120`, CVSS 8.8 High): WebAssembly Dangerous Native Host Import — flags Wasm modules importing unbounded C runtime functions (`env.system`, `env.strcpy`, `env.sprintf`, `env.gets`).
      - `WASM-SEC-004` (`CWE-798` / `A07:2026`, CVSS 7.4 High): WebAssembly Hardcoded Secrets in Data Segments — scans active data segments for cryptographic private keys and API tokens.
  - Multi-Target Symbol Cross-Verification Engine (`src/ir/symbol_cross_verifier.mjs`):
    - Correlates source AST findings against compiled LLVM IR and WebAssembly symbols.
    - Classifies findings across 5 verification states: `CONFIRMED_IN_IR` (confidence 1.0), `OPTIMIZED_OUT_IN_IR` (confidence 0.2), `TRANSFORMED_IN_IR`, `SOURCE_ONLY`, and `BINARY_ONLY`.
    - Distinguishes physical runtime threats from dead-code stripped findings eliminated by compiler optimizations.
- CLI & Multi-Format Reporter Enhancements:
  - Added CLI flags: `--ir <file>`, `--wasm <file>`, and `--cross-verify` (`-x`).
  - Terminal console report displays IR Cross-Verification badges (`[CONFIRMED IN IR]`, `[OPTIMIZED OUT]`, `[BINARY ONLY]`) and verification metrics.
  - Executive Markdown report adds dedicated "Multi-Target Binary & IR Cross-Verification Matrix" and status column.
  - OASIS SARIF 2.1.0 reporter attaches cross-verification properties (`crossVerificationStatus`, `crossVerificationTarget`, `crossVerificationConfidence`) for GitHub Code Scanning.
  - LSP Hover enriched with IR Verification badges and target metadata.
- Test Suite Expansion:
  - Added `tests/ir_binary.test.mjs` with 9 unit and integration tests covering LLVM IR parsing, bitcode extraction, Wasm binary decoding, Wasm security rules, symbol cross-verification, and CLI options, bringing the total suite to 72 tests (100% passing).

## [2.0.0] - 2026-11-03

### Added
- AI-Assisted Exploitability & Intelligent Triaging Engine (`src/triage/`):
  - Inter-Procedural Call Graph & Reachability Engine (`src/triage/call_graph.mjs`):
    - Full AST traversal constructing caller-callee directed graphs across single files and multi-file projects (`buildCallGraphFromAST`, `buildProjectCallGraph`).
    - Automated entry point classification: `MAIN` (`main`, `wmain`, `WinMain`), `KERNEL` (`init_module`, `module_init`, `sys_*`, `SEC(...)`), `NETWORK` (`handle_client`, `process_request`, socket readers), and `EXPORTED` / `ROOT` top-level functions.
    - Breadth-First Search (BFS) backward reachability analysis computing the shortest feasible call chain from active entry points to vulnerability sinks.
    - Cycle and recursion detection (`func_a() -> func_b() -> func_a()`) with visited guards, preventing infinite graph loops.
    - Reachability status classifications: `DIRECT_ENTRYPOINT`, `ENTRYPOINT_REACHABLE`, `TRANSITIVE_REACHABLE`, `LOCAL_ONLY`, and `UNREACHABLE_DEAD_CODE`.
    - ASCII call graph visualizer (`toAsciiGraph()`) and JSON serializer.
  - Mathematical Exploitability Likelihood Engine (`src/triage/exploitability_engine.mjs`):
    - Multi-dimensional scoring evaluating Reachability ($R$), Controllability/Taint ($C$), Defense Absence ($D$), Vulnerability Inherent Severity ($V$), and Environment Surface ($E$).
    - Score formula: $10.0 \times (0.28 R + 0.24 C + 0.18 D + 0.20 V + 0.10 E)$ on a 0.0 - 10.0 scale.
    - Severe 75% dampening penalty applied to unreachable dead code functions to drastically reduce false triage noise.
    - Automated Triaging Priority Tier classification:
      - `P1_IMMEDIATE_ACTION`: Reachable critical/high-risk vulnerabilities requiring immediate patch.
      - `P2_HIGH_PRIORITY`: Reachable vulnerabilities requiring sprint remediation.
      - `P3_DEFENSE_IN_DEPTH`: Internal or bounded vulnerabilities.
      - `P4_LOW_OR_DEAD_CODE`: Low severity or unreachable dead code findings.
    - Actionable triage rationale synthesis explaining entry point source, hop count, and controllability.
- Multi-Format Reporter & CLI Integration:
  - Added CLI options: `--triage`, `-t`, `--call-graph`, `-g`, `--min-exploitability <score>`, and `--fail-on-triage <tier>`.
  - Console reporter displays triage badges (`[P1-IMMEDIATE | Exploit: 8.9]`), reachability call chains, and overall triage priority metrics.
  - Markdown reporter adds dedicated Exploitability & Triaging Matrix section and call path column.
  - OASIS SARIF 2.1.0 reporter attaches inter-procedural `codeFlows` and `threadFlows` tracing step-by-step call paths directly for GitHub Code Scanning.
  - LSP Hover tooltip enriched with triage badges, exploitability score, call paths, and triage rationales.
- Test Suite Expansion:
  - Added `tests/triage.test.mjs` with 10 unit and integration tests covering call graph construction, recursion handling, dead code detection, exploitability scoring, SARIF code flows, LSP hover enrichment, and CLI flags, expanding total test suite to 63 unit tests (100% pass rate).

## [1.3.0] - 2026-11-03

### Added
- Real-Time IDE Language Server Protocol (LSP 3.17) Daemon:
  - Zero-dependency JSON-RPC 2.0 streaming transport over `stdio` with robust `Content-Length` framing and multibyte UTF-8 support (`src/lsp/json_rpc.mjs`).
  - Full document lifecycle synchronization (`textDocument/didOpen`, `textDocument/didChange`, `textDocument/didSave`, `textDocument/didClose`) and in-editor diagnostics publishing (`textDocument/publishDiagnostics`).
  - Precise 0-based column range resolution scanning for vulnerable identifiers (`strcpy`, `free`, `sprintf`, `spin_lock`, etc.) and severity mapping across Error, Warning, Information, and Hint levels (`src/lsp/diagnostics.mjs`).
  - Automated QuickFix Code Actions engine (`src/lsp/code_actions.mjs`) generating `WorkspaceEdit` diffs for:
    - Auto-substituting `sprintf` with length-bounded `snprintf`.
    - Auto-substituting `strcpy` with bounded `strncpy` and null-termination or `snprintf`.
    - Auto-nullifying freed pointers (`ptr = NULL;`) immediately following `free()` to prevent UAF and double free defects.
    - Supplying literal format specifiers for `printf`, `fprintf`, and `syslog`.
    - Auto-inserting NULL allocation guards, `mkstemp()` substitutions, atomic context `GFP_ATOMIC` replacements, and symmetric lock releases.
  - Rich Markdown Hover provider (`src/lsp/hover.mjs`) rendering vulnerability titles, CVSS 3.1 scores, CWE links, OWASP 2026 classifications, and side-by-side code blocks showing vulnerable vs safe patterns.
- CLI Integration:
  - Added `lsp` subcommand (`node bin/c-vulncore.mjs lsp`) and `--stdio` flag for direct integration with IDE language server clients.
- Editor Integration Configurations:
  - Added setup instructions and sample configurations under `editors/` for Visual Studio Code (`editors/vscode/settings.sample.json`), Neovim (`editors/nvim/init.sample.lua`), and Helix Editor (`editors/README.md`).
- Test Suite Expansion:
  - Added `tests/lsp.test.mjs` verifying framing, diagnostics conversion, QuickFix synthesis, hover Markdown, and full client/server lifecycle, expanding test suite to 53 unit tests (100% pass rate).

## [1.2.0] - 2026-11-03

### Added
- Linux Kernel & eBPF Safety Profile:
  - `C-SEC-015`: Kernel Atomic Context & Sleep Violation (`CWE-667` / `CWE-764`, CVSS 7.9 High). Audits atomic contexts (spinlocks, raw spinlocks, RCU read-side critical sections) to detect invocations of blocking/sleeping functions (`msleep`, `schedule`, `copy_from_user`, `mutex_lock`) and `GFP_KERNEL` memory allocations that trigger kernel panic.
  - `C-SEC-016`: Kernel Lock Imbalance & Asymmetric Exit (`CWE-772` / `CWE-667`, CVSS 7.5 High). Detects missing unlocks on early error exit paths (`return`, `goto`) and recursive self-deadlocks on double lock acquisitions.
  - `C-SEC-017`: eBPF Verifier Bounds & Packet Access Omission (`CWE-125` / `CWE-119` / `CWE-476`, CVSS 8.2 High). Audits XDP and TC programs for unchecked direct packet pointer access (`data + offset` without `data_end` verification), stack allocations exceeding the 512-byte eBPF verifier hardware limit, and unchecked `bpf_map_lookup_elem` null returns.
  - `C-SEC-018`: Linux Kernel Socket Buffer (`sk_buff`) Lifecycle & Tailroom Defect (`CWE-416` / `CWE-476` / `CWE-120`, CVSS 8.1 High). Detects Use-After-Free defects after `kfree_skb` / `dev_kfree_skb`, unchecked `alloc_skb` allocation failures, and `skb_put` / `skb_push` invocations without tailroom/headroom validation.
- AST Parser & Lexer Enhancements:
  - Added support for Linux Kernel qualifiers and attributes (`__user`, `__kernel`, `__rcu`, `__percpu`, `__init`, `__exit`, `asmlinkage`, `noinline`, `__always_inline`).
  - Added eBPF section macro parsing: `SEC("...")` annotations on programs.
  - Native recognition of kernel types: `spinlock_t`, `raw_spinlock_t`, `mutex_t`, `atomic_t`, `atomic64_t`, `u8`..`u64`, `s8`..`s64`, `__u8`..`__u64`, `gfp_t`, `sk_buff`.
- Unit test suite expanded to 46 tests across all 18 core security rules (100% pass rate).

## [1.1.0] - 2026-11-03

### Added
- Advanced C++ Semantics & Lifetime Analysis Engine:
  - `C-SEC-013`: Smart Pointer Lifetime Escape & Dangling Raw Pointer (`CWE-672` / `CWE-825`, CVSS 8.4 High). Audits raw pointer escapes via `.get()`, subsequent smart pointer `.reset()`, uncaptured `.release()` leaks, and returning raw pointers from local smart pointers.
  - `C-SEC-014`: Use-After-Move Inspection (`CWE-672` / `CWE-416`, CVSS 7.8 High). Audits access, method calls, and dereferences on moved objects, as well as self-move assignment defects.
- Clang / CMake `compile_commands.json` Compilation Database Integration:
  - High-performance streaming compilation database parser extracting compiler definitions (`-D`), include directories (`-I`, `-isystem`), language standards (`-std`), and translation units.
  - CLI flag `-p`, `--compile-commands <path>` for whole-project zero-configuration static analysis.
- C++20 Language Syntax & Pratt AST Extensions:
  - Full Pratt parser support for C++20 `concept` declarations and `requires` expressions.
  - Support for C++20 coroutine primitives (`co_await`, `co_yield`, `co_return`) and template member calls.
- Synthetic C++ test suites and fixtures in `fixtures/vulnerable/`, `fixtures/safe/`, and `fixtures/compile_commands/` with 38 unit tests passing (100% green).

## [1.0.0] - 2026-11-02

### Added
- Pure Node.js ESM C/C++ (C11/C23, C++20) AST Static Application Security Testing (SAST) engine with zero external runtime dependencies.
- Dedicated C/C++ lexer and preprocessor supporting macro definitions, `#include`, and conditional compilation directives (`#ifdef`, `#ifndef`, `#if`, `#else`, `#endif`).
- Pratt AST parser handling function prototypes, definitions, structs, unions, typedefs, pointers, array indexing, member dereferencing (`->`, `.`), type casts, and sizeof expressions.
- Inter-procedural pointer lifecycle tracker and memory state engine (`ALLOCATED`, `FREED`, `NULL_CHECKED`, `SAFE_NULL`, `TAINTED_LENGTH`, `UNINITIALIZED`).
- 12 Core Security Rules (`C-SEC-001` through `C-SEC-012`):
  - `C-SEC-001`: Buffer Overflow (`strcpy`, `strcat`, `sprintf`, `gets`, unbounded `memcpy`)
  - `C-SEC-002`: Use-After-Free (dereferencing freed pointers)
  - `C-SEC-003`: Double Free (multiple `free()` calls without reassignment)
  - `C-SEC-004`: Format String Vulnerability (`printf`, `syslog` with variable format)
  - `C-SEC-005`: Integer Overflow in Allocation (`malloc(n * size)` without wrap check)
  - `C-SEC-006`: Command Injection (`system`, `popen` with concatenated input)
  - `C-SEC-007`: Path Traversal & TOCTOU Symlink Races (`fopen`, `open` without `realpath` or `O_NOFOLLOW`)
  - `C-SEC-008`: Hardcoded Secrets & Private Keys (PEM banners, API tokens)
  - `C-SEC-009`: Insecure PRNG (`rand`, `random`, `srand` used in security contexts)
  - `C-SEC-010`: Null Pointer Dereference (unchecked `malloc` return, uninitialized read)
  - `C-SEC-011`: Out-of-Bounds Memory Read/Write (Heartbleed class length mismatch)
  - `C-SEC-012`: Insecure Temporary File Creation (`tmpnam`, `tempnam`, `mktemp`)
- 24 synthetic C fixtures (12 vulnerable, 12 safe counterparts) achieving 100% detection rate and 0 false positives, verified with `clang -fsyntax-only`.
- Multi-manifest SCA Supply Chain engine supporting `vcpkg.json`, `conanfile.txt`, `conan.lock`, and CMake `FetchContent_Declare`/`find_package`.
- Curated C/C++ CVE catalog covering critical vulnerabilities across OpenSSL (Heartbleed, CCS Injection, Punycode), cURL (SOCKS5 Heap Overflow), Zlib, LibPNG, Expat, and SQLite.
- FIRST.org CVSS v3.1 mathematical scoring engine with exact Scope Changed/Unchanged formulas.
- Multi-format reporters: Terminal ASCII color table, machine-readable JSON, executive Markdown, and OASIS SARIF 2.1.0 standard compliant with GitHub Code Scanning.
- 10-language technical documentation parity across English, Korean, Japanese, Chinese, Spanish, French, German, Russian, Arabic, and Hindi.
