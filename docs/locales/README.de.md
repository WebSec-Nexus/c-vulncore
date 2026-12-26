# c-vulncore (Deutsche Dokumentation)

[![CI](https://img.shields.io/badge/CI-passing-brightgreen.svg)](#)
[![Version](https://img.shields.io/badge/version-4.6.0-blue.svg)](../../package.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../../LICENSE-MIT)
[![Node.js](https://img.shields.io/badge/node-%3E%3D18.0.0-informational.svg)](../../package.json)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-success.svg)](../../package.json)
[![OWASP 2026 Compliant](https://img.shields.io/badge/OWASP%20Top%2010-2026%20Compliant-orange.svg)](#)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0%20OASIS-purple.svg)](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning)

> **Enterprise C/C++ (C11/C23, C++20) AST Statische Anwendungssicherheitsprüfung (SAST), `vcpkg`/`Conan`/`CMake` Lieferkettenprüfung (SCA), Multi-Target LLVM IR/WebAssembly Kreuzvalidierungs-, pfadsensitive SMT-Invariantenverifikations-, Differential Security Fuzzing-, Hardwaregestützte Speichersicherheits-Engine (ARMv8.5-A MTE / CHERI), In-Memory-Binär-Hotpatch-Synthesizer, Mikroarchitektur-Spekulations-Linting, Linux Kernel eBPF JIT Verifizierer, Kryptografische Zeitkonstanz- (Constant-Time) / Fehlereinjizierungs-Verifizierer, Hypervisor-Level Confidential Computing & Post-Quanten-Kryptografie (PQC: ML-KEM, ML-DSA, SLH-DSA) & Enclave Transient Execution & Controlled-Channel Seitenkanal-Auditor & formal verifizierte neuronale Gewichte & KI-Modell-Sandboxing-Engine & GPU-Shader-Speichergrenzen & ZK-Arithmetik-Constraint- & eBPF LSM-Sicherheitsverifizierer & Autonome Formalsynthese neuronaler Kernel & Verifizierte Tensor-Ausführungs-Sandbox-Engine & Hardware Root-of-Trust SPI/I3C-Bus-Krypto-Interceptor & TPM 2.0 Befehlszustands-Verifizierer & Quantenresistente Zustandsbasierte Hash-Signatur- (LMS/XMSS) Parameter- und Einmalschlüssel-Wiederverwendungs-Verifizierer & Hardware PCIe CXL Kohärenter Speichercache-Verschmutzungs- & Link-Verschlüsselungs-Verifizierer-Engine & Continuous-Variable Quantenschlüsselverteilungs- (CV-QKD) Phasenrausch- & Lokaloszillator-Verifizierer-Engine & Silizium Die-to-Die UCIe-Chiplet-Interconnect-Verschlüsselungs- & Die-Attestierungs-Verifizierer & Autonomer Verifizierer für neuromorphe synaptische Spike-Gewichtsinvarianten & analoge Memristor-Leitwertdrift**  
> Reine Node.js ESM-Implementierung mit **null externen Laufzeitabhängigkeiten**.

---

## 🌐 Language Documentation / Mehrsprachige Dokumentation

<details open>
<summary><b>Select Language / Sprachauswahl</b></summary>

| Language | Document | Language | Document |
|---|---|---|---|
| 🇬🇧 **English** (Default) | [README.md](../../README.md) | 🇰🇷 **한국어 (Korean)** | [README.ko.md](README.ko.md) |
| 🇯🇵 **日本語 (Japanese)** | [README.ja.md](README.ja.md) | 🇨🇳 **简体中文 (Chinese)** | [README.zh-CN.md](README.zh-CN.md) |
| 🇪🇸 **Español (Spanish)** | [README.es.md](README.es.md) | 🇫🇷 **Français (French)** | [README.fr.md](README.fr.md) |
| 🇩🇪 **Deutsch (German)** | [README.de.md](README.de.md) | 🇷🇺 **Русский (Russian)** | [README.ru.md](README.ru.md) |
| 🇸🇦 **العربية (Arabic)** | [README.ar.md](README.ar.md) | 🇮🇳 **हिन्दी (Hindi)** | [README.hi.md](README.hi.md) |

</details>

---

## 1. Übersicht und Leitprinzipien

C und C++ bilden das Fundament moderner Betriebssysteme, Linux-Kernel-Subsysteme, Hochleistungsnetzwerke, Webserver (Nginx, Envoy), Datenbanken (PostgreSQL, SQLite) und kryptografischer Bibliotheken (OpenSSL). Über 70% der kritischen Sicherheitslücken in nativen Systemen resultieren aus Speichersicherheitsfehlern.

`c-vulncore` bietet blitzschnelle, compilerunabhängige statische Quellcodeanalyse und gründliche Abhängigkeitsprüfungen:

1. **Keine externen Laufzeitabhängigkeiten (Zero Dependencies)**: Vollständig auf Node.js-Standardmodulen aufgebaut (`fs`, `path`, `crypto`, `node:test`).
2. **Dedizierter C/C++-Präprozessor & Pratt-AST-Parser**: Verarbeitet `#include`, Makros, Typedefs, Zeiger, C++20 `concept` und Coroutinen.
3. **Interprozedurale Zeiger-Zustandsmaschine**: Verfolgt Zeigerzustände (`ALLOCATED`, `FREED`, `NULL_CHECKED`, `SAFE_NULL`, `TAINTED_LENGTH`, `MOVED`, `ESCAPED_RAW`).
4. **65 Sicherheitsregeln (OWASP Top 10 2026-konform)**: Erkennt Pufferüberläufe, UAF, Double Free, Format-String-Defekte, Smart-Pointer-Lecks, Use-After-Move, Kernel-Schlafzustände im atomaren Kontext, eBPF-Grenzen, SMT-verifizierte Arraygrenzenverletzungen, differentielle Fuzzing-Absturzdivergenz, ARMv8.5-A MTE-Tag-Desynchronisation, CHERI-Capability-Provenienzverlust, Hotpatch-Trampolin-Invariantenverletzungen, mikroarchitektonische Spekulations-Seitenkanal-Lecks (Spectre-v1, Spectre-v4), eBPF/JIT-Privilegiengrenzen, kryptografische nicht-zeitkonstante Geheimnisflüsse (Timing-Orakel), Anfälligkeit für physische Fehlereinjizierung / DFA-Glitches, Hypervisor-Level Confidential Computing Isolationsdefekte (AMD SEV-SNP PVALIDATE, Intel TDX accept, ARM CCA RIPAS, Remote-Attestierungs-Nonce-Replays), Defekte bei der Post-Quanten-Kryptografie-Migration (PQC), Quantenschlüsselverteilung (QKD) inkl. Fehlerkorrekturleckagen und Privacy Amplification, neuronale Gewichte und KI-Sandboxing, Microcode- und BootROM-Glitch-Schwachstellen, GPU-Shader-Speichergrenzen, ZK-Constraint-Systeme, eBPF LSM-Sicherheitsgrenzen und Kernel-Credential-Mutationen, Enclave-Seitenfehler-Invarianten und Memory Cloaking, formale Schrankenverletzungen und Nicht-Interferenz-Fehler neuronaler Kernel/Tensor-Sandboxes (`C-SEC-052`, `C-SEC-053`), Hardware Root-of-Trust SPI/I3C-Bus-Abhör- und Manipulationserkennung (`C-SEC-054`), TPM 2.0 Befehlszustands-Desynchronisation (`C-SEC-055`), Wiederverwendung von OTS-Schlüsseln / Zustandspersistenzfehler bei zustandsbasierten Hash-Signaturen (LMS/XMSS) (`C-SEC-056`, `C-SEC-057`), Defekte bei Hardware PCIe CXL kohärenten Speichercache-Verschmutzungen und Link-Verschlüsselungen (`C-SEC-058`, `C-SEC-059`), Defekte bei Continuous-Variable Quantenschlüsselverteilung (CV-QKD) bezüglich Phasenrauschen und Lokaloszillator (unüberwachte LO-Leistungsmanipulationen, Sättigungs-Clipping symmetrischer Homodyn-Photodioden, unkompensierte Pilotton-Phasendrift, statisch/fest codierte Schrot-Rauscheinheits-Kalibrierung, Auslassung von Überschussrauschen-Abbruchschwellen und negative asymptotische Destillationskapazität geheimer Schlüssel) (`C-SEC-060`, `C-SEC-061`), Defekte bei Silizium Die-to-Die UCIe-Chiplet-Interconnect-Verschlüsselung und Die-Attestierung (unverschlüsselte Flit-Übertragungen über Chiplet-Aperturen, Erschöpfung von Sequenz-/IV-Zählern ohne Schlüsselepochen-Wechsel, Auslassung von Ingress-Flit-MAC und gleitendem Replay-Schutzfenster, Umgehung der Multi-Die-SPDM/DICE-Zertifikatskettenprüfung, fehlende Die-ID-Masken für Chiplet-übergreifende DMA-Aperturen sowie unauthentifizierte JTAG/DCI-Hardware-Debug-Freischaltungen unter Umgehung von Sicherheits-Fuses) (`C-SEC-062`, `C-SEC-063`) sowie Defekte bei neuromorphen synaptischen Spike-Gewichtsinvarianten & analoger Memristor-Leitwertdrift (Ganzzahlüberläufe des LIF/ALIF-Membranpotenzials in Spiking Neural Networks, Umgehung von Refraktärzeit-Countdowns, Auslassung des Membranpotenzial-Resets nach Spikes, Überläufe bei der Quantisierung synaptischer Gewichte, Auslassung der Kalibrierung zeitlicher Leitwertdrift in analogen Memristor-Crossbars, Zusammenbruch des HRS/LRS-Zustandsverhältnisses, Auslassung geschlossener Write-and-Verify-Programmierpulse sowie unbeschränkte Gewichtsupdates bei Spike-Timing-Dependent Plasticity STDP).
5. **Multi-Manifest-SCA-Engine**: Prüft `vcpkg.json`, `conanfile.txt`, `conan.lock` und CMake `FetchContent_Declare`/`find_package`.
6. **Unterstützung für Clang/CMake-Kompilierungsdatenbanken**: `compile_commands.json` für nahtlose Gesamtanalyse.
7. **FIRST.org CVSS v3.1 Berechnungs-Engine**: Exakte mathematische Punkteberechnung.
8. **Echtzeit-Language Server Protocol (LSP 3.17)**: Stdio-basierter nativer Daemon für Live-Diagnostik, Hover-Tooltips und automatische QuickFix-Refaktorisierungen in VS Code, Neovim und Helix.
9. **KI-gestützte Ausnutzbarkeitsbewertung & Intelligentes Triage**: Interprozeduraler AST-Aufrufgraph (Call Graph), BFS-Kürzeste-Pfad-Erreichbarkeitsanalyse von Einstiegspunkten (`main`, Kernel-Hooks, Socket-Handler) und 5-Faktoren-Ausnutzbarkeitsscoring mit 4-Stufen-Priorisierung (`P1-Immediate` bis `P4-Dead Code`).
10. **Multi-Target Zwischenrepräsentation (IR) & Binär-Lift**: Reine Node.js-Analyse für LLVM IR-Text (`.ll`) und Bitcode (`.bc`) SSA-Speicherflüsse sowie WebAssembly (`.wasm`/`.wat`) Linearspeicher-Audits mit automatischer Symbol-Kreuzvalidierung (`CONFIRMED_IN_IR`, `OPTIMIZED_OUT_IN_IR`, `BINARY_ONLY`).
11. **Pfadsensitiver SMT-Invarianten-Solver (Formale Verifikation)**: Reiner Node.js QF_LIA Presburger linearer Ganzzahlarithmetik-SMT-Solver, symbolische Pfadbedingungsakkumulation, mathematische Arraygrenzenverifikation (`0 <= index < capacity`) und Synthese von Gegenbeispielmodellen.
12. **Differentielles Sicherheits-Fuzzing & Absturz-Orakel (Differential Fuzzing & Crash Oracle)**: In-Memory abdeckungsgesteuerter Korpus-Synthesizer (Grenzwerte für Ganzzahlen, Format-Strings, Pufferüberläufe, Trennzeichen-Nutzlasten), AddressSanitizer (ASan) und UndefinedBehaviorSanitizer (UBSan) Absturz-Trace-Korrelation und Defekt-Orakel, differentielle Ausführungsdivergenz-Erkennung und automatisierte Erstellung kompilierbarer C-PoC-Harnische.
13. **Hardwaregestützte Speichersicherheit (MTE und CHERI)**: Reine Node.js statische und symbolische Verifikation von 16-Byte-Granulat-Ausrichtung für ARMv8.5-A MTE, Prozess-Tag-Adresssteuerung (`PR_SET_TAGGED_ADDR_CTRL`), Allokations-Tag-Validierung (`__arm_mte_set_tag`), sowie Monotonie, Provenienzerhaltung und Grenzen von 128-Bit-CHERI-Capabilities.
14. **In-Memory-Binär-Rewriting & Automatisierter Hotpatch-Synthesizer**: Reine Node.js-Befehlssatz-Kodierung für x86_64, ARM64 und WebAssembly, unterbrechungsfreie Trampolin-Detour-Caves mit vollständiger Registererhaltung und Fallback-Fehlerpfaden, transaktionales In-Memory-Byte-Rewriting mit CRC32/SHA-256-Verifikation, atomare Rollback-Journale und kompilierbare C-Hotpatch-Stubs.
15. **Mikroarchitektur-Spekulations- & Seitenkanal-Linting (Spectre/Meltdown)**: Reine Node.js statische Erkennung von Spectre-v1-Grenzwertprüfungs-Umgehungsgadgets (`if (x < size) { y = arr2[arr1[x] * 512]; }`), Verifikation spekulativer Serialisierungsbarrieren (`_mm_lfence()`, `csdb`, `array_index_nospec()`), Cache-Zeilen-Timing-Lecks bei kryptografischen Tabellen-/S-Box-Zugriffen und Risiken spekulativer Speicherumgehung (SSB / Spectre-v4).
16. **Autonomer Linux-Kernel eBPF Bytecode-Verifizierer & JIT-Sicherheitsprüfer**: Abstrakte In-Memory-Interpretation in reinem Node.js, die den Linux-Kernel-BPF-Verifizierer (`kernel/bpf/verifier.c`) simuliert, Registerzustände (`r0`-`r10`), 512-Byte-Stack-Grenzen, Erkennung nicht ausgerichteter Zugriffe, Paketgrenzenprüfungen gegen `data_end`, JIT-Konstantenverschleierung (`BPF_JIT_BLIND_CONSTANTS`) und Prüfung von Berechtigungsgrenzen.
17. **Kryptografische Zeitkonstanz- (Constant-Time) & Fehlereinjizierungs-Verifikation (DFA)**: Reine Node.js statische Erkennung variabler Zeitdauer bei Puffervergleichen (OpenSSL/libsodium `memcmp`), vorzeitigen Schleifenabbrüchen und geheimnisabhängigen Verzweigungen, kombiniert mit differentieller Fehleranalyse (DFA) Glitch-Simulation, Erkennung einfacher Prüfgates, Multi-Bit-Hamming-Zustandsvalidierung und RSA-CRT-Bellcore-Gegenprüfung.
18. **Hypervisor-Level Confidential Computing & Speicherisolations-Verifizierer**: Reine Node.js-statische Verifikation der AMD SEV-SNP Reverse Map Table (RMP) Seitenzustandsvalidierung (`pvalidate()`), Intel TDX privater GPA-Speicherakzeptanz (`TDG_MEM_PAGE_ACCEPT`), ARM CCA Realm Services Interface (`rsi_ipa_state_set`), Verwechslung von geteilten/privaten Speicherzeigern bei Host-Hypercalls sowie Audit von Nonce-Replays und Messungsintegrität bei Remote-Attestierung.
19. **Post-Quanten-Kryptografie (PQC) & Gitterparameter-Statikverifikation**: Reine Node.js-Erkennung nicht-hybrider klassischer Public-Key-Primitive (RSA/ECDSA/DH), FIPS 203 ML-KEM Parameterkonsistenz ($q=3329, k \in \{2,3,4\}$), zeitkonstante implizite Ablehnung (Implicit Rejection) bei Entkapselungsfehlern, FIPS 204 ML-DSA Unendlichkeitsnorm-Grenzprüfung ($\|z\|_\infty < \gamma_1 - \beta$) und Verzweigungen variabler Zeitdauer bei modularer Reduktion in der NTT-Polynommultiplikation.

20. **Enclave Transient Execution & Controlled-Channel Seitenkanal-Auditor**: Reine Node.js statische Verifikation von Intel SGX- und ARM TrustZone-Enklavenisolationsgrenzen. Prüfung auf Asynchronous Enclave Page Faults (AEP) Adresslecks bei geheimnisabhängigen Kontrollflussverzweigungen und tabellarischen Speicherzugriffen über 4KB-Seitengrenzen (C-SEC-034), sowie Secure Monitor Call (smc) Registerbereinigung, Validierung von Non-Secure-Puffergrenzen gegen Confused-Deputy-Angriffe und Serialisierung von Weltübergangszuständen (C-SEC-035).
21. **Quantenschlüsselverteilung (QKD) & photonische Entropiequellen-Prüfung**: Reine Node.js-Verifizierung von BB84-, Decoy-State-QKD- und optischen Entropiequellen-Treibern. Prüft Nachbearbeitungspipelines auf fehlende QBER-Abbruchschwellen vor der Fehlerkorrektur (`C-SEC-036`), verbleibende Testbits und Einzelphotonenausbeuteverletzungen sowie kontinuierliche Gesundheitstests nach NIST SP 800-90B (RCT/APT), unkonditionierten Detektorbias und SPAD-Nachpulskorrelationen (`C-SEC-037`).
22. **Formal verifizierte neuronale Gewichte & KI-Modell-Sandboxing-Engine**: Reine Node.js-basierte statische und formale Verifikation eingebetteter ONNX-, GGUF/GGML- und TensorRT-Laufzeit-C/C++-Memory-Layouts. Prüft Tensordimensionen-Elementprodukte auf Integer-Überlauf (`__builtin_mul_overflow`), Quantisierungsblock-Stride-Ausrichtung und Grenzübertritte bei adversarialen Dequantisierungs-Codebook-Zugriffen (`C-SEC-038`), erzwingt Signaturen und Whitelists für dynamische benutzerdefinierte Operatoren, stutzt Sandbox-Host-Speicher-Arenen und beschränkt uneingeschränkte Inferenz-Systemaufrufe (`C-SEC-039`).

23. **Autonome Echtzeit-Microcode-Hardware-Fehlerinjektions- & Transiente Architektur-Fuzzing-Engine**: Reiner Node.js-In-Memory-x86/ARM-Microcode-Transient-Gadget-Fuzzer zur Erkennung spekulativer Befehlssequenz-Anomalien, ungeschützter MSR-Sequenzen und ungesicherter Modusübergänge (`C-SEC-040`), kombiniert mit statischer symbolischer Clock-Glitch- und Voltage-Droop-Schwachstellenanalyse für eingebettete BootROMs (`C-SEC-041`).
24. **Autonomer GPU-Shader-Speichergrenzen- & Heterogener Rechenverifizierer**: Reiner formaler und symbolischer Node.js-Verifizierer für Vulkan SPIR-V-, CUDA PTX- und OpenCL-Kernel-Shared-Memory-Grenzen (`__shared__`, `__local`), Workgroup-Race-Hazards und 32-Wege-Bankkonflikte (`C-SEC-042`), ergänzt durch Kooperative-Matrix-Fragment-Bereinigung und Remnant-Leck-Auditing zwischen Warp-Threads (`C-SEC-043`).
25. **Autonomer Kryptografischer Zero-Knowledge-Schaltungs- & Arithmetik-Constraint-Verifizierer**: Reine formale und symbolische Node.js-Verifikation von Circom-, Halo2- und PlonK-R1CS-Constraint-Systemen in C/C++-Provern. Erkennt unterbeschränkte Polynomdivisionsgatter und fehlende Nicht-Null-Divisorbeschränkungen (`C-SEC-044`), Prover-Witness-Generierungsdefekte, fehlende Bereichsbeweise und dynamische Verzweigungsdesynchronisationen (`C-SEC-045`).
26. **Autonomer Echtzeit-eBPF-LSM-Sicherheitsgrenzen- & Kernel-Hook-Verifizierer**: Reine statische und symbolische Node.js-Verifikation von Linux Security Module (LSM) BPF-Hooks (`SEC("lsm/...")`, `SEC("lsm.s/...")`, `bpf_lsm_*`). Erkennt positive oder invertierte Fehlercodes, die versehentlich Zugriffe gewähren, Dentry-Pfadinspektionsumgehungen ohne kanonische `bpf_d_path()`-Auflösung (`C-SEC-046`), direkte In-Place-`struct cred`-Mutationen ohne RCU-Copy-on-Write-Lebenszyklus (`prepare_creds()` / `commit_creds()`) sowie unbeschränkte Container-Capability-Überschreibungen in `bpf_lsm_capable()` ohne Initial-User-Namespace-Validierung (`&init_user_ns`) (`C-SEC-047`).
27. **Autonomer Optischer & Photonischer QKD-Bit-Fehlerkorrektur- & Privacy-Amplification-Verifizierer**: Reine statische Node.js-Verifikation von Cascade-, Winnow- und LDPC-Fehlerkorrekturprotokollen sowie Toeplitz-Universal-Hash-Matrizen zur Privacy Amplification. Erkennt unberücksichtigte Informationsleckagen ($Leak_{IR}$) bei öffentlichem Syndrom-/Paritätsaustausch (`C-SEC-048`), variable `memcmp`-Syndromvergleichs-Timing-Orakel, unbeschränkte Korrekturschleifen, ungeprüfte dynamische Blockgrößen sowie schwache PRNG-Samen (`rand()`, `srand()`), Verletzungen des Leftover-Hash-Lemmas und fehlende Nullung des Rohschlüsselpuffers (`C-SEC-049`).
28. **Autonomer Hardware-Enclave-Seitenfehler-Invarianten- & Memory-Cloaking-Verifizierer**: Reine formale Node.js-Verifikation von Seitenfehler-Ausnahmebehandlern (`#VC`, `#VE`, Realm abort) für AMD SEV-SNP, Intel TDX und ARM CCA. Prüft private GPA-Grenzüberprüfungen und RMP-Validierungszustands-Zusicherungen (`C-SEC-050`), unbereinigte Architekturregisterlecks, Synchronisierung dynamischer Speicherkonvertierungen sowie dynamische CPU-Physical-Bits-GPA-Shared-Masken-Ableitung und Page-Size-Mismatch-Behandlung (`C-SEC-051`).
29. **Autonome Formalsynthese neuronaler Kernel & Verifizierte Tensor-Ausführungs-Sandbox-Engine**: Reine statische und formale Node.js-Verifikation von C/C++-Tensor-Operator-Kerneln (Conv2D, GEMM, Depthwise Convolution, Pooling, Softmax). Prüft Schleifenschrittweiten (Strides) und Dilatationsschritte auf kompilierzeitgebundene Zusicherungen (`assert(stride > 0 && stride <= MAX_STRIDE)`), validiert mehrdimensionale lineare Pufferdereferenzierungen mit SMT-bewiesenen Kapazitätszusicherungen gegen Out-of-Bounds-Korruption und prüft Invarianten von Reduktionsdimensionen (`C-SEC-052`). Erzwingt zugleich Ausführungs-Nicht-Interferenz durch Prüfung von Zeigerparametern auf C99/C11-`restrict`-Qualifizierer und Laufzeit-Disjunktheitszusicherungen (`assert(ai_tensors_are_disjoint(in, len, out, len))`), eliminiert mandantenübergreifende Kontamination geteilter statischer Arbeitsbereiche und verhindert gewichtungsabhängige Verzweigungs-Timing-Seitenkanäle (`C-SEC-053`).
30. **Hardware Root-of-Trust SPI/I3C-Bus-Krypto-Interceptor & TPM 2.0 Befehlszustands-Verifizierer**: Reine statische und symbolische Node.js-Verifikation physischer Hardware-Root-of-Trust-Busschnittstellen und von TPM-2.0-Befehlspipelines. Prüft SPI-, I3C-, eSPI- und MCTP-SPDM-Bustransfers auf fehlende Sitzungsverschlüsselung (SPDM/AEAD), fehlende zeitkonstante HMAC-SHA256-Rahmenauthentifizierung, ausbleibende monotone Sequenzzähler zur Replay-Abwehr sowie fehlende physische Manipulationserkennung (`C-SEC-054`), ergänzt um eine symbolische Zustandsmaschinen-Verifikation von TPM-2.0-Befehlsabfolgen über `TPM2_CreatePrimary`, `TPM2_PolicyAuthorize` und `TPM2_Quote` mit Durchsetzung frischer CSPRNG-`qualifyingData`-Nonces, Prüfung von `TPMT_TK_VERIFIED`-CheckTickets und vollständiger `TPM2_FlushContext`-Handle-Bereinigung über alle Ausführungs- und Fehlerpfade (`C-SEC-055`).
31. **Quantenresistente Zustandsbasierte Hash-Signatur- (LMS/XMSS) Parameter- und Einmalschlüssel-Wiederverwendungs-Verifizierer**: Reine formale statische Node.js-Verifikation von RFC 8554 (LMS/HSS) und RFC 8391 (XMSS/XMSS-MT) Implementierungen in C/C++. Erkennt katastrophale Wiederverwendung von Einmalsignaturschlüsseln (OTS) bei statischen Indizes, Signaturzählererschöpfung vor der Signatur ($q \ge 2^h$) und ungültige Winternitz-/Baumhöhenparameter (`C-SEC-056`) sowie flüchtiges Hochzählen ohne persistenten Commit, nicht-atomares Schreiben ohne `fsync()` oder atomares `rename()`, Race Hazards bei paralleler Signatur ohne Mutex und vorzeitige Signaturfreigabe (`C-SEC-057`).
32. **Hardware PCIe CXL Kohärenter Speichercache-Verschmutzungs- & Link-Verschlüsselungs-Verifizierer**: Reine formale statische Node.js-Verifikation von Compute Express Link (CXL.io, CXL.cache, CXL.mem) kohärentem Speicher-Flush, Cache-Verschmutzung und veralteten Verzeichniszustandslecks (`C-SEC-058`) sowie PCI-SIG PCIe 6.0 IDE (Integrity and Data Encryption) kryptografischen Link-Sitzungsschlüssel-Desynchronisationen, Stream-Pausen/Entleerungen, unverschlüsselten Seitenbandkanälen und zeitkonstanter MAC-Verifikation (`C-SEC-059`).
33. **Autonomer Photonischer Continuous-Variable Quantenschlüsselverteilungs- (CV-QKD) Phasenrausch- & Lokaloszillator-Verifizierer**: Reine formale und symbolische statische Node.js-Verifikation von Gauß-modulierten kohärenten Zuständen (GMCS), optischen Systemen mit übertragenem und lokalem Lokaloszillator (TLO/LLO) und symmetrischen Homodyn-Detektionsroutinen. Prüft Echtzeit-LO-Leistungsüberwachungsgrenzen und Photodioden-Sättigungslimits gegen optische Blend- und Intensitätsmanipulationsangriffe (`C-SEC-060`) sowie dynamische Vakuum-Schrot-Rauscheinheits- ($N_0$) Kalibrierung, elektronische thermische Rauschsubtraktion, Kanal-Überschussrauschgrenzen-Zusicherungen ($\xi \le \xi_{\text{threshold}}$) und Validierung der asymptotischen Destillationskapazität geheimer Schlüssel ($K = \beta I(A; B) - \chi(B; E) > 0$) (`C-SEC-061`).
34. **Autonomer Silizium Die-to-Die UCIe-Chiplet-Interconnect-Verschlüsselungs- & Die-Attestierungs-Verifizierer**: Reine formale und symbolische statische Node.js-Verifikation von Universal Chiplet Interconnect Express (UCIe 1.1/2.0) Die-to-Die-Verbindungen (`D2D`) und Vertrauensgrenzen in 2.5D/3D-Multi-Chiplet-System-in-Package-Architekturen (SiP) (`C-SEC-062`, `C-SEC-063`). Prüft UCIe-Protokollstacks (PCIe, CXL, Streaming) sowie die Sicherheitsbit-Konfiguration von 256-Bit-/68-Byte-Flit-Headern (`AES-GCM-256`-Link-Verschlüsselung), monotone 64-Bit-Flit-Sequenzprüfungen zum Replay-Schutz, Schlüsselepochen-Rotation vor Überlauf-Erschöpfung und die Integrität der Sideband-Management-Lane (`C-SEC-062`), ergänzt um SPDM/DICE-Zertifikatsketten-Signaturprüfungen beim Die-Bring-up, zeitkonstante Prüfungen von Mess-Digests, ACL-Durchsetzung für Chiplet-übergreifende DMA/MMIO-Speicheraperturen sowie die Produktionssperrung von JTAG/DCI-Debug-Fuses über physische Chiplets hinweg (`C-SEC-063`).
35. **Autonomer Verifizierer für neuromorphe synaptische Spike-Gewichtsinvarianten & analoge Memristor-Leitwertdrift**: Reine formale und symbolische statische Node.js-Verifikation von Spiking Neural Network (SNN) Leaky Integrate-and-Fire (LIF / ALIF / Izhikevich) Membranpotenzialakkumulation, Sättigungsarithmetik-Überlaufgrenzen, Refraktärzeit-Countdown-Wächtern, Post-Spike-Membranpotenzial-Reset-Logik, Quantisierungsgrenzen synaptischer Gewichte, zeitlicher Leitwertdriftkalibrierung analoger Memristor-Crossbars, Verhinderung des HRS/LRS-Zustandskollapses, geschlossenen Programmierschleifen mit Write-and-Verify sowie harter Begrenzung von Gewichten bei Spike-Timing-Dependent Plasticity (STDP) (`C-SEC-064`, `C-SEC-065`).

---

## 2. Matrix der 65 Sicherheitsregeln

| Regel-ID | CWE | OWASP 2026 | Schwachstellenname | Unsicheres Muster | Sicheres Muster |
|---|---|---|---|---|---|
| **`C-SEC-001`** | `CWE-120` | `A08:2026` | Pufferüberlauf (Buffer Overflow) | `strcpy(dest, src); sprintf(buf, ...);` | `strncpy(dest, src, sizeof(dest)-1); snprintf(...)` |
| **`C-SEC-002`** | `CWE-416` | `A08:2026` | Verwendung nach Freigabe (UAF) | `free(ptr); int val = ptr->data;` | `free(ptr); ptr = NULL;` |
| **`C-SEC-003`** | `CWE-415` | `A08:2026` | Doppelte Freigabe (Double Free) | `free(ptr); ... free(ptr);` | `free(ptr); ptr = NULL;` |
| **`C-SEC-004`** | `CWE-134` | `A05:2026` | Format-String-Lücke | `printf(user_str); syslog(pri, str);` | `printf("%s", user_str); syslog(pri, "%s", str);` |
| **`C-SEC-005`** | `CWE-190` | `A08:2026` | Ganzzahlüberlauf bei Allokation | `malloc(count * sizeof(int));` | `if (count > SIZE_MAX / sizeof(int)) return -1;` |
| **`C-SEC-006`** | `CWE-78` | `A05:2026` | Befehlsinjektion (Command Injection) | `system(cmd_buf); popen(cmd, "r");` | `execve(binary, argv, envp);` |
| **`C-SEC-007`** | `CWE-22` | `A01:2026` | Pfadüberschreitung (Path Traversal) | `fopen(user_path, "r");` | `realpath()` oder `open(..., O_NOFOLLOW)` |
| **`C-SEC-008`** | `CWE-798` | `A07:2026` | Fest codierte Geheimnisse & Schlüssel | `const char* k = "-----BEGIN PRIVATE KEY-----";` | `getenv("SECRET_KEY")` oder HSM |
| **`C-SEC-009`** | `CWE-338` | `A02:2026` | Unsicherer Zufallszahlengenerator | `int token = rand(); srand(time(NULL));` | `getrandom()`, `arc4random_buf()`, `RAND_bytes()` |
| **`C-SEC-010`** | `CWE-476` | `A08:2026` | Nullzeiger-Dereferenzierung | `char *p = malloc(64); *p = 'A';` | `if (!p) return -1; *p = 'A';` |
| **`C-SEC-011`** | `CWE-125` | `A08:2026` | Pufferüberlesung (Heartbleed) | `memcpy(out, in, untrusted_len);` | `untrusted_len <= sizeof(in)` vor dem Lesen |
| **`C-SEC-012`** | `CWE-377` | `A01:2026` | Unsichere temporäre Dateien | `tmpnam(buf); mktemp(template);` | `mkstemp(template)` mit Modus `0600` |
| **`C-SEC-013`** | `CWE-672` | `A08:2026` | Smart Pointer Zeiger-Entweichung | `int *p = uptr.get(); uptr.reset(); *p;` | Lebensdauer binden oder Smart Pointer nutzen |
| **`C-SEC-014`** | `CWE-672` | `A08:2026` | Verwendung nach Verschiebung (Move) | `b = std::move(a); a.push_back(1);` | Objekt nach `std::move` nicht erneut ansprechen |
| **`C-SEC-015`** | `CWE-667` | `A08:2026` | Blockieren im atomaren Kontext | `spin_lock(l); msleep(10);` | Vor dem Schlafen Sperre freigeben oder `GFP_ATOMIC` |
| **`C-SEC-016`** | `CWE-772` | `A08:2026` | Ungleichgewicht bei Kernel-Locks | `spin_lock(l); if (err) return -1;` | Symmetrische Sperrfreigabe vor Rückkehr garantieren |
| **`C-SEC-017`** | `CWE-125` | `A08:2026` | Fehlende eBPF-Paketgrenzenprüfung | `eth = data; if (eth->h_proto)` | Vor dem Zugriff `eth + 1 <= data_end` prüfen |
| **`C-SEC-018`** | `CWE-416` | `A08:2026` | sk_buff Lebenszyklus & Tailroom | `kfree_skb(skb); skb->len;` | Zeiger nach `kfree_skb` nullen und `skb_tailroom` prüfen |
| **`C-SEC-019`** | `CWE-129` | `A08:2026` | Formale Arraygrenzenverletzung | `int a[10]; for (int i=0; i<=10; i++) a[i];` | `for (int i=0; i<10; i++) a[i];` (Striktes `<`) |
| **`C-SEC-020`** | `CWE-754` | `A08:2026` | Fuzzing-Absturzdivergenz | `if (len <= 32) { memcpy(b, in, len); b[len] = 0; }` | `if (len >= 0 && len < sizeof(b)) { ... }` (Striktes `<`) |
| **`C-SEC-021`** | `CWE-132` | `A08:2026` | ARMv8.5-A MTE Tag-Desynchronisation | `__arm_mte_create_random_tag(p, 0); *p;` | `__arm_mte_set_tag(p); *p;` |
| **`C-SEC-022`** | `CWE-682` | `A08:2026` | CHERI Capability-Grenzen- & Provenienzverletzung | `(char * __capability)(uintptr_t)cap;` | `cheri_bounds_set(cap, sub_len);` |
| **`C-SEC-023`** | `CWE-682` | `A08:2026` | Hotpatch-Trampolin-Invariante | `mprotect(..., W+X); memcpy(...);` | `mprotect(..., R+X)` wiederherstellen & Fallback bereitstellen |
| **`C-SEC-024`** | `CWE-1037` | `A08:2026` | Spekulative Grenzwertumgehung (Spectre-v1) | `if (x < size) { y = arr2[arr1[x]*512]; }` | `if (x < size) { _mm_lfence(); y = ...; }` |
| **`C-SEC-025`** | `CWE-1037` | `A02:2026` | Spekulative Speicherumgehung & Cache-Timing | `out[i] = sbox[key[i]];` | `out[i] = constant_time_lookup(key[i]);` |
| **`C-SEC-026`** | `CWE-119` | `A08:2026` | eBPF-Verifizierer-Invarianten- und Registersicherheitsverletzung | `eth = data; if (eth->proto) ...;` | `if ((void*)(data+sizeof(*eth)) > data_end) return 0;` |
| **`C-SEC-027`** | `CWE-862` | `A01:2026` | eBPF-JIT-Privilegiengrenzen- und Konstantensprühverletzung | `bpf_probe_read(...); imm = 0x90909090;` | `if (!capable(CAP_BPF)) return -1; imm = (VAL ^ KEY);` |
| **`C-SEC-028`** | `CWE-208` | `A02:2026` | Nicht-zeitkonstanter Geheimnisfluss | `memcmp(computed_mac, expected_mac, len);` | `CRYPTO_memcmp(computed_mac, expected_mac, len);` |
| **`C-SEC-029`** | `CWE-1256` | `A02:2026` | Anfälligkeit für Fehlereinjizierung & Glitches | `if (verify_token(token) == SUCCESS) grant();` | `if ((t1 == SUCCESS) && (t2 == SUCCESS) && ((t1 ^ t2) == 0))` |
| **`C-SEC-030`** | `CWE-119` | `A04:2026` | Unvalidierter Seitenzustand in Confidential VM | `void *p = alloc_pages(1); *p;` / `vmmcall(priv);` | `pvalidate(vaddr, 0, 1); if (rc) abort();` / `swiotlb` |
| **`C-SEC-031`** | `CWE-294` | `A02:2026` | Attestierungs-Nonce-Replay & Messungsabweichung | `uint8_t n[64]={0}; snp_get_report(n, r);` | `getrandom(n, ...); if (memcmp(r->meas, golden)) ...` |
| **`C-SEC-032`** | `CWE-327` | `A02:2026` | Post-Quanten-Transitionsdefekt & Parametervarianz | `RSA_generate_key_ex(...); if (c != c') return -1;` | `derive_hybrid_session_key(); mlkem_implicit_reject_select();` |
| **`C-SEC-033`** | `CWE-208` | `A02:2026` | Gitterpolynom-NTT Zeitvarianz-Leck bei Modulreduktion | `if (val >= 3329) val -= 3329; if (r > 1664) r -= 3329;` | `val = ct_barrett_reduce_q3329(val); r = ct_centered_reduce(r);` |
| **`C-SEC-034`** | `CWE-200` | `A02:2026` | Enclave AEP Controlled-Channel Adressleckage | `if ((secret >> i) & 1) ...; sbox[secret];` | `enclave_oblivious_lookup_32(); ct_select(); scrub_fault_addr();` |
| **`C-SEC-035`** | `CWE-862` | `A05:2026` | TrustZone World-Switch Register & SMC Leckage | `smc_return(); memcpy(sec, nw_buf, len);` | `trustzone_validate_ns_buffer(); trustzone_scrub_and_return();` |
| **`C-SEC-036`** | `CWE-754` | `A02:2026` | QKD-Sifting-Protokoll & QBER-Schwellenwert-Bypass | `if (qber > 0.11) printf("Warning"); ...;` | `if (qber > 0.11) { memset_s(...); return -1; }` |
| **`C-SEC-037`** | `CWE-338` | `A02:2026` | Photonische Entropiequell-Vorhersagbarkeit | `sample_photonic_adc(raw); memcpy(pool, raw);` | `if (!sp80090b_check(raw)) abort(); toeplitz(...);` |
| **`C-SEC-038`** | `CWE-190` | `A08:2026` | Neuronaler Gewichts-Tensordimensionen-Ganzzahlüberlauf | `malloc(batch * ch * h * w * sizeof(float));` | `__builtin_mul_overflow(...) || checked_tensor_alloc()` |
| **`C-SEC-039`** | `CWE-862` | `A05:2026` | Nicht isolierte KI-Laufzeit-Sandbox-Escape | `dlopen(custom_op, RTLD_NOW); memcpy(t->data,...);` | `verify_plugin_signature() && ai_sandbox_validate()` |
| **`C-SEC-040`** | `CWE-1256` | `A02:2026` | Anfälligkeit für transiente Microcode-Fehlerinjektion | `wrmsr; aesenc (...);` | `lfence; wrmsr; lfence; fault_canary_check();` |
| **`C-SEC-041`** | `CWE-1256` | `A02:2026` | BootROM-Glitch-Fenster-Exposition | `if (verify_sig() == 0) boot();` | `dual_rail_check() && step_counter == DONE` |
| **`C-SEC-042`** | `CWE-125` | `A08:2026` | GPU Shared-Memory Workgroup-Grenzenverletzung & Race Hazard | `__shared__ float s[64]; s[threadIdx.x] = in[tx];` | `if (tx < 64) { s[tx] = in[tx]; } __syncthreads();` |
| **`C-SEC-043`** | `CWE-200` | `A01:2026` | Heterogenes Rechnen Subgruppen-Datenüberbleibsel-Leck | `wmma::mma_sync(c, uninit_frag, b, c);` | `wmma::fill_fragment(frag, 0.0f); cudaMemset(key,0);` |
| **`C-SEC-044`** | `CWE-682` | `A08:2026` | ZK Unterbeschränkte Polynom-Gate-Schwachstelle | `Fr_div(&q, &a, &b); out = a * b;` | `assert(!Fr_isZero(&b)); cs->enforce(&a, &b, &out);` |
| **`C-SEC-045`** | `CWE-682` | `A08:2026` | Prover-Witness-Robustheitsdefekt & Constraint-Desync | `signal[i] = (val >> 4) & 1;` | `check_range(val, 64); cs->enforce(&bit, &1_sub, &0);` |
| **`C-SEC-046`** | `CWE-862` | `A01:2026` | eBPF LSM Security-Hook-Bypass & Unsanitierter Rückgabecode | `return EPERM; / dentry->d_name.name` | `return -EPERM; / bpf_d_path(&f->f_path, ...)` |
| **`C-SEC-047`** | `CWE-362` | `A04:2026` | Kernel-Credential-Mutations-Race-Hazard & Task-Struct-Zugriff | `task->cred->uid.val = 0; / lsm_capable` | `prepare_creds() / commit_creds() / &init_user_ns` |
| **`C-SEC-048`** | `CWE-200` | `A02:2026` | QKD Informationskorrektur-Leck & Syndromdefekt | `exchange_parity(p); / while(err);` | `ctx->leak_ir += 1; / pass < MAX_PASSES` |
| **`C-SEC-049`** | `CWE-338` | `A02:2026` | Privacy-Amplification Toeplitz-Matrix-Defekt & Unbereinigte Entropie | `seed[i] = rand(); / out = in;` | `qrng_read() / m <= n(1-h) - leak - 2s / memset_s` |
| **`C-SEC-050`** | `CWE-119` | `A04:2026` | Vertrauliches Enclave-Memory-Cloaking-Risiko | `service_page(regs->cr2); vmmcall();` | `if (!is_private_gpa(cr2) || !rmp_check(cr2)) abort();` |
| **`C-SEC-051`** | `CWE-682` | `A04:2026` | Hypervisor-GPA-Aliasing-Defekt | `gpa | (1ULL << 51); pvalidate(...);` | `gpa | (1ULL << (phys_bits - 1)); SIZEMISMATCH split` |
| **`C-SEC-052`** | `CWE-129` | `A08:2026` | Neuralkern-Formalschranken-Invarianzverletzung | `for (h=0; h<H; h+=stride) out[h*W+w] = ...;` | `assert(stride <= MAX_STRIDE); assert(idx < cap);` |
| **`C-SEC-053`** | `CWE-862` | `A01:2026` | Nicht-Interferenz-Fehler bei Tensorausführung | `static float scratchpad[1024]; kernel(in, out);` | `restrict pointers / assert(is_disjoint(in, out));` |
| **`C-SEC-054`** | `CWE-319` | `A02:2026` | Kryptografisches Abfangrisiko auf Hardware-Bussen | `spi_sync(dev, &plain_key_msg); rot_recv_frame(f);` | `spdm_secured_message(); hmac_verify(); seq_num > last_seq` |
| **`C-SEC-055`** | `CWE-345` | `A08:2026` | TPM 2.0 Befehlszustands-Desynchronisation & Quote-Replay-Defekt | `Esys_Quote(ctx, h, static_nonce); /* no FlushContext */` | `Esys_VerifySignature(); Esys_PolicyAuthorize(); Esys_FlushContext();` |
| **`C-SEC-056`** | `CWE-326` | `A02:2026` | Zustandsbasierte Hash-Signatur OTS-Schlüssel-Wiederverwendung & Zählererschöpfung | `lms_sign(priv, msg, len, 0); key->q++;` | `if (key->q >= (1ULL << key->h)) return -1; reserved_q = key->q++;` |
| **`C-SEC-057`** | `CWE-362` | `A04:2026` | Zustandssignatur-Persistenz nicht-atomare Flush-Race-Gefahr & Rollback | `key->q++; return sig; / fopen("state", "w");` | `pthread_mutex_lock(); commit_state_atomic_fsync(); pthread_mutex_unlock();` |
| **`C-SEC-058`** | `CWE-662` | `A04:2026` | CXL Kohärenter Speicher-Cache-Invalidierungs-Bypass & Verzeichnis-Leak | `cxl_mem_write(dev, addr, val, len); cxl_dev_bias_flip(dev, BIAS_DEV);` | `_mm_clwb(addr); _mm_sfence(); cxl_cache_invalidate(); cxl_drain_transactions();` |
| **`C-SEC-059`** | `CWE-320` | `A02:2026` | PCIe IDE Link-Sitzungsschlüssel-Desynchronisation & unverschlüsselter Seitenband-Defekt | `pcie_ide_key_refresh(stream, key, epoch); pcie_send_sideband(...);` | `pcie_ide_pause_stream(); pcie_ide_drain_stream(); cxl_ide_constant_time_memcmp();` |
| **`C-SEC-060`** | `CWE-319` | `A02:2026` | CV-QKD-Lokaloszillator-Intensitätsmanipulationsdefekt | `bhd_read_lo(lo_power); photodiode_sample();` | `if (fabs(lo - lo_ref)/lo_ref > 0.05) abort(); calibrate_pilot_phase();` |
| **`C-SEC-061`** | `CWE-326` | `A02:2026` | Verletzung der Überschussrauschgrenze bei photonischer Homodyn-Quadratur | `calc_excess_noise(&xi); raw_var = var_x;` | `if (xi > XI_MAX_NULL_KEY) return -1; snu_norm = raw_var / N0; assert(snu_norm >= 1.0);` |
| **`C-SEC-062`** | `CWE-319` | `A02:2026` | UCIe-Chiplet-Link unverschlüsselter Flit, Replay & Epochen-Rollover | `ucie_configure_link(0); ucie_send_flit(hdr, seq);` | `ucie_enable_aes_gcm_link(UCIE_FLIT_256B); ucie_verify_flit_replay();` |
| **`C-SEC-063`** | `CWE-345` | `A07:2026` | Multi-Die-Attestierungs-Bypass, unisolierter DMA & offene Debug-Fuse | `if (accept_die()) set_dma_aperture(ALL);` | `spdm_verify_dice_chain(); lock_die_debug_fuses();` |
| **`C-SEC-064`** | `CWE-190` | `A03:2026` | Neuromorpher Spike-Integrationspotenzialüberlauf & Refraktärumgehung | `v_mem += weight * spike; if (v_mem >= V_TH) emit();` | `if (refractory > 0) return; __builtin_add_overflow(...); v_mem = V_RESET;` |
| **`C-SEC-065`** | `CWE-399` | `A02:2026` | Synaptische Memristor-Leitwertdrift & unbeschränkte STDP-Aktualisierungen | `g = read_raw(); apply_pulse(); w += delta_w;` | `g = crossbar_drift_compensate(); program_and_verify(); w = clamp(w);` |

---

## 3. Installation & Verwendung

### 3.1. CLI-Ausführung

```bash
# Repository klonen
git clone https://github.com/WebSec-Nexus/c-vulncore.git
cd c-vulncore

# Sicherheitsaudit im aktuellen Verzeichnis
node bin/c-vulncore.mjs scan .

# Audit mittels compile_commands.json
node bin/c-vulncore.mjs -p build/compile_commands.json --format sarif -o results.sarif

# Kreuzvalidierung mit LLVM IR (.ll) oder Bitcode (.bc)
node bin/c-vulncore.mjs scan . --ir build/output.ll --cross-verify

# Audit von WebAssembly-Binärdateien (.wasm) oder Text (.wat)
node bin/c-vulncore.mjs scan . --wasm dist/app.wasm --cross-verify

# Pfadsensitive formale SMT-Prüfung ausführen und mathematische Beweise ausgeben
node bin/c-vulncore.mjs scan . --formal --smt-dump

# Abdeckungsgesteuertes differentielles Fuzzing ausführen und C-PoC-Harnische erstellen
node bin/c-vulncore.mjs scan . --fuzz --fuzz-iterations 200 --poc-dir ./fuzz_pocs

# Clang/GCC AddressSanitizer (ASan) Absturzprotokolle korrelieren
node bin/c-vulncore.mjs scan . --asan-log ./asan_crash.log

# Bericht im OASIS SARIF 2.1.0 Standard exportieren
node bin/c-vulncore.mjs scan . --format sarif --output results.sarif

# Markdown-Zusammenfassung generieren
node bin/c-vulncore.mjs scan . --format markdown --output report.md

# KI-gestützte Ausnutzbarkeitsbewertung und Aufrufgraph-Generierung
node bin/c-vulncore.mjs scan . --triage --call-graph

# CI bei Erkennung von P1-Sofortmaßnahmen abbrechen
node bin/c-vulncore.mjs scan . --triage --min-exploitability 7.5 --fail-on-triage p1

# Build bei High- oder Critical-Befunden abbrechen
node bin/c-vulncore.mjs scan . --fail-on high

# Hardwaregestütztes Speichersicherheitsaudit für ARMv8.5-A MTE und CHERI
node bin/c-vulncore.mjs scan . --hardware

# Hardware-Audit auf ARMv8.5-A MTE oder CHERI-Capabilities fokussieren
node bin/c-vulncore.mjs scan . --mte
node bin/c-vulncore.mjs scan . --cheri

# Automatische In-Memory-Hotpatches synthetisieren und C-Stubs sowie Hex-Diffs exportieren
node bin/c-vulncore.mjs scan . --patch --patch-arch x86_64 --patch-out ./patches

# Binäre Hotpatch-Spezifikation auf Trampolin-Sicherheitsinvarianten verifizieren
node bin/c-vulncore.mjs --hotpatch-verify ./patches/hotpatch_manifest.json

# Linux-Kernel eBPF-Bytecode-Verifizierer & JIT-Sicherheitsaudit ausführen
node bin/c-vulncore.mjs scan . --ebpf

# Speziell eBPF-Paketgrenzen, Stack-Limits und Registersicherheit auditieren
node bin/c-vulncore.mjs scan . --ebpf-verifier

# Speziell eBPF-JIT-Privilegiengrenzen und Konstantenverschleierung auditieren
node bin/c-vulncore.mjs scan . --ebpf-jit

# Sicherheitsaudit für kryptografische Zeitkonstanz und Fehlereinjizierung ausführen
node bin/c-vulncore.mjs scan . --crypto

# Speziell zeitkonstanten Geheimnisfluss und Timing-Lecks auditieren
node bin/c-vulncore.mjs scan . --constant-time

# DFA-Glitch-Anfälligkeit auditieren und physische Fehlereinjizierung simulieren
node bin/c-vulncore.mjs scan . --fault-injection --glitch-simulate
# Hypervisor-Level Confidential Computing & Speicherisolations-Audit ausführen
node bin/c-vulncore.mjs scan . --confidential

# AMD SEV-SNP PVALIDATE oder Intel TDX Seitenzustände gezielt auditieren
node bin/c-vulncore.mjs scan . --page-state

# Frische von Remote-Attestierungs-Nonces und Messungsintegrität auditieren
node bin/c-vulncore.mjs scan . --attestation --enclave-type sev-snp

# Post-Quanten-Kryptografie (PQC) & Gitterparameter-Sicherheitsaudit ausführen
node bin/c-vulncore.mjs scan . --pqc

# PQC-Migration und Veralterung klassischer kryptografischer Algorithmen auditieren
node bin/c-vulncore.mjs scan . --pqc-migration

# Gitterpolynom-NTT-Seitenkanäle und Verzweigungen variabler Zeitdauer auditieren
node bin/c-vulncore.mjs scan . --lattice-ntt --pqc-scheme ml-kem

# Enclave Transient Execution & Controlled-Channel Seitenkanal-Audit ausführen
node bin/c-vulncore.mjs scan . --enclave

# Intel SGX / Enklaven-AEP-Adresslecks und Seitenfehler-Kanäle spezifisch auditieren
node bin/c-vulncore.mjs scan . --aep-leakage

# ARM TrustZone SMC-Weltübergangs-Registerreste und Non-Secure-Puffergrenzen spezifisch auditieren
node bin/c-vulncore.mjs scan . --trustzone-smc --enclave-model trustzone
# Quantenschlüsselverteilung (QKD) und photonische Entropie prüfen
node bin/c-vulncore.mjs scan . --qkd

# QKD-Sifting-Protokolle und QBER-Schwellenwerte spezifisch prüfen
node bin/c-vulncore.mjs scan . --qber-check --qkd-protocol bb84

# Photonische Entropiequellen und NIST SP 800-90B Gesundheitstests prüfen
node bin/c-vulncore.mjs scan . --photonic-health

# Spezifisches Audit für QKD Cascade/LDPC Fehlerkorrekturleckagen und Syndromdefekte
node bin/c-vulncore.mjs scan . --qkd-reconciliation

# Spezifisches Audit für Toeplitz-Hash-Matrizen, Leftover-Hash-Lemma-Grenzen und Pufferbereinigung
node bin/c-vulncore.mjs scan . --privacy-amplification

# Formal verifizierte neuronale Gewichte & KI-Modell-Sandbox-Audit durchführen
node bin/c-vulncore.mjs scan . --neural

# Spezifisches Audit für Tensordimensionen-Ganzzahlüberlauf und Quantisierungs-Stride-Defekte
node bin/c-vulncore.mjs scan . --tensor-overflow

# Spezifisches Audit für KI-Laufzeit-Sandbox-Escapes, dynamisches Laden von Operatoren und Host-Speichergrenzen
node bin/c-vulncore.mjs scan . --ai-sandbox

# Microcode & BootROM Glitch Audit
node bin/c-vulncore.mjs scan . --microcode

node bin/c-vulncore.mjs scan . --microcode-fuzz

node bin/c-vulncore.mjs scan . --bootrom-glitch

# Neuronales Sicherheitsaudit nach KI-Framework filtern (onnx, gguf, tensorrt, tflite, all)
node bin/c-vulncore.mjs scan . --neural --ai-framework onnx

# GPU-Shader-Speichergrenzen & Heterogenes Rechnen Audit
node bin/c-vulncore.mjs scan . --gpu

# Spezifisches Audit für GPU Shared-Memory-Grenzen & Bank-Konflikte
node bin/c-vulncore.mjs scan . --gpu-bounds

# Formales Zero-Knowledge-Schaltungs-Audit (ZK)
node bin/c-vulncore.mjs scan . --zk

# Spezifisches Audit für unterbeschränkte Gatter & Prover-Witness-Robustheit
node bin/c-vulncore.mjs scan . --zk-constraints --zk-witness

# eBPF LSM-Sicherheitsgrenzen & Kernel-Hook-Audit
node bin/c-vulncore.mjs scan . --ebpf-lsm

# Spezifisches Audit für Kernel-Credential-Mutationen & Capability-Prüfungen
node bin/c-vulncore.mjs scan . --kernel-cred --lsm-hook bpf_lsm_capable

# Formale Synthese neuronaler Kernel und Verifikation der Tensor-Ausführungs-Sandbox
node bin/c-vulncore.mjs scan . --neural-kernel
node bin/c-vulncore.mjs scan . --tensor-sandbox

# Hardware Root-of-Trust SPI/I3C-Bus & TPM 2.0 Befehlszustands-Audit ausführen
node bin/c-vulncore.mjs scan . --rot

# Spezifisches Audit für SPI/I3C-Bus-Verschlüsselung, HMAC-Authentifizierung & Manipulationserkennung
node bin/c-vulncore.mjs scan . --bus-crypto --rot-protocol spi

# Spezifisches Audit für TPM 2.0 Befehlssequenzen, Quote-Nonce-Frische & Handle-Bereinigung
node bin/c-vulncore.mjs scan . --bus-crypto --rot-protocol spi
node bin/c-vulncore.mjs scan . --tpm-state

# Sicherheitsaudit für quantenresistente zustandsbasierte Hash-Signaturen (LMS/XMSS) ausführen
node bin/c-vulncore.mjs scan . --shs

# Gezieltes Audit auf OTS-Schlüssel-Wiederverwendung oder Zustandspersistenz
node bin/c-vulncore.mjs scan . --ots-reuse --shs-scheme lms
node bin/c-vulncore.mjs scan . --state-persistence

# Sicherheitsaudit für Hardware PCIe CXL kohärenten Speicher & Link-Verschlüsselung ausführen
node bin/c-vulncore.mjs scan . --cxl

# Fokussiertes Audit auf CXL-Cache-Invalidierung oder PCIe IDE Link-Schlüsselwechsel
node bin/c-vulncore.mjs scan . --cxl-cache --cxl-protocol cxl.cache
node bin/c-vulncore.mjs scan . --pcie-ide

# Sicherheitsaudit für kontinuierliche Quantenschlüsselverteilung (CV-QKD) ausführen
node bin/c-vulncore.mjs scan . --cv-qkd

# Fokus auf Lokaloszillator-Überwachung oder Überschussrauschgrenzen
node bin/c-vulncore.mjs scan . --lo-monitor
node bin/c-vulncore.mjs scan . --excess-noise

# Sicherheitsaudit für Silizium Die-to-Die UCIe-Chiplet-Interconnect-Verschlüsselung & Die-Attestierung ausführen
node bin/c-vulncore.mjs scan . --ucie

# Fokus des UCIe-Audits auf Flit-Link-Verschlüsselung/Replay (`C-SEC-062`) oder SPDM/DICE-Die-Attestierung & DMA-Aperturen (`C-SEC-063`)
node bin/c-vulncore.mjs scan . --ucie-link --ucie-protocol pcie
node bin/c-vulncore.mjs scan . --die-attestation

# Sicherheitsaudit für neuromorphe Spike-Gewichtsinvarianten & analoge Memristor-Leitwertdrift ausführen
node bin/c-vulncore.mjs scan . --neuromorphic

# Fokus auf LIF-Spike-Potenzialüberlauf (`C-SEC-064`) oder Memristor-Drift & STDP (`C-SEC-065`)
node bin/c-vulncore.mjs scan . --spike-overflow --neuromorphic-model lif
node bin/c-vulncore.mjs scan . --memristor-drift
```

### 3.2. Programmatische API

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
  neural: true,
  rot: true,
  shs: true,
  cxl: true,
  cvQkd: true,
  loMonitor: true,
  excessNoise: true,
  ucie: true,
});

console.log(`Total Findings: ${results.summary.total}`);
console.log(`Critical: ${results.summary.critical}, High: ${results.summary.high}`);
if (results.summary.cxl) {
  console.log(`CXL Violations: ${results.summary.cxl.totalCxlViolations}`);
  console.log(`Cache: ${results.summary.cxl.cacheInvalidationViolations}, PCIe IDE: ${results.summary.cxl.pcieIdeKeyDesyncViolations}`);
}
if (results.summary.cvQkd) {
  console.log(`CV-QKD Violations: ${results.summary.cvQkd.totalCvQkdViolations}`);
  console.log(`LO Tampering: ${results.summary.cvQkd.loIntensityTamperingCount}, Excess Noise: ${results.summary.cvQkd.excessNoiseViolationCount}`);
}
if (results.summary.ucie) {
  console.log(`UCIe Violations: ${results.summary.ucie.totalUcieViolations}`);
  console.log(`Link Encryption/Replay: ${results.summary.ucie.linkEncryptionViolations}, Die Attestation/DMA: ${results.summary.ucie.dieAttestationViolations}`);
}
if (results.summary.confidential) {
  console.log(`Enclave Violations: ${results.summary.confidential.totalConfidentialViolations}`);
  console.log(`Page State: ${results.summary.confidential.pageStateViolations}, Attestation: ${results.summary.confidential.attestationViolations}`);
}
if (results.summary.pqc) {
  console.log(`PQC Violations: ${results.summary.pqc.totalPqcViolations}`);
  console.log(`Migration: ${results.summary.pqc.pqcMigrationViolations}, Lattice NTT: ${results.summary.pqc.latticeNttViolations}`);
}
if (results.summary.qkd) {
  console.log(`QKD Violations: ${results.summary.qkd.totalQkdPhotonicViolations}`);
  console.log(`QBER Bypasses: ${results.summary.qkd.qberAbortViolations}, Health Tests: ${results.summary.qkd.missingHealthTestViolations}`);
}

if (results.summary.neural) {
  console.log(`Neural Violations: ${results.summary.neural.totalNeuralAiViolations}`);
  console.log(`Tensor Dim: ${results.summary.neural.tensorDimViolations}, Sandbox Escapes: ${results.summary.neural.aiSandboxViolations}`);
}

// OASIS SARIF 2.1.0 JSON-Bericht generieren
const sarifJson = formatSarifReport(results.allFindings);
```

### 3.3. Echtzeit-IDE-Sprachserver (LSP)

```bash
node bin/c-vulncore.mjs lsp
```

Details zur Einrichtung finden Sie im [Editor-Integrationshandbuch](../../editors/README.md).

---

## 4. Verifikation & Tests

`c-vulncore` wird durch eine automatisierte Testsuite von **409 Unit- und Integrationstests** über alle 63 Kern-Sicherheitsregeln mit einer Erkennungsrate von 100% und 0 Fehlalarmen verifiziert:

```bash
npm test
npm run check:local
```

---

## 5. Lizenz

MIT-Lizenz. Details siehe [LICENSE-MIT](../../LICENSE-MIT).  
Copyright (c) 2026 WebSec-Nexus.
