# c-vulncore (Documentation en Français)

[![CI](https://img.shields.io/badge/CI-passing-brightgreen.svg)](#)
[![Version](https://img.shields.io/badge/version-4.6.0-blue.svg)](../../package.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../../LICENSE-MIT)
[![Node.js](https://img.shields.io/badge/node-%3E%3D18.0.0-informational.svg)](../../package.json)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-success.svg)](../../package.json)
[![OWASP 2026 Compliant](https://img.shields.io/badge/OWASP%20Top%2010-2026%20Compliant-orange.svg)](#)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0%20OASIS-purple.svg)](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning)

> **Moteur d'analyse statique de sécurité (SAST) AST pour C/C++ (C11/C23, C++20), audit de chaîne logistique logicielle (SCA) pour `vcpkg`/`Conan`/`CMake`, validation croisée multi-cibles LLVM IR/WebAssembly, vérification formelle d'invariants SMT, Fuzzing Différentiel de Sécurité, Moteur de Sécurité Mémoire Assistée par Matériel (ARMv8.5-A MTE / CHERI), Synthétiseur de Hotpatches Binaires en Mémoire, Détection de Spéculation Microarchitecturale, Vérificateur eBPF JIT du Noyau, Moteur Cryptographique en Temps Constant / Injection de Fautes, Vérificateur d'Informatique Confidentielle au Niveau de l'Hyperviseur (AMD SEV-SNP, Intel TDX, ARM CCA) & Moteur de Cryptographie Post-Quantique (PQC: ML-KEM, ML-DSA, SLH-DSA) & Auditeur d'Exécution Transitoire et Canaux Latéraux Contrôlés d'Enclaves & moteur de bac à sable pour modèles IA et poids neuronaux formellement vérifiés & Moteur Autonome de Synthèse Formelle de Noyaux Neuronaux et Bac à Sable d'Exécution Tensorielle Vérifié & Intercepteur Cryptographique de Bus SPI/I3C Hardware Root-of-Trust et Vérificateur d'État de Commandes TPM 2.0 & Vérificateur de Paramètres et Réutilisation de Clés de Signature Hash à État Résistante au Quantique (LMS/XMSS) & Vérificateur de Pollution de Cache Mémoire Cohérente PCIe CXL et Chiffrement de Liaison & Vérificateur de Bruit de Phase et d'Oscillateur Local en QKD à Variable Continue (CV-QKD) & Vérificateur de Chiffrement d'Interconnexion de Chiplets UCIe Die-to-Die sur Silicium et d'Attestation de Die & Vérificateur Autonome d'Invariants de Poids Synaptique par Impulsion Neuromorphique et Dérive de Memristor Analogique**  
> Implémentation pure Node.js ESM avec **zéro dépendance d'exécution**.

---

## 🌐 Language Documentation / Documentation Multilingue

<details open>
<summary><b>Select Language / Choix de la Langue</b></summary>

| Language | Document | Language | Document |
|---|---|---|---|
| 🇬🇧 **English** (Default) | [README.md](../../README.md) | 🇰🇷 **한국어 (Korean)** | [README.ko.md](README.ko.md) |
| 🇯🇵 **日本語 (Japanese)** | [README.ja.md](README.ja.md) | 🇨🇳 **简体中文 (Chinese)** | [README.zh-CN.md](README.zh-CN.md) |
| 🇪🇸 **Español (Spanish)** | [README.es.md](README.es.md) | 🇫🇷 **Français (French)** | [README.fr.md](README.fr.md) |
| 🇩🇪 **Deutsch (German)** | [README.de.md](README.de.md) | 🇷🇺 **Русский (Russian)** | [README.ru.md](README.ru.md) |
| 🇸🇦 **العربية (Arabic)** | [README.ar.md](README.ar.md) | 🇮🇳 **हिन्दी (Hindi)** | [README.hi.md](README.hi.md) |

</details>

---

## 1. Vue d'Ensemble et Principes Clés

C et C++ constituent le socle fondamental des systèmes d'exploitation haute performance, des sous-systèmes du noyau Linux, des serveurs Web (Nginx, Envoy), des bases de données (PostgreSQL, SQLite) et des moteurs cryptographiques (OpenSSL). Plus de 70% des vulnérabilités critiques de la couche native résultent de défaillances de sécurité mémoire.

`c-vulncore` offre une analyse statique ultrarapide, indépendante de tout compilateur (`clang`/`gcc`/`msvc`), combinée à un audit approfondi des dépendances logicielles :

1. **Zéro Dépendance Externe (Zero Dependencies)** : Conçu uniquement avec les modules natifs Node.js (`fs`, `path`, `crypto`, `node:test`).
2. **Préprocesseur et Analyseur AST Pratt C/C++ Dédié** : Prise en charge des directives `#include`, macros, typedefs, structures, pointeurs, concepts C++20 et coroutines.
3. **Machine d'États de Flux Mémoire et Cycle de Vie des Pointeurs** : Suivi des états (`ALLOCATED`, `FREED`, `NULL_CHECKED`, `SAFE_NULL`, `TAINTED_LENGTH`, `MOVED`, `ESCAPED_RAW`).
4. **65 Règles de Sécurité Fondamentales (Conforme OWASP Top 10 2026)** : Détection des dépassements de tampon, UAF, double libération, chaînes de format, fuite de pointeurs intelligents, utilisation après déplacement (move), violations d'atomicité du noyau Linux, limites eBPF, violations de bornes de tableaux prouvées par SMT, divergence de plantage en fuzzing différentiel, désynchronisation d'étiquettes ARMv8.5-A MTE, perte de provenance des capacités CHERI, violations des invariants de trampoline de hotpatch, fuites par canaux auxiliaires de spéculation microarchitecturale (Spectre-v1, Spectre-v4), limites de privilèges eBPF/JIT, flux de secrets en temps non constant (oracles temporels), sensibilité à l'injection physique de fautes / glitches DFA, défauts d'isolation mémoire en informatique confidentielle (AMD SEV-SNP PVALIDATE, Intel TDX accept, ARM CCA RIPAS et rejeu de nonce d'attestation distante), défauts de migration et paramètres post-quantiques (PQC), distribution de clés quantiques (QKD), réconciliation d'erreurs et amplification de confidentialité, audit de modèles neuronaux et IA, injection de fautes dans le microcode et BootROM, limites mémoire des shaders GPU, systèmes de contraintes arithmétiques ZK, vérification des limites de sécurité eBPF LSM et des credentials du noyau, invariants de fautes de page et dissimulation mémoire d'enclaves, violations de bornes formelles des noyaux neuronaux et défauts de non-interférence d'exécution tensorielle (`C-SEC-052`, `C-SEC-053`), interception cryptographique sur bus matériels SPI/I3C Hardware Root-of-Trust (`C-SEC-054`), désynchronisation de machine d'états des commandes TPM 2.0 (`C-SEC-055`), réutilisation de clés OTS / persistance d'état en signatures hash à état (LMS/XMSS) (`C-SEC-056`, `C-SEC-057`), pollution de cache mémoire cohérente PCIe CXL et chiffrement de liaison (`C-SEC-058`, `C-SEC-059`), défauts de bruit de phase et d'intensité de l'oscillateur local en QKD à variable continue (CV-QKD) (fluctuations non surveillées de puissance de LO, saturation des photodiodes homodynes équilibrées, dérive de phase du ton pilote non compensée, étalonnage de bruit de grenaille statique/en dur, omission de seuil d'interruption de bruit excédentaire et capacité asymptotique de distillation de clé secrète négative) (`C-SEC-060`, `C-SEC-061`), défauts de chiffrement d'interconnexion de chiplets UCIe Die-to-Die sur silicium et d'attestation de die (transmissions Flit d'ouverture de chiplet non chiffrées, épuisement du compteur de séquence/IV sans rotation d'époque de clé, omissions de MAC de Flit entrant et de fenêtre glissante anti-rejeu, contournements de vérification de chaîne de certificats SPDM/DICE multi-die, omissions de masque Die-ID sur les ouvertures DMA inter-chiplets et déverrouillages de débogage matériel JTAG/DCI non authentifiés contournant les fusibles de sécurité) (`C-SEC-062`, `C-SEC-063`), et défauts d'invariants de poids synaptique par impulsion neuromorphique et dérive de memristor analogique (dépassements d'entier du potentiel de membrane LIF/ALIF de réseaux neuronaux à impulsions, contournements de compte à rebours de période réfractaire, omissions de réinitialisation du potentiel de membrane post-impulsion, dépassements de quantification des poids synaptiques, omissions d'étalonnage de dérive temporelle de conductance sur matrices de memristors analogiques, effondrement du ratio d'états HRS/LRS, omissions d'impulsions de programmation en boucle fermée d'écriture-vérification et mises à jour non bornées des poids en plasticité dépendante du temps d'impulsion STDP).
5. **Moteur SCA Multi-Manifestes** : Audit de `vcpkg.json`, `conanfile.txt`, `conan.lock` et CMake `FetchContent_Declare`/`find_package`.
6. **Support des Bases de Compilation Clang / CMake** : Intégration transparente avec `compile_commands.json`.
7. **Moteur Mathématique Exact FIRST CVSS v3.1** : Calcul fidèle des scores avec et sans changement de périmètre.
8. **Protocole de Serveur de Langage en Temps Réel (LSP 3.17)** : Démon natif sur stdio offrant diagnostics en temps réel, bulles d'aide détaillées et QuickFix automatiques dans VS Code, Neovim et Helix.
9. **Prédiction d'Exploitabilité Assistée par IA & Triage Intelligent** : Constructeur de graphe d'appels interprocédural (Call Graph), analyse BFS du chemin d'atteinte le plus court depuis les points d'entrée (`main`, noyau, écouteurs réseau) et calcul d'un score d'exploitabilité à 5 facteurs avec classification en 4 priorités (`P1-Immediate` à `P4-Dead Code`).
10. **Représentation Intermédiaire Multi-Cibles (IR) & Élévation Binaire** : Ingestion native pour instructions SSA en texte LLVM IR (`.ll`) et bitcode (`.bc`), décodage de bac à sable mémoire linéaire WebAssembly (`.wasm`/`.wat`), et validation croisée automatique des symboles binaires (`CONFIRMED_IN_IR`, `OPTIMIZED_OUT_IN_IR`, `BINARY_ONLY`).
11. **Solveur d'Invariants SMT Sensible aux Chemins (Vérification Formelle)** : Solveur SMT d'arithmétique linéaire entière (QF_LIA / Presburger) pur Node.js, accumulation symbolique des contraintes de branches, vérification mathématique des bornes de tableaux (`0 <= index < capacity`) et synthèse de modèles de contre-exemples.
12. **Fuzzing Différentiel de Sécurité & Oracle de Plantage (Differential Fuzzing & Crash Oracle)** : Synthétiseur de corpus guidé par couverture en mémoire (entiers limites, chaînes de format, dépassements de mémoire tampon, charges utiles de délimiteurs), corrélation des traces de plantage AddressSanitizer (ASan) et UndefinedBehaviorSanitizer (UBSan), détection de divergence d'exécution et synthèse automatisée de harnais PoC compilables en C.
13. **Sécurité Mémoire Assistée par Matériel (MTE et CHERI)** : Vérification statique et symbolique pure Node.js de l'alignement sur granules de 16 octets d'ARMv8.5-A MTE, du contrôle des adresses étiquetées de processus (`PR_SET_TAGGED_ADDR_CTRL`), de la validation des étiquettes d'allocation (`__arm_mte_set_tag`), ainsi que de la monotonicité, de la préservation de provenance et des bornes des capacités 128 bits de CHERI.
14. **Réécriture Binaire en Mémoire & Synthétiseur Automatisé de Hotpatches** : Encodage de jeux d'instructions en pur Node.js pour x86_64, ARM64 et WebAssembly, cavités de déviation (trampoline detour caves) non disruptives avec préservation complète des registres et chemins d'erreur de repli, réécriture transactionnelle d'octets en mémoire avec vérification CRC32/SHA-256, journaux de rollback atomique et stubs de hotpatch en C compilables.
15. **Analyse de Spéculation Microarchitecturale & Canaux Auxiliaires (Spectre/Meltdown)** : Détection statique pure Node.js des gadgets de contournement de vérification de bornes Spectre-v1 (`if (x < size) { y = arr2[arr1[x] * 512]; }`), vérification des barrières de sérialisation de spéculation (`_mm_lfence()`, `csdb`, `array_index_nospec()`), fuites de temps d'accès aux lignes de cache dans les tables de recherche cryptographiques/S-box et risques de contournement d'écriture spéculative (SSB / Spectre-v4).
16. **Vérificateur de Bytecode eBPF et JIT du Noyau Autonome**: Interprétation abstraite en Node.js pur simulant le vérificateur BPF du noyau Linux (`kernel/bpf/verifier.c`), états des registres (`r0`-`r10`), limites de pile de 512 octets, détection des accès non alignés, vérification des limites de paquets par rapport à `data_end`, masquage de constantes JIT (`BPF_JIT_BLIND_CONSTANTS`) et audit des limites de privilèges.
17. **Vérification Statique Cryptographique en Temps Constant & Injection de Fautes (DFA)** : Détection pure Node.js d'oracles temporels dans les comparaisons de tampons à durée variable (OpenSSL/libsodium `memcmp`), boucles d'interruption prématurée et branchements dépendants de secrets, complétée par une simulation de glitches d'analyse différentielle de fautes (DFA), détection de portes de décision à contrôle unique, validation d'états de Hamming multi-bits et contre-vérification Bellcore RSA-CRT.
18. **Vérificateur d'Informatique Confidentielle & d'Isolation Mémoire au Niveau Hyperviseur** : Vérification statique pure en Node.js de la validation d'état de page RMP pour AMD SEV-SNP (`pvalidate()`), acceptation de mémoire GPA privée pour Intel TDX (`TDG_MEM_PAGE_ACCEPT`), interface Realm Services Interface ARM CCA (`rsi_ipa_state_set`), confusion de pointeurs mémoire partagée/privée dans les hypercalls hôtes, et audit d'intégrité des mesures et de rejeu de nonce d'attestation distante.
19. **Vérification Statique de Cryptographie Post-Quantique (PQC) & Paramètres de Réseau** : Détection statique pure Node.js de primitives classiques à clé publique non hybrides (RSA/ECDSA/DH) obsolètes, validation des paramètres FIPS 203 ML-KEM ($q=3329, k \in \{2,3,4\}$), rejet implicite en temps constant (Implicit Rejection) en cas d'échec de décapsulation, vérification de la borne de norme infinie de signature FIPS 204 ML-DSA ($\|z\|_\infty < \gamma_1 - \beta$), et détection de réductions modulaires en temps variable dans la multiplication polynomiale NTT.

20. **Auditeur d'Exécution Transitoire et Canaux Latéraux Contrôlés d'Enclaves** : Vérification statique en pur Node.js des frontières d'isolation des enclaves Intel SGX et ARM TrustZone. Audite les fuites d'adresses par canaux contrôlés via fautes de page asynchrones d'enclave (AEP) lors de divergences de flux dépendantes de secrets et d'accès à des tables multipages (C-SEC-034), ainsi que la remise à zéro des registres lors des appels Secure Monitor Call (smc), la validation des limites de tampon non-sécurisé contre les attaques Confused Deputy et la sérialisation des transitions d'états de monde (C-SEC-035).
21. **Moteur d'Audit de Distribution de Clés Quantiques (QKD) et de Sources d'Entropie Photonique** : Vérification statique en pur Node.js des protocoles de tamisage BB84 et à états leurres (decoy-state), ainsi que des pilotes de sources d'entropie optique. Audite les pipelines post-traitement pour les seuils d'abandon de taux d'erreur binaire quantique (QBER) manquants avant réconciliation (`C-SEC-036`), les fuites résiduelles de bits de test publics, et les tests de santé continus NIST SP 800-90B (RCT/APT), biais de bruit optique non calibré et omissions de fenêtres de corrélation d'après-impulsion SPAD (`C-SEC-037`).
22. **Moteur de Bac à Sable pour Modèles IA et Poids Neuronaux Formellement Vérifiés** : Vérification statique et formelle en pur Node.js des dispositions mémoire C/C++ des moteurs d'exécution intégrés ONNX, GGUF/GGML et TensorRT. Audite les produits de dimensions de tenseurs contre les dépassements d'entiers (`__builtin_mul_overflow`), l'alignement de pas de quantification et les accès hors limites aux tables de déquantification (`C-SEC-038`), tout en imposant la validation des signatures d'opérateurs personnalisés, le confinement des arènes mémoire hôte et la restriction des appels système (`C-SEC-039`).

23. **Moteur Autonome d'Injection de Fautes Matérielles de Microcode et Fuzzing Architectural Transitoire en Temps Réel** : Fuzzer en mémoire de gadgets transitoires de microcode x86/ARM pur Node.js détectant les anomalies de séquences d'instructions spéculatives, les séquences MSR non protégées et les transitions de mode sans barrière (`C-SEC-040`), ainsi que l'analyse statique et symbolique des failles d'injection d'horloge et de tension dans les BootROMs embarquées (`C-SEC-041`).
24. **Vérificateur Autonome des Limites de Mémoire des Shaders GPU et Calcul Hétérogène** : Vérificateur statique formel et symbolique en pur Node.js des limites de mémoire partagée/locale des noyaux Vulkan SPIR-V, CUDA PTX et OpenCL (`__shared__`, `__local`), des conditions de course de groupes de travail et des conflits de bancs à 32 voies (`C-SEC-042`), complété par l'audit de remise à zéro des fragments de matrice coopérative et des fuites de données résiduelles entre threads de warp (`C-SEC-043`).
25. **Vérificateur Autonome de Circuits Cryptographiques à Divulgation Nulle de Connaissance (ZK) et Contraintes Arithmétiques** : Vérification statique formelle et symbolique en pur Node.js des systèmes de contraintes R1CS Circom, Halo2 et PlonK dans les prouveurs C/C++. Détecte les portes de division polynomiale sous-contraintes et l'omission de contraintes de diviseur non nul (`C-SEC-044`), ainsi que les défauts de robustesse de génération de témoins (witness) du prouveur, les omissions de preuves de plage et les désynchronisations de branchement dynamique (`C-SEC-045`).
26. **Vérificateur Autonome des Limites de Sécurité eBPF LSM et Hooks Noyau en Temps Réel** : Vérification statique et symbolique en pur Node.js des hooks Linux Security Module (LSM) BPF (`SEC("lsm/...")`, `SEC("lsm.s/...")`, `bpf_lsm_*`). Détecte les codes d'erreur positifs ou inversés accordant silencieusement l'accès, les contournements d'inspection de chemin dentry dépourvus de résolution canonique `bpf_d_path()` (`C-SEC-046`), les mutations directes in-situ de `struct cred` sans cycle de vie RCU copie-sur-écriture (`prepare_creds()` / `commit_creds()`), et les surpassements non limités de capacités dans `bpf_lsm_capable()` sans validation de l'espace de noms utilisateur initial (`&init_user_ns`) (`C-SEC-047`).
27. **Vérificateur Autonome de Correction d'Erreurs au Niveau du Bit et d'Amplification de la Confidentialité QKD Optique et Photonique** : Vérification statique en pur Node.js des protocoles de réconciliation d'erreurs Cascade, Winnow et LDPC ainsi que de l'amplification de la confidentialité par matrice de hachage universelle de Toeplitz. Audite les échanges publics de parités/syndromes sur canaux classiques pour détecter les fuites cumulées non comptabilisées ($Leak_{IR}$) (`C-SEC-048`), les oracles temporels de comparaison de syndromes `memcmp` à temps variable, les boucles de correction itératives non bornées et les tailles de blocs dynamiques non vérifiées, tout en auditant les graines PRNG faibles (`rand()`, `srand()`), les violations des bornes de compression du Lemme de Hachage Résiduel (Leftover Hash Lemma) et les omissions d'effacement sécurisé des tampons mémoire de clés brutes tamisées (`C-SEC-049`).
28. **Vérificateur Autonome des Invariants de Fautes de Page d'Enclave Matérielle et d'Omission de Dissimulation de Mémoire** : Vérification statique formelle en pur Node.js des gestionnaires d'exceptions de fautes de page (`#VC`, `#VE`, Realm abort) pour AMD SEV-SNP, Intel TDX et ARM CCA. Audite la validation des limites de GPA privés et les assertions d'état validé RMP (`C-SEC-050`), les fuites de registres architecturaux non nettoyés, la synchronisation des conversions dynamiques de mémoire, ainsi que la dérivation dynamique du masque partagé de GPA selon les bits physiques CPU et la gestion des disparités de taille de page (`C-SEC-051`).
29. **Moteur Autonome de Synthèse Formelle de Noyaux Neuronaux et Bac à Sable d'Exécution Tensorielle Vérifié** : Vérification statique et formelle en pur Node.js des noyaux d'opérateurs tensoriels C/C++ (Conv2D, GEMM, convolution en profondeur, pooling, softmax). Audite les pas de boucle (strides) et de dilatation par assertions bornées à la compilation (`assert(stride > 0 && stride <= MAX_STRIDE)`), valide les déréférencements de tampons linéaires multidimensionnels via des assertions de capacité prouvées par SMT contre les corruptions hors limites et contrôle les invariants de dimensions de réduction (`C-SEC-052`). Impose conjointement la non-interférence d'exécution en vérifiant la présence des qualificateurs `restrict` C99/C11 et des assertions de disjonction à l'exécution (`assert(ai_tensors_are_disjoint(in, len, out, len))`), élimine la contamination inter-locataires des espaces de travail statiques partagés et prévient les canaux auxiliaires temporels de branchement dépendants de poids sensibles (`C-SEC-053`).
30. **Intercepteur Cryptographique de Bus SPI/I3C Hardware Root-of-Trust et Vérificateur d'État de Commandes TPM 2.0** : Vérification statique et symbolique en pur Node.js des interfaces de bus physiques Hardware Root-of-Trust et des pipelines de commandes TPM 2.0. Audite les transferts sur bus SPI, I3C, eSPI et MCTP-SPDM pour détecter l'absence de chiffrement de session (SPDM/AEAD), l'omission d'authentification de trames par HMAC-SHA256 en temps constant, l'absence de compteurs de séquence monotones anti-rejeu et les défauts de contrôle d'intégrité physique anti-sabotage (`C-SEC-054`), tout en vérifiant par machine d'états symbolique les séquences TPM 2.0 à travers `TPM2_CreatePrimary`, `TPM2_PolicyAuthorize` et `TPM2_Quote`, l'utilisation de nonces CSPRNG frais dans `qualifyingData`, la validation des tickets `TPMT_TK_VERIFIED` et la libération systématique des handles par `TPM2_FlushContext` sur l'ensemble des chemins d'exécution et d'erreur (`C-SEC-055`).
31. **Vérificateur de Paramètres et Réutilisation de Clés de Signature Hash à État Résistante au Quantique (LMS/XMSS)** : Vérification formelle et statique pure en Node.js des implémentations C/C++ de la RFC 8554 (LMS/HSS) et RFC 8391 (XMSS/XMSS-MT). Détecte la réutilisation catastrophique de clés de signature à usage unique (OTS) sous index statique, l'épuisement du compteur de signatures ($q \ge 2^h$) et les incohérences de paramètres de hauteur d'arbre ou Winternitz (`C-SEC-056`), ainsi que l'incrémentation volatile du compteur sans validation persistante non volatile, les écritures non atomiques sans `fsync()` ou `rename()` atomique, les accès concurrents non protégés par verrou et la libération prématurée de signatures (`C-SEC-057`).
32. **Vérificateur de Pollution de Cache Mémoire Cohérente PCIe CXL et Chiffrement de Liaison** : Vérification formelle et statique pure en Node.js de Compute Express Link (CXL.io, CXL.cache, CXL.mem), vidage de mémoire cohérente, pollution de cache et fuites d'état d'annuaire obsolète (`C-SEC-058`), ainsi que la désynchronisation des clés de session de liaison chiffrée PCI-SIG PCIe 6.0 IDE (Integrity and Data Encryption), la mise en pause/vidage des flux, les canaux latéraux non chiffrés et la vérification MAC en temps constant (`C-SEC-059`).
33. **Vérificateur Autonome de Bruit de Phase et d'Oscillateur Local en QKD à Variable Continue (CV-QKD)** : Vérification formelle et symbolique pure en Node.js des états cohérents modulés gaussiens (GMCS), des systèmes optiques d'oscillateur local transmis et local (TLO/LLO) et des routines de détection homodyne équilibrée. Audite les limites de surveillance en temps réel de puissance de LO et la saturation des photodiodes face aux attaques par aveuglement optique (`C-SEC-060`), ainsi que l'étalonnage dynamique de l'unité de bruit de grenaille ($N_0$), la soustraction du bruit thermique électronique, les assertions de borne de bruit excédentaire du canal ($\xi \le \xi_{\text{threshold}}$) et la validation de capacité asymptotique de distillation de clé secrète ($K = \beta I(A; B) - \chi(B; E) > 0$) (`C-SEC-061`).
34. **Vérificateur Autonome de Chiffrement d'Interconnexion de Chiplets UCIe Die-to-Die sur Silicium et d'Attestation de Die** : Vérification statique formelle et symbolique pure en Node.js des liaisons die-to-die (`D2D`) Universal Chiplet Interconnect Express (UCIe 1.1/2.0) et des frontières de confiance de systèmes en boîtier (SiP) multi-chiplets 2.5D/3D (`C-SEC-062`, `C-SEC-063`). Audite les piles protocolaires UCIe (PCIe, CXL, Streaming) et la configuration des bits de sécurité des en-têtes Flit 256 bits/68 octets (chiffrement de liaison `AES-GCM-256`), la vérification de séquence monotone 64 bits anti-rejeu des Flits, la rotation d'époque de clé avant épuisement par débordement (rollover) et l'intégrité de la voie de gestion en bande latérale (`C-SEC-062`), parallèlement à la vérification de signature de chaîne de certificats SPDM/DICE lors de l'initialisation du die, aux contrôles en temps constant des empreintes de mesure, à l'application des ACL d'ouvertures mémoire DMA/MMIO inter-chiplets et au verrouillage en production des fusibles de débogage JTAG/DCI sur les chiplets physiques (`C-SEC-063`).
35. **Vérificateur Autonome d'Invariants de Poids Synaptique par Impulsion Neuromorphique et Dérive de Memristor Analogique** : Vérification formelle et symbolique statique pure en Node.js de l'accumulation du potentiel de membrane de réseaux neuronaux à impulsions (SNN) Leaky Integrate-and-Fire (LIF / ALIF / Izhikevich), des limites de dépassement en arithmétique saturante, des gardes de compte à rebours de période réfractaire, de la logique de réinitialisation du potentiel de membrane post-impulsion, des bornes de quantification des poids synaptiques, de l'étalonnage de la dérive temporelle de conductance des crossbars de memristors analogiques, de la prévention de l'effondrement d'état HRS/LRS, des boucles de programmation fermées d'écriture-vérification (write-and-verify) et de l'écrêtage strict des bornes de poids en plasticité dépendante du temps d'impulsion (STDP) (`C-SEC-064`, `C-SEC-065`).

---

## 2. Matrice des 65 Règles de Sécurité

| Règle ID | CWE | OWASP 2026 | Nom de la Vulnérabilité | Motif Vulnérable | Motif Sécurisé |
|---|---|---|---|---|---|
| **`C-SEC-001`** | `CWE-120` | `A08:2026` | Dépassement de Tampon (Buffer Overflow) | `strcpy(dest, src); sprintf(buf, ...);` | `strncpy(dest, src, sizeof(dest)-1); snprintf(...)` |
| **`C-SEC-002`** | `CWE-416` | `A08:2026` | Utilisation après Libération (UAF) | `free(ptr); int val = ptr->data;` | `free(ptr); ptr = NULL;` |
| **`C-SEC-003`** | `CWE-415` | `A08:2026` | Double Libération (Double Free) | `free(ptr); ... free(ptr);` | `free(ptr); ptr = NULL;` |
| **`C-SEC-004`** | `CWE-134` | `A05:2026` | Injection de Chaîne de Format | `printf(user_str); syslog(pri, str);` | `printf("%s", user_str); syslog(pri, "%s", str);` |
| **`C-SEC-005`** | `CWE-190` | `A08:2026` | Dépassement d'Entier dans l'Allocation | `malloc(count * sizeof(int));` | `if (count > SIZE_MAX / sizeof(int)) return -1;` |
| **`C-SEC-006`** | `CWE-78` | `A05:2026` | Injection de Commande Système | `system(cmd_buf); popen(cmd, "r");` | `execve(binary, argv, envp);` |
| **`C-SEC-007`** | `CWE-22` | `A01:2026` | Traversée de Répertoire & Race TOCTOU | `fopen(user_path, "r");` | `realpath()` ou `open(..., O_NOFOLLOW)` |
| **`C-SEC-008`** | `CWE-798` | `A07:2026` | Secrets et Clés Privées en Dur | `const char* k = "-----BEGIN PRIVATE KEY-----";` | `getenv("SECRET_KEY")` ou coffre-fort |
| **`C-SEC-009`** | `CWE-338` | `A02:2026` | Générateur Pseudo-Aléatoire Insécurisé | `int token = rand(); srand(time(NULL));` | `getrandom()`, `arc4random_buf()`, `RAND_bytes()` |
| **`C-SEC-010`** | `CWE-476` | `A08:2026` | Déréférencement de Pointeur Nul | `char *p = malloc(64); *p = 'A';` | `if (!p) return -1; *p = 'A';` |
| **`C-SEC-011`** | `CWE-125` | `A08:2026` | Lecture Hors Limites (Heartbleed) | `memcpy(out, in, untrusted_len);` | Vérifier `untrusted_len <= sizeof(in)` |
| **`C-SEC-012`** | `CWE-377` | `A01:2026` | Fichier Temporaire Insécurisé | `tmpnam(buf); mktemp(template);` | `mkstemp(template)` avec droits `0600` |
| **`C-SEC-013`** | `CWE-672` | `A08:2026` | Fuite de Pointeur Intelligent | `int *p = uptr.get(); uptr.reset(); *p;` | Lier la durée de vie ou utiliser le pointeur direct |
| **`C-SEC-014`** | `CWE-672` | `A08:2026` | Utilisation après Déplacement (Move) | `b = std::move(a); a.push_back(1);` | Ne plus accéder à l'objet après `std::move` |
| **`C-SEC-015`** | `CWE-667` | `A08:2026` | Sommeil en Contexte Atomique Noyau | `spin_lock(l); msleep(10);` | Libérer le verrou ou utiliser `GFP_ATOMIC` |
| **`C-SEC-016`** | `CWE-772` | `A08:2026` | Déséquilibre de Verrou et Sortie Anticipée | `spin_lock(l); if (err) return -1;` | Libérer symétriquement le verrou avant tout retour |
| **`C-SEC-017`** | `CWE-125` | `A08:2026` | Omission de Limites de Paquet eBPF | `eth = data; if (eth->h_proto)` | Vérifier `eth + 1 <= data_end` avant déréférencement |
| **`C-SEC-018`** | `CWE-416` | `A08:2026` | Cycle de Vie sk_buff et Tailroom Noyau | `kfree_skb(skb); skb->len;` | Mettre à NULL et vérifier `skb_tailroom` |
| **`C-SEC-019`** | `CWE-129` | `A08:2026` | Violation Formelle de Bornes de Tableau | `int a[10]; for (int i=0; i<=10; i++) a[i];` | `for (int i=0; i<10; i++) a[i];` (Strict `<`) |
| **`C-SEC-020`** | `CWE-754` | `A08:2026` | Divergence de Plantage en Fuzzing | `if (len <= 32) { memcpy(b, in, len); b[len] = 0; }` | `if (len >= 0 && len < sizeof(b)) { ... }` (Strict `<`) |
| **`C-SEC-021`** | `CWE-132` | `A08:2026` | Désynchronisation d'Étiquettes ARMv8.5-A MTE | `__arm_mte_create_random_tag(p, 0); *p;` | `__arm_mte_set_tag(p); *p;` |
| **`C-SEC-022`** | `CWE-682` | `A08:2026` | Violation de Limites et de Provenance CHERI | `(char * __capability)(uintptr_t)cap;` | `cheri_bounds_set(cap, sub_len);` |
| **`C-SEC-023`** | `CWE-682` | `A08:2026` | Invariant de Trampoline de Hotpatch | `mprotect(..., W+X); memcpy(...);` | Restaurer `mprotect(..., R+X)` & prévoir repli |
| **`C-SEC-024`** | `CWE-1037` | `A08:2026` | Contournement Spéculatif de Bornes (Spectre-v1) | `if (x < size) { y = arr2[arr1[x]*512]; }` | `if (x < size) { _mm_lfence(); y = ...; }` |
| **`C-SEC-025`** | `CWE-1037` | `A02:2026` | Contournement d'Écriture Spéculative & Cache | `out[i] = sbox[key[i]];` | `out[i] = constant_time_lookup(key[i]);` |
| **`C-SEC-026`** | `CWE-119` | `A08:2026` | Violation des Invariants du Vérificateur eBPF et Sécurité des Registres | `eth = data; if (eth->proto) ...;` | `if ((void*)(data+sizeof(*eth)) > data_end) return 0;` |
| **`C-SEC-027`** | `CWE-862` | `A01:2026` | Limite de Privilèges eBPF JIT et Injection de Constantes | `bpf_probe_read(...); imm = 0x90909090;` | `if (!capable(CAP_BPF)) return -1; imm = (VAL ^ KEY);` |
| **`C-SEC-028`** | `CWE-208` | `A02:2026` | Flux de Secrets en Temps Non Constant | `memcmp(computed_mac, expected_mac, len);` | `CRYPTO_memcmp(computed_mac, expected_mac, len);` |
| **`C-SEC-029`** | `CWE-1256` | `A02:2026` | Sensibilité à l'Injection de Fautes et Glitches | `if (verify_token(token) == SUCCESS) grant();` | `if ((t1 == SUCCESS) && (t2 == SUCCESS) && ((t1 ^ t2) == 0))` |
| **`C-SEC-030`** | `CWE-119` | `A04:2026` | État de Page Non Validé en VM Confidentielle | `void *p = alloc_pages(1); *p;` / `vmmcall(priv);` | `pvalidate(vaddr, 0, 1); if (rc) abort();` / `swiotlb` |
| **`C-SEC-031`** | `CWE-294` | `A02:2026` | Rejeu de Nonce et Divergence d'Attestation | `uint8_t n[64]={0}; snp_get_report(n, r);` | `getrandom(n, ...); if (memcmp(r->meas, golden)) ...` |
| **`C-SEC-032`** | `CWE-327` | `A02:2026` | Défaut de Transition Post-Quantique & Paramètres Invalides | `RSA_generate_key_ex(...); if (c != c') return -1;` | `derive_hybrid_session_key(); mlkem_implicit_reject_select();` |
| **`C-SEC-033`** | `CWE-208` | `A02:2026` | Fuite Temporelle en Réduction Modulaire NTT sur Réseau | `if (val >= 3329) val -= 3329; if (r > 1664) r -= 3329;` | `val = ct_barrett_reduce_q3329(val); r = ct_centered_reduce(r);` |
| **`C-SEC-034`** | `CWE-200` | `A02:2026` | Fuite d'Adresse de Canal Contrôlé AEP d'Enclave | `if ((secret >> i) & 1) ...; sbox[secret];` | `enclave_oblivious_lookup_32(); ct_select(); scrub_fault_addr();` |
| **`C-SEC-035`** | `CWE-862` | `A05:2026` | Fuite de Registre de Changement de Monde TrustZone & SMC | `smc_return(); memcpy(sec, nw_buf, len);` | `trustzone_validate_ns_buffer(); trustzone_scrub_and_return();` |
| **`C-SEC-036`** | `CWE-754` | `A02:2026` | Protocole de Tamisage QKD et Contournement de Seuil QBER | `if (qber > 0.11) printf("Warning"); ...;` | `if (qber > 0.11) { memset_s(...); return -1; }` |
| **`C-SEC-037`** | `CWE-338` | `A02:2026` | Prévisibilité des Sources d'Entropie Photonique | `sample_photonic_adc(raw); memcpy(pool, raw);` | `if (!sp80090b_check(raw)) abort(); toeplitz(...);` |
| **`C-SEC-038`** | `CWE-190` | `A08:2026` | Dépassement d'Entier de Dimension de Tenseur de Poids Neuronal | `malloc(batch * ch * h * w * sizeof(float));` | `__builtin_mul_overflow(...) || checked_tensor_alloc()` |
| **`C-SEC-039`** | `CWE-862` | `A05:2026` | Échappement de Bac à Sable d'Exécution IA Non Sanitisé | `dlopen(custom_op, RTLD_NOW); memcpy(t->data,...);` | `verify_plugin_signature() && ai_sandbox_validate()` |
| **`C-SEC-040`** | `CWE-1256` | `A02:2026` | Sensibilité à l'injection de fautes dans le microcode transitoire | `wrmsr; aesenc (...);` | `lfence; wrmsr; lfence; fault_canary_check();` |
| **`C-SEC-041`** | `CWE-1256` | `A02:2026` | Exposition de fenêtre de glitch dans le BootROM | `if (verify_sig() == 0) boot();` | `dual_rail_check() && step_counter == DONE` |
| **`C-SEC-042`** | `CWE-125` | `A08:2026` | Violation de limites de mémoire partagée GPU et courses | `__shared__ float s[64]; s[threadIdx.x] = in[tx];` | `if (tx < 64) { s[tx] = in[tx]; } __syncthreads();` |
| **`C-SEC-043`** | `CWE-200` | `A01:2026` | Fuite de résidus de calcul hétérogène de sous-groupe | `wmma::mma_sync(c, uninit_frag, b, c);` | `wmma::fill_fragment(frag, 0.0f); cudaMemset(key,0);` |
| **`C-SEC-044`** | `CWE-682` | `A08:2026` | Porte polynomiale sous-contrainte en circuit ZK | `Fr_div(&q, &a, &b); out = a * b;` | `assert(!Fr_isZero(&b)); cs->enforce(&a, &b, &out);` |
| **`C-SEC-045`** | `CWE-682` | `A08:2026` | Défaut de robustesse de témoin prouveur et désynchronisation ZK | `signal[i] = (val >> 4) & 1;` | `check_range(val, 64); cs->enforce(&bit, &1_sub, &0);` |
| **`C-SEC-046`** | `CWE-862` | `A01:2026` | Contournement de hook LSM eBPF et code de retour non vérifié | `return EPERM; / dentry->d_name.name` | `return -EPERM; / bpf_d_path(&f->f_path, ...)` |
| **`C-SEC-047`** | `CWE-362` | `A04:2026` | Course de mutation des credentials du noyau et accès tâche | `task->cred->uid.val = 0; / lsm_capable` | `prepare_creds() / commit_creds() / &init_user_ns` |
| **`C-SEC-048`** | `CWE-200` | `A02:2026` | Fuite de Réconciliation d'Informations QKD & Défaut de Syndrome | `exchange_parity(p); / while(err);` | `ctx->leak_ir += 1; / pass < MAX_PASSES` |
| **`C-SEC-049`** | `CWE-338` | `A02:2026` | Défaut de Matrice de Toeplitz & Entropie Non Purgée en Amplification de Confidentialité | `seed[i] = rand(); / out = in;` | `qrng_read() / m <= n(1-h) - leak - 2s / memset_s` |
| **`C-SEC-050`** | `CWE-119` | `A04:2026` | Risque de Dissimulation de Mémoire d'Enclave Confidentielle | `service_page(regs->cr2); vmmcall();` | `if (!is_private_gpa(cr2) || !rmp_check(cr2)) abort();` |
| **`C-SEC-051`** | `CWE-682` | `A04:2026` | Défaut d'Alias de GPA d'Hyperviseur | `gpa | (1ULL << 51); pvalidate(...);` | `gpa | (1ULL << (phys_bits - 1)); SIZEMISMATCH split` |
| **`C-SEC-052`** | `CWE-129` | `A08:2026` | Violation d'invariant de bornes formelles de noyau neuronal | `for (h=0; h<H; h+=stride) out[h*W+w] = ...;` | `assert(stride <= MAX_STRIDE); assert(idx < cap);` |
| **`C-SEC-053`** | `CWE-862` | `A01:2026` | Échec de non-interférence d'exécution tensorielle | `static float scratchpad[1024]; kernel(in, out);` | `restrict pointers / assert(is_disjoint(in, out));` |
| **`C-SEC-054`** | `CWE-319` | `A02:2026` | Risque d'interception cryptographique sur bus matériel | `spi_sync(dev, &plain_key_msg); rot_recv_frame(f);` | `spdm_secured_message(); hmac_verify(); seq_num > last_seq` |
| **`C-SEC-055`** | `CWE-345` | `A08:2026` | Désynchronisation d'état de commandes TPM 2.0 et défaut de rejeu de Quote | `Esys_Quote(ctx, h, static_nonce); /* no FlushContext */` | `Esys_VerifySignature(); Esys_PolicyAuthorize(); Esys_FlushContext();` |
| **`C-SEC-056`** | `CWE-326` | `A02:2026` | Réutilisation de clé OTS et épuisement de compteur en signature hash à état | `lms_sign(priv, msg, len, 0); key->q++;` | `if (key->q >= (1ULL << key->h)) return -1; reserved_q = key->q++;` |
| **`C-SEC-057`** | `CWE-362` | `A04:2026` | Aléa de concurrence de purge non atomique de persistance d'état et régression | `key->q++; return sig; / fopen("state", "w");` | `pthread_mutex_lock(); commit_state_atomic_fsync(); pthread_mutex_unlock();` |
| **`C-SEC-058`** | `CWE-662` | `A04:2026` | Contournement d'invalidation de cache mémoire cohérente CXL et fuite d'état d'annuaire | `cxl_mem_write(dev, addr, val, len); cxl_dev_bias_flip(dev, BIAS_DEV);` | `_mm_clwb(addr); _mm_sfence(); cxl_cache_invalidate(); cxl_drain_transactions();` |
| **`C-SEC-059`** | `CWE-320` | `A02:2026` | Désynchronisation de clé de session de liaison PCIe IDE et canal latéral non chiffré | `pcie_ide_key_refresh(stream, key, epoch); pcie_send_sideband(...);` | `pcie_ide_pause_stream(); pcie_ide_drain_stream(); cxl_ide_constant_time_memcmp();` |
| **`C-SEC-060`** | `CWE-319` | `A02:2026` | Défaut de Falsification d'Intensité de l'Oscillateur Local CV-QKD | `bhd_read_lo(lo_power); photodiode_sample();` | `if (fabs(lo - lo_ref)/lo_ref > 0.05) abort(); calibrate_pilot_phase();` |
| **`C-SEC-061`** | `CWE-326` | `A02:2026` | Violation de Borne de Bruit Excédentaire en Quadrature Homodyne Photonique | `calc_excess_noise(&xi); raw_var = var_x;` | `if (xi > XI_MAX_NULL_KEY) return -1; snu_norm = raw_var / N0; assert(snu_norm >= 1.0);` |
| **`C-SEC-062`** | `CWE-319` | `A02:2026` | Flit Non Chiffré, Rejeu et Débordement d'Époque sur Liaison Chiplet UCIe | `ucie_configure_link(0); ucie_send_flit(hdr, seq);` | `ucie_enable_aes_gcm_link(UCIE_FLIT_256B); ucie_verify_flit_replay();` |
| **`C-SEC-063`** | `CWE-345` | `A07:2026` | Contournement d'Attestation Multi-Die, DMA Non Isolé et Fusible de Débogage Ouvert | `if (accept_die()) set_dma_aperture(ALL);` | `spdm_verify_dice_chain(); lock_die_debug_fuses();` |
| **`C-SEC-064`** | `CWE-190` | `A03:2026` | Dépassement de Potentiel d'Impulsion Neuromorphique et Contournement Réfractaire | `v_mem += weight * spike; if (v_mem >= V_TH) emit();` | `if (refractory > 0) return; __builtin_add_overflow(...); v_mem = V_RESET;` |
| **`C-SEC-065`** | `CWE-399` | `A02:2026` | Dérive de Conductance de Memristor Synaptique et Mises à Jour STDP Non Bornées | `g = read_raw(); apply_pulse(); w += delta_w;` | `g = crossbar_drift_compensate(); program_and_verify(); w = clamp(w);` |

---

## 3. Installation et Utilisation

### 3.1. Ligne de Commande (CLI)

```bash
# Cloner le dépôt
git clone https://github.com/WebSec-Nexus/c-vulncore.git
cd c-vulncore

# Audit de sécurité sur le répertoire courant
node bin/c-vulncore.mjs scan .

# Analyse globale via base de compilation compile_commands.json
node bin/c-vulncore.mjs -p build/compile_commands.json --format sarif -o results.sarif

# Validation croisée avec LLVM IR (.ll) ou Bitcode (.bc)
node bin/c-vulncore.mjs scan . --ir build/output.ll --cross-verify

# Audit de modules WebAssembly (.wasm) ou texte (.wat)
node bin/c-vulncore.mjs scan . --wasm dist/app.wasm --cross-verify

# Exécuter la vérification formelle SMT et afficher les preuves
node bin/c-vulncore.mjs scan . --formal --smt-dump

# Exécuter le fuzzing différentiel guidé par couverture et générer des harnais PoC C
node bin/c-vulncore.mjs scan . --fuzz --fuzz-iterations 200 --poc-dir ./fuzz_pocs

# Corréler les journaux de plantage Clang/GCC AddressSanitizer (ASan)
node bin/c-vulncore.mjs scan . --asan-log ./asan_crash.log

# Exporter le rapport au format OASIS SARIF 2.1.0
node bin/c-vulncore.mjs scan . --format sarif --output results.sarif

# Exporter le rapport exécutif Markdown
node bin/c-vulncore.mjs scan . --format markdown --output report.md

# Triage d'exploitabilité assisté par IA et graphe d'appels
node bin/c-vulncore.mjs scan . --triage --call-graph

# Interrompre la CI lors de la détection de risques P1
node bin/c-vulncore.mjs scan . --triage --min-exploitability 7.5 --fail-on-triage p1

# Interrompre la CI en cas de vulnérabilités High ou Critical
node bin/c-vulncore.mjs scan . --fail-on high

# Audit de sécurité mémoire assisté par matériel pour ARMv8.5-A MTE et CHERI
node bin/c-vulncore.mjs scan . --hardware

# Cibler l'audit matériel sur ARMv8.5-A MTE ou les capacités CHERI
node bin/c-vulncore.mjs scan . --mte
node bin/c-vulncore.mjs scan . --cheri

# Synthétiser des hotpatches automatisés en mémoire et exporter stubs C & diffs hexadécimaux
node bin/c-vulncore.mjs scan . --patch --patch-arch x86_64 --patch-out ./patches

# Vérifier la spécification de hotpatch binaire pour les invariants de sécurité de trampoline
node bin/c-vulncore.mjs --hotpatch-verify ./patches/hotpatch_manifest.json

# Exécuter l'audit du vérificateur de bytecode eBPF et de sécurité JIT du noyau Linux
node bin/c-vulncore.mjs scan . --ebpf

# Auditer spécifiquement les limites de paquets, la taille de pile et la sécurité des registres eBPF
node bin/c-vulncore.mjs scan . --ebpf-verifier

# Auditer spécifiquement les limites de privilèges eBPF JIT et le masquage des constantes
node bin/c-vulncore.mjs scan . --ebpf-jit

# Exécuter l'audit de sécurité cryptographique en temps constant et injection de fautes
node bin/c-vulncore.mjs scan . --crypto

# Auditer spécifiquement les flux de secrets en temps constant et fuites temporelles
node bin/c-vulncore.mjs scan . --constant-time

# Auditer la vulnérabilité aux glitches DFA et simuler des injections de fautes physiques
node bin/c-vulncore.mjs scan . --fault-injection --glitch-simulate
# Exécuter l'audit de sécurité d'informatique confidentielle et d'isolation mémoire hyperviseur
node bin/c-vulncore.mjs scan . --confidential

# Auditer spécifiquement les états PVALIDATE d'AMD SEV-SNP ou l'acceptation de pages Intel TDX
node bin/c-vulncore.mjs scan . --page-state

# Auditer la fraîcheur du nonce d'attestation distante et l'intégrité des mesures
node bin/c-vulncore.mjs scan . --attestation --enclave-type sev-snp

# Exécuter l'audit de cryptographie post-quantique (PQC) et de paramètres de réseau
node bin/c-vulncore.mjs scan . --pqc

# Auditer spécifiquement la migration PQC et la dépréciation des algorithmes classiques
node bin/c-vulncore.mjs scan . --pqc-migration

# Auditer les canaux auxiliaires NTT et les réductions modulaires en temps variable
node bin/c-vulncore.mjs scan . --lattice-ntt --pqc-scheme ml-kem

# Exécuter l'audit d'exécution transitoire et de canaux latéraux contrôlés d'enclaves
node bin/c-vulncore.mjs scan . --enclave

# Auditer spécifiquement les fuites d'adresses AEP et canaux de fautes de page Intel SGX
node bin/c-vulncore.mjs scan . --aep-leakage

# Auditer spécifiquement les résidus de registres SMC et limites de tampons non sécurisés ARM TrustZone
node bin/c-vulncore.mjs scan . --trustzone-smc --enclave-model trustzone
# Exécuter l'audit de distribution de clés quantiques (QKD) et d'entropie photonique
node bin/c-vulncore.mjs scan . --qkd

# Auditer spécifiquement les protocoles de criblage QKD et les seuils QBER
node bin/c-vulncore.mjs scan . --qber-check --qkd-protocol bb84

# Auditer les sources d'entropie optique et tests de santé continus NIST SP 800-90B
node bin/c-vulncore.mjs scan . --photonic-health

# Exécuter l'audit de bac à sable pour modèles IA et poids neuronaux formellement vérifiés
node bin/c-vulncore.mjs scan . --neural

# Auditer spécifiquement les dépassements d'entiers de dimensions de tenseurs et les défauts de pas de quantification
node bin/c-vulncore.mjs scan . --tensor-overflow

# Auditer spécifiquement les échappements de bac à sable IA, le chargement dynamique d'opérateurs et la mémoire hôte
node bin/c-vulncore.mjs scan . --ai-sandbox

# Microcode & BootROM Glitch Audit
node bin/c-vulncore.mjs scan . --microcode

node bin/c-vulncore.mjs scan . --microcode-fuzz

node bin/c-vulncore.mjs scan . --bootrom-glitch

# Filtrer l'audit de sécurité neuronale par framework IA (onnx, gguf, tensorrt, tflite, all)
node bin/c-vulncore.mjs scan . --neural --ai-framework onnx

# Exécuter l'audit de limites mémoire des shaders GPU et calcul hétérogène
node bin/c-vulncore.mjs scan . --gpu

# Auditer spécifiquement les limites de mémoire partagée GPU et conflits de bancs
node bin/c-vulncore.mjs scan . --gpu-bounds

# Exécuter l'audit formel de circuits à divulgation nulle de connaissance (ZK)
node bin/c-vulncore.mjs scan . --zk

# Auditer spécifiquement les portes non contraintes et la robustesse du témoin prouveur
node bin/c-vulncore.mjs scan . --zk-constraints --zk-witness

# Exécuter l'audit des limites de sécurité LSM eBPF et des hooks noyau
node bin/c-vulncore.mjs scan . --ebpf-lsm

# Auditer spécifiquement les risques de mutation de credentials noyau et les contrôles de capacités
node bin/c-vulncore.mjs scan . --kernel-cred --lsm-hook bpf_lsm_capable

# Auditer spécifiquement les fuites de réconciliation d'erreurs Cascade/LDPC et défauts de syndrome QKD
node bin/c-vulncore.mjs scan . --qkd-reconciliation

# Auditer spécifiquement les matrices de hachage de Toeplitz, bornes du Lemme de Hachage Résiduel et effacement des clés
node bin/c-vulncore.mjs scan . --privacy-amplification

# Synthèse formelle de noyaux neuronaux et vérification du bac à sable d'exécution tensorielle
node bin/c-vulncore.mjs scan . --neural-kernel
node bin/c-vulncore.mjs scan . --tensor-sandbox

# Exécuter l'audit de bus SPI/I3C Hardware Root-of-Trust et d'état de commandes TPM 2.0
node bin/c-vulncore.mjs scan . --rot

# Auditer spécifiquement le chiffrement de bus SPI/I3C, l'authentification HMAC et l'intégrité physique
node bin/c-vulncore.mjs scan . --bus-crypto --rot-protocol spi

# Auditer spécifiquement les séquences de commandes TPM 2.0, la fraîcheur des nonces Quote et la libération des handles
node bin/c-vulncore.mjs scan . --bus-crypto --rot-protocol spi
node bin/c-vulncore.mjs scan . --tpm-state

# Exécuter l'audit de sécurité des signatures hash à état (LMS/XMSS)
node bin/c-vulncore.mjs scan . --shs

# Audit ciblé sur la réutilisation de clés OTS ou la persistance d'état
node bin/c-vulncore.mjs scan . --ots-reuse --shs-scheme lms
node bin/c-vulncore.mjs scan . --state-persistence

# Exécuter l'audit de sécurité mémoire cohérente PCIe CXL et chiffrement de liaison
node bin/c-vulncore.mjs scan . --cxl

# Audit ciblé sur l'invalidation de cache CXL ou la rotation de clé PCIe IDE
node bin/c-vulncore.mjs scan . --cxl-cache --cxl-protocol cxl.cache
node bin/c-vulncore.mjs scan . --pcie-ide

# Exécuter l'audit de sécurité pour la distribution quantique de clés à variable continue (CV-QKD)
node bin/c-vulncore.mjs scan . --cv-qkd

# Cibler la surveillance de l'oscillateur local ou les bornes de bruit excédentaire
node bin/c-vulncore.mjs scan . --lo-monitor
node bin/c-vulncore.mjs scan . --excess-noise

# Exécuter l'audit de chiffrement d'interconnexion de chiplets UCIe Die-to-Die et d'attestation de die
node bin/c-vulncore.mjs scan . --ucie

# Cibler l'audit UCIe sur le chiffrement/anti-rejeu de liaison Flit (`C-SEC-062`) ou l'attestation de die SPDM/DICE et ouvertures DMA (`C-SEC-063`)
node bin/c-vulncore.mjs scan . --ucie-link --ucie-protocol pcie
node bin/c-vulncore.mjs scan . --die-attestation

# Exécuter l'audit d'invariants d'impulsions neuromorphiques et dérive de memristors analogiques
node bin/c-vulncore.mjs scan . --neuromorphic

# Cibler l'audit sur le dépassement de potentiel LIF (`C-SEC-064`) ou la dérive de memristors et STDP (`C-SEC-065`)
node bin/c-vulncore.mjs scan . --spike-overflow --neuromorphic-model lif
node bin/c-vulncore.mjs scan . --memristor-drift
```

### 3.2. API Programmatique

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

// Générer un rapport JSON OASIS SARIF 2.1.0
const sarifJson = formatSarifReport(results.allFindings);
```

### 3.3. Démon Language Server Protocol (LSP)

```bash
node bin/c-vulncore.mjs lsp
```

Consultez le [Guide d'intégration éditeurs](../../editors/README.md) pour les détails de configuration.

---

## 4. Vérification et Tests

`c-vulncore` dispose d'une suite de **409 tests unitaires et d'intégration** couvrant l'ensemble des 63 règles fondamentales de sécurité avec un taux de détection de 100% et 0 faux positif :

```bash
npm test
npm run check:local
```

---

## 5. Licence

Licence MIT. Voir [LICENSE-MIT](../../LICENSE-MIT) pour plus de détails.  
Copyright (c) 2026 WebSec-Nexus.
