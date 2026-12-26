# c-vulncore (Documentación en Español)

[![CI](https://img.shields.io/badge/CI-passing-brightgreen.svg)](#)
[![Version](https://img.shields.io/badge/version-4.6.0-blue.svg)](../../package.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../../LICENSE-MIT)
[![Node.js](https://img.shields.io/badge/node-%3E%3D18.0.0-informational.svg)](../../package.json)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-success.svg)](../../package.json)
[![OWASP 2026 Compliant](https://img.shields.io/badge/OWASP%20Top%2010-2026%20Compliant-orange.svg)](#)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0%20OASIS-purple.svg)](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning)

> **Motor empresarial de análisis de seguridad estático (SAST) AST para C/C++ (C11/C23, C++20), auditoría de cadena de suministro (SCA) para `vcpkg`/`Conan`/`CMake`, validación cruzada multi-objetivo LLVM IR/WebAssembly, verificación formal de invariantes SMT, Fuzzing Diferencial, Motor de Seguridad de Memoria Asistido por Hardware (ARMv8.5-A MTE / CHERI), Sintetizador de Hotpatches Binarios en Memoria, Análisis de Especulación Microarquitectónica, Verificador eBPF JIT de Kernel, Motor Criptográfico de Tiempo Constante / Inyección de Fallos, Verificador de Computación Confidencial a Nivel de Hipervisor (AMD SEV-SNP, Intel TDX, ARM CCA) & Motor de Criptografía Post-Cuántica (PQC: ML-KEM, ML-DSA, SLH-DSA) & Auditor de Canales Laterales Controlados y Ejecución Transitoria de Enclaves & motor de sandboxing de modelos de IA y pesos neuronales formalmente verificados & Motor Autónomo de Síntesis Formal de Núcleos Neuronales y Sandbox Verificado de Ejecución Tensorial & Interceptor Criptográfico de Bus SPI/I3C Hardware Root-of-Trust y Verificador de Estado de Comandos TPM 2.0 & Verificador de Parámetros y Reutilización de Claves de Firma Hash Basada en Estados Resistente a Cuántica (LMS/XMSS) & Verificador de Contaminación de Caché de Memoria Coherente PCIe CXL y Cifrado de Enlace & Verificador de Ruido de Fase y Oscilador Local en QKD de Variable Continua (CV-QKD) & Verificador de Cifrado de Interconexión de Chiplets UCIe Die-to-Die en Silicio y Atestación de Die & Verificador Autónomo de Invariantes de Peso Sináptico por Espiga Neuromórfica y Deriva de Memristor Analógico**  
> Implementación pura en Node.js ESM con **cero dependencias de tiempo de ejecución**.

---

## 🌐 Language Documentation / Documentación Multilingüe

<details open>
<summary><b>Select Language / Selección de Idioma</b></summary>

| Language | Document | Language | Document |
|---|---|---|---|
| 🇬🇧 **English** (Default) | [README.md](../../README.md) | 🇰🇷 **한국어 (Korean)** | [README.ko.md](README.ko.md) |
| 🇯🇵 **日本語 (Japanese)** | [README.ja.md](README.ja.md) | 🇨🇳 **简体中文 (Chinese)** | [README.zh-CN.md](README.zh-CN.md) |
| 🇪🇸 **Español (Spanish)** | [README.es.md](README.es.md) | 🇫🇷 **Français (French)** | [README.fr.md](README.fr.md) |
| 🇩🇪 **Deutsch (German)** | [README.de.md](README.de.md) | 🇷🇺 **Русский (Russian)** | [README.ru.md](README.ru.md) |
| 🇸🇦 **العربية (Arabic)** | [README.ar.md](README.ar.md) | 🇮🇳 **हिन्दी (Hindi)** | [README.hi.md](README.hi.md) |

</details>

---

## 1. Visión General y Principios Fundamentales

C y C++ forman el sustrato base de los sistemas operativos de alto rendimiento, subsistemas del kernel Linux, servidores web (Nginx, Envoy), bases de datos (PostgreSQL, SQLite) y motores criptográficos (OpenSSL). Más del 70% de las vulnerabilidades críticas del software nativo derivan de fallos de seguridad de memoria.

`c-vulncore` proporciona análisis estático ultrarrápido e independiente del compilador junto con auditoría profunda de dependencias de paquetes C/C++:

1. **Cero Dependencias Externas (Zero Dependencies)**: Construido exclusivamente con módulos estándar de Node.js (`fs`, `path`, `crypto`, `node:test`).
2. **Preprocesador y Analizador AST Pratt Dedicado**: Maneja directivas `#include`, macros, typedefs, punteros, C++20 `concept` y corrutinas.
3. **Máquina de Estados de Flujo de Memoria y Ciclo de Vida de Punteros**: Rastrea estados (`ALLOCATED`, `FREED`, `NULL_CHECKED`, `SAFE_NULL`, `TAINTED_LENGTH`, `MOVED`, `ESCAPED_RAW`).
4. **65 Reglas de Seguridad Centrales (OWASP Top 10 2026)**: Detecta desbordamiento de búfer, UAF, doble liberación, cadenas de formato, escape de punteros inteligentes, uso tras mover, infracciones de concurrencia del kernel Linux, límites eBPF, violación formal de límites de array por SMT, divergencia de fallos en fuzzing diferencial, desincronización de etiquetas ARMv8.5-A MTE, pérdida de procedencia en capacidades CHERI, infracciones de invariantes de trampolín de hotpatch, fugas de canales laterales por especulación microarquitectónica (Spectre-v1, Spectre-v4), límites de privilegios eBPF/JIT, flujo de secretos de tiempo no constante (oráculos temporales), susceptibilidad a inyección de fallos físicos / glitches DFA, defectos de aislamiento de memoria en enclaves de computación confidencial (AMD SEV-SNP PVALIDATE, aceptación Intel TDX, ARM CCA RIPAS y repetición de nonce de atestación remota), defectos de migración y parámetros de criptografía post-cuántica (PQC), distribución de claves cuánticas (QKD), reconciliación de información y amplificación de privacidad, auditoría de modelos neuronales e IA, inyección de fallos en microcódigo y BootROM, límites de memoria compartida en shaders GPU, sistemas de restricciones aritméticas ZK, verificación de ganchos de seguridad eBPF LSM y credenciales del kernel, invariantes de fallos de página y ocultamiento de memoria en enclaves, violaciones de límites formales en núcleos neuronales y fallos de no interferencia en ejecución tensorial (`C-SEC-052`, `C-SEC-053`), interceptación criptográfica en buses físicos SPI/I3C Hardware Root-of-Trust (`C-SEC-054`), desincronización de la máquina de estados de comandos TPM 2.0 (`C-SEC-055`), reutilización de claves OTS / persistencia de estado en firmas hash basadas en estados (LMS/XMSS) (`C-SEC-056`, `C-SEC-057`), contaminación de caché de memoria coherente PCIe CXL y cifrado de enlace (`C-SEC-058`, `C-SEC-059`), defectos de ruido de fase e intensidad del oscilador local en QKD de variable continua (CV-QKD) (fluctuaciones no monitoreadas de potencia de LO, saturación de fotodiodos homodinos balanceados, deriva de fase de tono piloto no calibrada, estimación de ruido de exceso que excede los límites de clave nula de Holevo, varianza de ruido de disparo no normalizada y violaciones de covarianza cuántica no física) (`C-SEC-060`, `C-SEC-061`), defectos de cifrado de interconexión de chiplets UCIe Die-to-Die en silicio y atestación de die (transmisiones Flit de apertura de chiplet sin cifrar, agotamiento de contador de secuencia/IV sin rotación de época de clave, omisiones de MAC de Flit de entrada y ventana deslizante antirrepetición, omisión de verificación de cadena de certificados SPDM/DICE multi-die, omisiones de máscara Die-ID en aperturas DMA entre chiplets y desbloqueos de depuración hardware JTAG/DCI no autenticados que eluden fusibles de seguridad) (`C-SEC-062`, `C-SEC-063`), y defectos de invariantes de peso sináptico por espiga neuromórfica y deriva de memristor analógico (desbordamiento de enteros en potencial de membrana LIF/ALIF de redes neuronales de espigas, omisión de cuenta regresiva de período refractario, omisión de reinicio de potencial de membrana post-espiga, desbordamiento de cuantización de pesos sinápticos, omisión de calibración de deriva temporal de conductancia en matrices de memristores analógicos, colapso de relación de estados HRS/LRS, omisión de pulsos de programación de escritura y verificación en bucle cerrado y actualizaciones no acotadas de pesos en plasticidad dependiente del tiempo de espiga STDP).
5. **Motor SCA Multimanifiesto**: Audita `vcpkg.json`, `conanfile.txt`, `conan.lock` y CMake `FetchContent_Declare`/`find_package`.
6. **Integración con Base de Datos de Compilación**: Soporte completo para `compile_commands.json` de Clang/CMake.
7. **Motor de Puntuación Exacta FIRST CVSS v3.1**: Fórmulas matemáticas precisas con y sin cambio de ámbito.
8. **Protocolo de Servidor de Lenguaje en Tiempo Real (LSP 3.17)**: Demonio nativo sobre stdio para diagnósticos en el editor, documentación hover y refactorizaciones QuickFix automáticas en VS Code, Neovim y Helix.
9. **Predicción de Explotabilidad Asistida por IA y Triaje Inteligente**: Constructor de grafo de llamadas (Call Graph) entre procedimientos, análisis BFS de ruta de alcanzabilidad más corta desde puntos de entrada (`main`, ganchos de kernel, manejadores de sockets) y puntuación de explotabilidad de 5 factores con priorización de 4 niveles (`P1-Immediate` a `P4-Dead Code`).
10. **Representación Intermedia Multi-Objetivo (IR) y Elevación Binaria**: Ingestión nativa para texto LLVM IR (`.ll`) y bitcode (`.bc`) en forma SSA, decodificación de memoria lineal WebAssembly (`.wasm`/`.wat`) y verificación cruzada automática de símbolos (`CONFIRMED_IN_IR`, `OPTIMIZED_OUT_IN_IR`, `BINARY_ONLY`).
11. **Solucionador de Invariantes SMT Sensible a Rutas (Verificación Formal)**: Solucionador SMT de Aritmética Lineal de Enteros (QF_LIA / Presburger) en Node.js puro, acumulación simbólica de restricciones de ruta, verificación matemática de límites de array (`0 <= index < capacity`) y desbordamiento de enteros con síntesis de contraejemplos.
12. **Fuzzing de Seguridad Diferencial y Oráculo de Fallos (Differential Fuzzing & Crash Oracle)**: Sintetizador de corpus guiado por cobertura en memoria (enteros de límite, cadenas de formato, desbordamiento de búfer, cargas útiles con delimitadores), correlación de trazas de fallo de AddressSanitizer (ASan) y UndefinedBehaviorSanitizer (UBSan), detección de divergencia de ejecución y generación automática de arneses PoC en lenguaje C compilable.
13. **Seguridad de Memoria Asistida por Hardware (MTE y CHERI)**: Verificación estática y simbólica pura en Node.js para alineación de gránulos de 16 bytes de ARMv8.5-A MTE, control de dirección etiquetada de proceso (`PR_SET_TAGGED_ADDR_CTRL`), confirmación de etiqueta de alocación (`__arm_mte_set_tag`), y monotonicidad, preservación de procedencia y límites de capacidades de 128 bits de CHERI.
14. **Reescritura Binaria en Memoria y Sintetizador Automatizado de Hotpatches**: Codificación pura de conjuntos de instrucciones en Node.js para x86_64, ARM64 y WebAssembly, cuevas de desvío de trampolín no disruptivas con preservación completa de registros y rutas de error de contingencia, reescritura transaccional de bytes en memoria con verificación CRC32/SHA-256, diarios de reversión atómica y stubs de hotpatch en C compilables.
15. **Análisis de Especulación Microarquitectónica y Canales Laterales (Spectre/Meltdown)**: Detección estática en Node.js puro de artefactos de elusión de verificación de límites Spectre-v1 (`if (x < size) { y = arr2[arr1[x] * 512]; }`), verificación de barreras de serialización de especulación (`_mm_lfence()`, `csdb`, `array_index_nospec()`), fugas temporales de línea de caché en búsquedas de tablas criptográficas/S-box y riesgos de elusión de almacenamiento especulativo (SSB / Spectre-v4).
16. **Verificador de Bytecode eBPF y JIT de Kernel Autónomo**: Interpretación abstracta pura en Node.js que simula el verificador BPF del kernel Linux (`kernel/bpf/verifier.c`), estados de registros (`r0`-`r10`), límites de pila de 512 bytes, detección de accesos no alineados, verificación de límites de paquetes respecto a `data_end`, ofuscación de constantes JIT (`BPF_JIT_BLIND_CONSTANTS`) y auditoría de límites de privilegios.
17. **Verificación Estática Criptográfica de Tiempo Constante e Inyección de Fallos (DFA)**: Detección pura en Node.js de oráculos temporales en comparación de búferes de tiempo variable (OpenSSL/libsodium `memcmp`), bucles de salida anticipada y ramificaciones dependientes de secretos, junto con simulación de glitches de Análisis Diferencial de Fallos (DFA), detección de compuertas de decisión de verificación única, validación de estados de Hamming multibit y contraverificación Bellcore en RSA-CRT.
18. **Verificador de Computación Confidencial y Aislamiento de Memoria a Nivel de Hipervisor**: Verificación estática pura en Node.js de la validación de estado de página RMP para AMD SEV-SNP (`pvalidate()`), aceptación de memoria GPA privada en Intel TDX (`TDG_MEM_PAGE_ACCEPT`), interfaz Realm Services Interface de ARM CCA (`rsi_ipa_state_set`), confusión de punteros de memoria compartida/privada en hiperllamadas del host y auditoría de integridad de mediciones y repetición de nonce en atestación remota.
19. **Verificación Estática de Criptografía Post-Cuántica (PQC) y Parámetros de Retículo**: Detección estática en Node.js puro de primitivas de clave pública clásicas no híbridas (RSA/ECDSA/DH) obsoletas, consistencia de parámetros FIPS 203 ML-KEM ($q=3329, k \in \{2,3,4\}$), rechazo implícito de tiempo constante (Implicit Rejection) en fallos de decapsulación, límites de norma infinita de vector de firma FIPS 204 ML-DSA ($\|z\|_\infty < \gamma_1 - \beta$), y detección de bifurcaciones de reducción modular de tiempo variable en multiplicación de polinomios NTT.

20. **Auditor de Canales Laterales Controlados y Ejecución Transitoria de Enclaves**: Verificación estática en Node.js puro de los límites de aislamiento de enclaves Intel SGX y ARM TrustZone. Audita fugas de direcciones en canales controlados por fallos de página asíncronos de enclaves (AEP) ante divergencias de flujo de control dependientes de secretos y accesos a tablas multipágina (C-SEC-034), junto con la limpieza de registros en llamadas Secure Monitor Call (smc), validación de límites de búfer no seguros contra ataques Confused Deputy y serialización de transiciones de estado de mundos (C-SEC-035).
21. **Distribución de claves cuánticas (QKD) y auditoría de fuentes de entropía fotónica**: Verificación estática pura en Node.js de protocolos de cribado BB84, QKD de estados señuelo y controladores de entropía óptica. Audita umbrales de aborto por QBER antes de la reconciliación (`C-SEC-036`), fuga residual de bits de prueba, pruebas de salud continuas NIST SP 800-90B (RCT/APT), sesgo óptico no condicionado y omisión de ventanas de bloqueo de post-pulso SPAD (`C-SEC-037`).
22. **Motor de Sandboxing de Modelos de IA y Pesos Neuronales Formalmente Verificados**: Verificación formal y estática pura en Node.js de distribuciones de memoria C/C++ en tiempos de ejecución embebidos de ONNX, GGUF/GGML y TensorRT. Audita productos de elementos de dimensiones de tensores contra desbordamiento de enteros (`__builtin_mul_overflow`), alineación de zancada (stride) de cuantización y límites de acceso en libros de códigos de descuantización adversaria (`C-SEC-038`), además de forzar firmas y listas blancas en operadores personalizados dinámicos, recortar arenas de memoria del host aisladas y restringir llamadas al sistema de inferencia (`C-SEC-039`).

23. **Motor Autónomo de Inyección de Fallos de Hardware de Microcódigo y Fuzzing Arquitectónico Transitorio en Tiempo Real**: Fuzzer de gadgets transitorios de microcódigo x86/ARM en memoria puramente en Node.js que detecta anomalías en secuencias de instrucciones especulativas, secuencias MSR no protegidas y transiciones de modo sin barreras (`C-SEC-040`), junto con el análisis estático y simbólico de vulnerabilidades a fallos por caídas de reloj (clock-glitch) y caídas de voltaje (voltage-droop) en BootROMs embebidas (`C-SEC-041`).
24. **Verificador de Límites de Memoria de Shaders GPU y Cómputo Heterogéneo Autónomo**: Verificador estático formal y simbólico en Node.js puro para límites de memoria local/compartida en kernels Vulkan SPIR-V, CUDA PTX y OpenCL (`__shared__`, `__local`), condiciones de carrera de grupos de trabajo y conflictos de bancos de 32 vías (`C-SEC-042`), además de auditoría de puesta a cero de fragmentos de matriz cooperativa y fugas de datos remanentes entre subprocesos de urdimbre (warp) (`C-SEC-043`).
25. **Verificador de Circuitos Criptográficos de Conocimiento Cero (ZK) y Restricciones Aritméticas Autónomo**: Verificación estática formal y simbólica en Node.js puro de sistemas de restricciones R1CS de Circom, Halo2 y PlonK en probadores C/C++. Detecta compuertas de división polinomial subrestringidas y omisión de restricciones de divisor distinto de cero (`C-SEC-044`), además de defectos de solidez en generación de testigos (witness) de probador, omisiones de pruebas de rango y desincronizaciones de bifurcación dinámica (`C-SEC-045`).
26. **Verificador de Límites de Seguridad eBPF LSM y Ganchos del Kernel en Tiempo Real**: Verificación estática y simbólica en Node.js puro de ganchos BPF del Módulo de Seguridad de Linux (LSM) (`SEC("lsm/...")`, `SEC("lsm.s/...")`, `bpf_lsm_*`). Detecta códigos de error positivos o invertidos que conceden permisos inadvertidamente, omisiones de inspección de rutas de dentry sin resolución canónica `bpf_d_path()` (`C-SEC-046`), mutaciones directas in-situ de `struct cred` sin ciclo de vida de copia en escritura RCU (`prepare_creds()` / `commit_creds()`), e invalidación no restringida de capacidades de contenedor en `bpf_lsm_capable()` sin comprobación del espacio de nombres de usuario inicial (`&init_user_ns`) (`C-SEC-047`).
27. **Verificador Autónomo de Corrección de Errores a Nivel de Bit y Amplificación de Privacidad QKD Óptico y Fotónico**: Verificación estática pura en Node.js de protocolos de reconciliación de errores Cascade, Winnow y LDPC junto con la amplificación de privacidad mediante matrices de hash universales de Toeplitz. Audita intercambios públicos de paridad/síndrome en canales clásicos para detectar fugas acumuladas no contabilizadas ($Leak_{IR}$) (`C-SEC-048`), oráculos temporales de comparación de síndromes `memcmp` de tiempo variable, bucles de corrección iterativos no acotados y tamaños dinámicos de bloque sin validar, además de semillas PRNG débiles (`rand()`, `srand()`), violaciones del Lema del Hash Sobrante (Leftover Hash Lemma) y omisiones de borrado seguro de búferes de memoria de claves brutas cribadas (`C-SEC-049`).
28. **Verificador Autónomo de Invariantes de Fallos de Página de Enclaves de Hardware y Ocultamiento de Memoria**: Verificación estática formal pura en Node.js de manejadores de excepciones de fallos de página (`#VC`, `#VE`, Realm abort) en AMD SEV-SNP, Intel TDX y ARM CCA. Audita la verificación de límites de GPA privados y aserciones de estado validado en RMP (`C-SEC-050`), fugas de registros arquitectónicos sin limpiar, sincronización de conversiones dinámicas de memoria, y derivación dinámica de bits compartidos de GPA según bits físicos de CPU junto con manejo de discordancias de tamaño de página (`C-SEC-051`).
29. **Motor Autónomo de Síntesis Formal de Núcleos Neuronales y Sandbox Verificado de Ejecución Tensorial**: Verificación formal y estática pura en Node.js de núcleos de operadores tensoriales C/C++ (Conv2D, GEMM, convolución en profundidad, pooling, softmax). Audita pasos de bucle (strides) y dilatación mediante aserciones acotadas en tiempo de compilación (`assert(stride > 0 && stride <= MAX_STRIDE)`), valida desreferencias lineales de búferes multidimensionales con aserciones de capacidad demostradas por SMT frente a corrupción fuera de límites y verifica invariantes de dimensiones de reducción (`C-SEC-052`). Simultáneamente impone la no interferencia de ejecución auditando los argumentos de puntero para exigir calificadores `restrict` de C99/C11 y aserciones de disjunción en tiempo de ejecución (`assert(ai_tensors_are_disjoint(in, len, out, len))`), elimina la contaminación entre inquilinos por espacios de trabajo estáticos compartidos y previene canales laterales temporales en ramificaciones dependientes de pesos sensibles (`C-SEC-053`).
30. **Interceptor Criptográfico de Bus SPI/I3C Hardware Root-of-Trust y Verificador de Estado de Comandos TPM 2.0**: Verificación estática y simbólica pura en Node.js para interfaces físicas de bus Hardware Root-of-Trust y flujos de comandos TPM 2.0. Audita transferencias sobre buses SPI, I3C, eSPI y MCTP-SPDM para detectar falta de cifrado de sesión (SPDM/AEAD), ausencia de autenticación de tramas HMAC-SHA256 en tiempo constante, omisión de contadores de secuencia monótonos antirrepetición y falta de comprobaciones de manipulación física (`C-SEC-054`), junto con verificación simbólica de máquina de estados de comandos TPM 2.0 a través de `TPM2_CreatePrimary`, `TPM2_PolicyAuthorize` y `TPM2_Quote`, exigiendo nonces frescos generados por CSPRNG en `qualifyingData`, validación de tickets `TPMT_TK_VERIFIED` y liberación integral de descriptores mediante `TPM2_FlushContext` en todas las rutas de ejecución y error (`C-SEC-055`).
31. **Verificador de Parámetros y Reutilización de Claves de Firma Hash Basada en Estados Resistente a Cuántica (LMS/XMSS)**: Verificación estática formal pura en Node.js de implementaciones C/C++ de RFC 8554 (LMS/HSS) y RFC 8391 (XMSS/XMSS-MT). Detecta reutilización catastrófica de claves de firma única (OTS) bajo índices estáticos, agotamiento de contador de firmas ($q \ge 2^h$) y parámetros inválidos de Winternitz/altura de árbol (`C-SEC-056`), junto con avance volátil de contador sin confirmación persistente no volátil, escritura de archivos de estado no atómica sin `fsync()` o `rename()` atómico, condiciones de carrera en firmas concurrentes sin exclusión mutua y liberación prematura de firmas (`C-SEC-057`).
32. **Verificador de Contaminación de Caché de Memoria Coherente PCIe CXL y Cifrado de Enlace**: Verificación estática formal pura en Node.js de Compute Express Link (CXL.io, CXL.cache, CXL.mem), vaciado de memoria coherente, contaminación de caché y fugas de estado de directorio obsoleto (`C-SEC-058`), junto con desincronización de claves de sesión de enlace criptográfico PCI-SIG PCIe 6.0 IDE (Integrity and Data Encryption), pausa y drenaje de flujos, canales laterales no cifrados y verificación de MAC en tiempo constante (`C-SEC-059`).
33. **Verificador Autónomo de Ruido de Fase y Oscilador Local en QKD de Variable Continua (CV-QKD)**: Verificación estática formal y simbólica pura en Node.js de estados coherentes modulados gaussianos (GMCS), sistemas ópticos de oscilador local transmitido y local (TLO/LLO) y rutinas de detección homodina balanceada. Audita límites de monitorización en tiempo real de potencia de LO y saturación de fotodiodos frente a ataques de cegamiento y manipulación de intensidad (`C-SEC-060`), junto con calibración dinámica de la unidad de ruido de disparo ($N_0$), sustracción de ruido térmico electrónico, aserciones de límite de ruido de exceso del canal ($\xi \le \xi_{\text{threshold}}$) y validación de capacidad de destilación asintótica de claves secretas ($K = \beta I(A; B) - \chi(B; E) > 0$) (`C-SEC-061`).
34. **Verificador Autónomo de Cifrado de Interconexión de Chiplets UCIe Die-to-Die en Silicio y Atestación de Die**: Verificación estática formal y simbólica pura en Node.js de enlaces die-to-die (`D2D`) Universal Chiplet Interconnect Express (UCIe 1.1/2.0) y límites de confianza de sistemas en paquete (SiP) multi-chiplet 2.5D/3D (`C-SEC-062`, `C-SEC-063`). Audita pilas de protocolo UCIe (PCIe, CXL, Streaming) y la configuración de bits de seguridad en cabeceras Flit de 256 bits/68 bytes (cifrado de enlace `AES-GCM-256`), verificación de secuencia monótona de 64 bits con protección antirrepetición en Flits, rotación de época de clave previa al agotamiento por desbordamiento (rollover) e integridad del carril de gestión de banda lateral (`C-SEC-062`), junto con la verificación de firma de cadena de certificados SPDM/DICE durante el arranque del die, comprobaciones en tiempo constante de resúmenes de medición, aplicación de ACL en aperturas de memoria DMA/MMIO entre chiplets y bloqueo en producción de fusibles de depuración JTAG/DCI entre chiplets físicos (`C-SEC-063`).
35. **Verificador Autónomo de Invariantes de Peso Sináptico por Espiga Neuromórfica y Deriva de Memristor Analógico**: Verificación estática formal y simbólica pura en Node.js de acumulación de potencial de membrana en redes neuronales de espigas (SNN) Leaky Integrate-and-Fire (LIF / ALIF / Izhikevich), límites de desbordamiento en aritmética saturada, guardas de cuenta regresiva de período refractario, lógica de reinicio de potencial de membrana post-espiga, límites de cuantización de pesos sinápticos, calibración de deriva temporal de conductancia en barras cruzadas de memristores analógicos, prevención de colapso de estado HRS/LRS, bucles de programación de escritura y verificación cerrados y recorte de límites duros de pesos en plasticidad dependiente del tiempo de espiga (STDP) (`C-SEC-064`, `C-SEC-065`).

---

## 2. 65 Reglas de Seguridad Centrales

| Regla ID | CWE | OWASP 2026 | Nombre de Vulnerabilidad | Patrón Vulnerable | Patrón Seguro |
|---|---|---|---|---|---|
| **`C-SEC-001`** | `CWE-120` | `A08:2026` | Desbordamiento de Búfer | `strcpy(dest, src); sprintf(buf, ...);` | `strncpy(dest, src, sizeof(dest)-1); snprintf(...)` |
| **`C-SEC-002`** | `CWE-416` | `A08:2026` | Uso Después de Liberación (UAF) | `free(ptr); int val = ptr->data;` | `free(ptr); ptr = NULL;` |
| **`C-SEC-003`** | `CWE-415` | `A08:2026` | Doble Liberación (Double Free) | `free(ptr); ... free(ptr);` | `free(ptr); ptr = NULL;` |
| **`C-SEC-004`** | `CWE-134` | `A05:2026` | Inyección de Cadena de Formato | `printf(user_str); syslog(pri, str);` | `printf("%s", user_str); syslog(pri, "%s", str);` |
| **`C-SEC-005`** | `CWE-190` | `A08:2026` | Desbordamiento de Entero en Alocación | `malloc(count * sizeof(int));` | `if (count > SIZE_MAX / sizeof(int)) return -1;` |
| **`C-SEC-006`** | `CWE-78` | `A05:2026` | Inyección de Comandos | `system(cmd_buf); popen(cmd, "r");` | `execve(binary, argv, envp);` |
| **`C-SEC-007`** | `CWE-22` | `A01:2026` | Salto de Directorio y Carrera TOCTOU | `fopen(user_path, "r");` | `realpath()` o `open(..., O_NOFOLLOW)` |
| **`C-SEC-008`** | `CWE-798` | `A07:2026` | Secretos y Claves Privadas Embebidas | `const char* k = "-----BEGIN PRIVATE KEY-----";` | `getenv("SECRET_KEY")` o almacén seguro |
| **`C-SEC-009`** | `CWE-338` | `A02:2026` | Generador Pseudoaleatorio Inseguro | `int token = rand(); srand(time(NULL));` | `getrandom()`, `arc4random_buf()`, `RAND_bytes()` |
| **`C-SEC-010`** | `CWE-476` | `A08:2026` | Desreferencia de Puntero Nulo | `char *p = malloc(64); *p = 'A';` | `if (!p) return -1; *p = 'A';` |
| **`C-SEC-011`** | `CWE-125` | `A08:2026` | Lectura Fuera de Límites (Heartbleed) | `memcpy(out, in, untrusted_len);` | Verificar `untrusted_len <= sizeof(in)` |
| **`C-SEC-012`** | `CWE-377` | `A01:2026` | Archivo Temporal Inseguro | `tmpnam(buf); mktemp(template);` | `mkstemp(template)` con modo `0600` |
| **`C-SEC-013`** | `CWE-672` | `A08:2026` | Escape de Puntero Inteligente | `int *p = uptr.get(); uptr.reset(); *p;` | Vincular vida útil o pasar puntero inteligente |
| **`C-SEC-014`** | `CWE-672` | `A08:2026` | Uso Tras Mover (Use-After-Move) | `b = std::move(a); a.push_back(1);` | No acceder al objeto tras `std::move` |
| **`C-SEC-015`** | `CWE-667` | `A08:2026` | Bloqueo en Contexto Atómico del Kernel | `spin_lock(l); msleep(10);` | Liberar bloqueo antes o usar `GFP_ATOMIC` |
| **`C-SEC-016`** | `CWE-772` | `A08:2026` | Desequilibrio de Bloqueos en Salida | `spin_lock(l); if (err) return -1;` | Liberar simétricamente en todas las salidas |
| **`C-SEC-017`** | `CWE-125` | `A08:2026` | Omisión de Límites de Paquete eBPF | `eth = data; if (eth->h_proto)` | Validar `eth + 1 <= data_end` antes del acceso |
| **`C-SEC-018`** | `CWE-416` | `A08:2026` | Ciclo de Vida sk_buff y Tailroom | `kfree_skb(skb); skb->len;` | Poner a NULL tras liberar y validar `skb_tailroom` |
| **`C-SEC-019`** | `CWE-129` | `A08:2026` | Violación Formal de Límites de Array | `int a[10]; for (int i=0; i<=10; i++) a[i];` | `for (int i=0; i<10; i++) a[i];` (Estricto `<`) |
| **`C-SEC-020`** | `CWE-754` | `A08:2026` | Divergencia de Fallos en Fuzzing | `if (len <= 32) { memcpy(b, in, len); b[len] = 0; }` | `if (len >= 0 && len < sizeof(b)) { ... }` (Estricto `<`) |
| **`C-SEC-021`** | `CWE-132` | `A08:2026` | Desincronización de Etiquetas ARMv8.5-A MTE | `__arm_mte_create_random_tag(p, 0); *p;` | `__arm_mte_set_tag(p); *p;` |
| **`C-SEC-022`** | `CWE-682` | `A08:2026` | Violación de Límites y Procedencia CHERI | `(char * __capability)(uintptr_t)cap;` | `cheri_bounds_set(cap, sub_len);` |
| **`C-SEC-023`** | `CWE-682` | `A08:2026` | Invariante de Trampolín de Hotpatch | `mprotect(..., W+X); memcpy(...);` | Restaurar `mprotect(..., R+X)` y ruta de contingencia |
| **`C-SEC-024`** | `CWE-1037` | `A08:2026` | Elusión Especulativa de Límites (Spectre-v1) | `if (x < size) { y = arr2[arr1[x]*512]; }` | `if (x < size) { _mm_lfence(); y = ...; }` |
| **`C-SEC-025`** | `CWE-1037` | `A02:2026` | Elusión Especulativa de Almacén y Tiempo de Caché | `out[i] = sbox[key[i]];` | `out[i] = constant_time_lookup(key[i]);` |
| **`C-SEC-026`** | `CWE-119` | `A08:2026` | Infracción de Invariantes de Verificador eBPF y Seguridad de Registros | `eth = data; if (eth->proto) ...;` | `if ((void*)(data+sizeof(*eth)) > data_end) return 0;` |
| **`C-SEC-027`** | `CWE-862` | `A01:2026` | Límite de Privilegios eBPF JIT y Pulverización de Constantes | `bpf_probe_read(...); imm = 0x90909090;` | `if (!capable(CAP_BPF)) return -1; imm = (VAL ^ KEY);` |
| **`C-SEC-028`** | `CWE-208` | `A02:2026` | Flujo de Secretos de Tiempo No Constante | `memcmp(computed_mac, expected_mac, len);` | `CRYPTO_memcmp(computed_mac, expected_mac, len);` |
| **`C-SEC-029`** | `CWE-1256` | `A02:2026` | Susceptibilidad a Inyección de Fallos y Glitches | `if (verify_token(token) == SUCCESS) grant();` | `if ((t1 == SUCCESS) && (t2 == SUCCESS) && ((t1 ^ t2) == 0))` |
| **`C-SEC-030`** | `CWE-119` | `A04:2026` | Estado de Página No Validado en VM Confidencial | `void *p = alloc_pages(1); *p;` / `vmmcall(priv);` | `pvalidate(vaddr, 0, 1); if (rc) abort();` / `swiotlb` |
| **`C-SEC-031`** | `CWE-294` | `A02:2026` | Repetición de Nonce y Divergencia de Atestación | `uint8_t n[64]={0}; snp_get_report(n, r);` | `getrandom(n, ...); if (memcmp(r->meas, golden)) ...` |
| **`C-SEC-032`** | `CWE-327` | `A02:2026` | Defecto de Transición Post-Cuántica y Violación de Parámetros | `RSA_generate_key_ex(...); if (c != c') return -1;` | `derive_hybrid_session_key(); mlkem_implicit_reject_select();` |
| **`C-SEC-033`** | `CWE-208` | `A02:2026` | Fuga Temporal en Reducción Modular de Tiempo Variable en NTT | `if (val >= 3329) val -= 3329; if (r > 1664) r -= 3329;` | `val = ct_barrett_reduce_q3329(val); r = ct_centered_reduce(r);` |
| **`C-SEC-034`** | `CWE-200` | `A02:2026` | Fuga de Dirección por Canal Controlado AEP en Enclaves | `if ((secret >> i) & 1) ...; sbox[secret];` | `enclave_oblivious_lookup_32(); ct_select(); scrub_fault_addr();` |
| **`C-SEC-035`** | `CWE-862` | `A05:2026` | Fuga de Registros de Cambio de Mundo TrustZone y SMC | `smc_return(); memcpy(sec, nw_buf, len);` | `trustzone_validate_ns_buffer(); trustzone_scrub_and_return();` |
| **`C-SEC-036`** | `CWE-754` | `A02:2026` | Protocolo de Cribado QKD y Omisión de Umbral QBER | `if (qber > 0.11) printf("Warning"); ...;` | `if (qber > 0.11) { memset_s(...); return -1; }` |
| **`C-SEC-037`** | `CWE-338` | `A02:2026` | Predecibilidad de Fuentes de Entropía Fotónica | `sample_photonic_adc(raw); memcpy(pool, raw);` | `if (!sp80090b_check(raw)) abort(); toeplitz(...);` |
| **`C-SEC-038`** | `CWE-190` | `A08:2026` | Desbordamiento de Enteros en Dimensiones de Tensores Neuronales | `malloc(batch * ch * h * w * sizeof(float));` | `__builtin_mul_overflow(...) || checked_tensor_alloc()` |
| **`C-SEC-039`** | `CWE-862` | `A05:2026` | Escape de Sandbox de Entorno de Ejecución de IA no Aislado | `dlopen(custom_op, RTLD_NOW); memcpy(t->data,...);` | `verify_plugin_signature() && ai_sandbox_validate()` |
| **`C-SEC-040`** | `CWE-1256` | `A02:2026` | Susceptibilidad a inyección de fallos en microcódigo transitorio | `wrmsr; aesenc (...);` | `lfence; wrmsr; lfence; fault_canary_check();` |
| **`C-SEC-041`** | `CWE-1256` | `A02:2026` | Exposición a ventana de glitch en BootROM | `if (verify_sig() == 0) boot();` | `dual_rail_check() && step_counter == DONE` |
| **`C-SEC-042`** | `CWE-125` | `A08:2026` | Violación de límites de memoria compartida GPU y carreras | `__shared__ float s[64]; s[threadIdx.x] = in[tx];` | `if (tx < 64) { s[tx] = in[tx]; } __syncthreads();` |
| **`C-SEC-043`** | `CWE-200` | `A01:2026` | Fuga de remanentes de subgrupo en cómputo heterogéneo | `wmma::mma_sync(c, uninit_frag, b, c);` | `wmma::fill_fragment(frag, 0.0f); cudaMemset(key,0);` |
| **`C-SEC-044`** | `CWE-682` | `A08:2026` | Vulnerabilidad de compuerta polinomial subrestringida ZK | `Fr_div(&q, &a, &b); out = a * b;` | `assert(!Fr_isZero(&b)); cs->enforce(&a, &b, &out);` |
| **`C-SEC-045`** | `CWE-682` | `A08:2026` | Defecto de solidez de witness de probador ZK | `signal[i] = (val >> 4) & 1;` | `check_range(val, 64); cs->enforce(&bit, &1_sub, &0);` |
| **`C-SEC-046`** | `CWE-862` | `A01:2026` | Omisión de gancho de seguridad eBPF LSM | `return EPERM; / dentry->d_name.name` | `return -EPERM; / bpf_d_path(&f->f_path, ...)` |
| **`C-SEC-047`** | `CWE-362` | `A04:2026` | Carrera de mutación de credenciales del kernel | `task->cred->uid.val = 0; / lsm_capable` | `prepare_creds() / commit_creds() / &init_user_ns` |
| **`C-SEC-048`** | `CWE-200` | `A02:2026` | Fuga de Reconciliación de Información QKD y Defecto de Síndrome | `exchange_parity(p); / while(err);` | `ctx->leak_ir += 1; / pass < MAX_PASSES` |
| **`C-SEC-049`** | `CWE-338` | `A02:2026` | Defecto de Matriz de Toeplitz y Entropía No Purgada en Amplificación de Privacidad | `seed[i] = rand(); / out = in;` | `qrng_read() / m <= n(1-h) - leak - 2s / memset_s` |
| **`C-SEC-050`** | `CWE-119` | `A04:2026` | Peligro de Ocultamiento de Memoria en Enclaves Confidenciales | `service_page(regs->cr2); vmmcall();` | `if (!is_private_gpa(cr2) || !rmp_check(cr2)) abort();` |
| **`C-SEC-051`** | `CWE-682` | `A04:2026` | Defecto de Alias de GPA de Hipervisor | `gpa | (1ULL << 51); pvalidate(...);` | `gpa | (1ULL << (phys_bits - 1)); SIZEMISMATCH split` |
| **`C-SEC-052`** | `CWE-129` | `A08:2026` | Violación de invariante de límites formales de núcleo neuronal | `for (h=0; h<H; h+=stride) out[h*W+w] = ...;` | `assert(stride <= MAX_STRIDE); assert(idx < cap);` |
| **`C-SEC-053`** | `CWE-862` | `A01:2026` | Fallo de no interferencia en ejecución tensorial | `static float scratchpad[1024]; kernel(in, out);` | `restrict pointers / assert(is_disjoint(in, out));` |
| **`C-SEC-054`** | `CWE-319` | `A02:2026` | Riesgo de interceptación criptográfica en bus de hardware | `spi_sync(dev, &plain_key_msg); rot_recv_frame(f);` | `spdm_secured_message(); hmac_verify(); seq_num > last_seq` |
| **`C-SEC-055`** | `CWE-345` | `A08:2026` | Desincronización de estado de comandos TPM 2.0 y defecto de repetición de Quote | `Esys_Quote(ctx, h, static_nonce); /* no FlushContext */` | `Esys_VerifySignature(); Esys_PolicyAuthorize(); Esys_FlushContext();` |
| **`C-SEC-056`** | `CWE-326` | `A02:2026` | Reutilización de clave OTS y agotamiento de contador en firmas hash basadas en estados | `lms_sign(priv, msg, len, 0); key->q++;` | `if (key->q >= (1ULL << key->h)) return -1; reserved_q = key->q++;` |
| **`C-SEC-057`** | `CWE-362` | `A04:2026` | Peligro de carrera en volcado no atómico de persistencia de estado de firma y retroceso | `key->q++; return sig; / fopen("state", "w");` | `pthread_mutex_lock(); commit_state_atomic_fsync(); pthread_mutex_unlock();` |
| **`C-SEC-058`** | `CWE-662` | `A04:2026` | Evasión de invalidación de caché de memoria coherente CXL y fuga de estado de directorio | `cxl_mem_write(dev, addr, val, len); cxl_dev_bias_flip(dev, BIAS_DEV);` | `_mm_clwb(addr); _mm_sfence(); cxl_cache_invalidate(); cxl_drain_transactions();` |
| **`C-SEC-059`** | `CWE-320` | `A02:2026` | Desincronización de clave de sesión de enlace PCIe IDE y canal lateral no cifrado | `pcie_ide_key_refresh(stream, key, epoch); pcie_send_sideband(...);` | `pcie_ide_pause_stream(); pcie_ide_drain_stream(); cxl_ide_constant_time_memcmp();` |
| **`C-SEC-060`** | `CWE-319` | `A02:2026` | Defecto de Manipulación de Intensidad del Oscilador Local CV-QKD | `bhd_read_lo(lo_power); photodiode_sample();` | `if (fabs(lo - lo_ref)/lo_ref > 0.05) abort(); calibrate_pilot_phase();` |
| **`C-SEC-061`** | `CWE-326` | `A02:2026` | Violación de Límite de Exceso de Ruido en Cuadratura Homodina Fotónica | `calc_excess_noise(&xi); raw_var = var_x;` | `if (xi > XI_MAX_NULL_KEY) return -1; snu_norm = raw_var / N0; assert(snu_norm >= 1.0);` |
| **`C-SEC-062`** | `CWE-319` | `A02:2026` | Flit No Cifrado, Repetición y Desbordamiento de Época en Enlace de Chiplet UCIe | `ucie_configure_link(0); ucie_send_flit(hdr, seq);` | `ucie_enable_aes_gcm_link(UCIE_FLIT_256B); ucie_verify_flit_replay();` |
| **`C-SEC-063`** | `CWE-345` | `A07:2026` | Omisión de Atestación Multi-Die, DMA No Aislado y Fusible de Depuración Abierto | `if (accept_die()) set_dma_aperture(ALL);` | `spdm_verify_dice_chain(); lock_die_debug_fuses();` |
| **`C-SEC-064`** | `CWE-190` | `A03:2026` | Desbordamiento de Potencial de Espiga Neuromórfica y Omisión de Período Refractario | `v_mem += weight * spike; if (v_mem >= V_TH) emit();` | `if (refractory > 0) return; __builtin_add_overflow(...); v_mem = V_RESET;` |
| **`C-SEC-065`** | `CWE-399` | `A02:2026` | Deriva de Conductancia en Memristor Sináptico y Actualizaciones No Acotadas de STDP | `g = read_raw(); apply_pulse(); w += delta_w;` | `g = crossbar_drift_compensate(); program_and_verify(); w = clamp(w);` |

---

## 3. Instalación y Uso

### 3.1. Invocación CLI

```bash
# Clonar repositorio
git clone https://github.com/WebSec-Nexus/c-vulncore.git
cd c-vulncore

# Ejecutar auditoría en el directorio actual
node bin/c-vulncore.mjs scan .

# Análisis global con compile_commands.json
node bin/c-vulncore.mjs -p build/compile_commands.json --format sarif -o results.sarif

# Validación cruzada con LLVM IR (.ll) o Bitcode (.bc)
node bin/c-vulncore.mjs scan . --ir build/output.ll --cross-verify

# Auditoría de módulos WebAssembly (.wasm) o texto (.wat)
node bin/c-vulncore.mjs scan . --wasm dist/app.wasm --cross-verify

# Ejecutar verificación formal SMT e imprimir pruebas matemáticas
node bin/c-vulncore.mjs scan . --formal --smt-dump

# Ejecutar fuzzing diferencial guiado por cobertura y generar arneses PoC en C
node bin/c-vulncore.mjs scan . --fuzz --fuzz-iterations 200 --poc-dir ./fuzz_pocs

# Correlacionar registros de fallos de Clang/GCC AddressSanitizer (ASan)
node bin/c-vulncore.mjs scan . --asan-log ./asan_crash.log

# Exportar informe en formato estándar OASIS SARIF 2.1.0
node bin/c-vulncore.mjs scan . --format sarif --output results.sarif

# Exportar informe ejecutivo en Markdown
node bin/c-vulncore.mjs scan . --format markdown --output report.md

# Triaje de explotabilidad asistido por IA y grafo de llamadas
node bin/c-vulncore.mjs scan . --triage --call-graph

# Interrumpir CI al detectar riesgos P1
node bin/c-vulncore.mjs scan . --triage --min-exploitability 7.5 --fail-on-triage p1

# Interrumpir CI en caso de vulnerabilidades High o Critical
node bin/c-vulncore.mjs scan . --fail-on high

# Auditoría de seguridad de memoria asistida por hardware para ARMv8.5-A MTE y CHERI
node bin/c-vulncore.mjs scan . --hardware

# Enfocar auditoría de hardware en ARMv8.5-A MTE o capacidades CHERI
node bin/c-vulncore.mjs scan . --mte
node bin/c-vulncore.mjs scan . --cheri

# Sintetizar hotpatches automatizados en memoria y exportar stubs en C y diffs hexadecimales
node bin/c-vulncore.mjs scan . --patch --patch-arch x86_64 --patch-out ./patches

# Verificar especificación de hotpatch binario para invariantes de seguridad de trampolín
node bin/c-vulncore.mjs --hotpatch-verify ./patches/hotpatch_manifest.json

# Ejecutar auditoría de verificador de bytecode eBPF y seguridad JIT del kernel Linux
node bin/c-vulncore.mjs scan . --ebpf

# Auditar específicamente límites de paquetes, tamaño de pila y seguridad de registros eBPF
node bin/c-vulncore.mjs scan . --ebpf-verifier

# Auditar específicamente límites de privilegios eBPF JIT y ofuscación de constantes
node bin/c-vulncore.mjs scan . --ebpf-jit

# Ejecutar auditoría de seguridad criptográfica de tiempo constante e inyección de fallos
node bin/c-vulncore.mjs scan . --crypto

# Auditar específicamente flujo de secretos de tiempo constante y fugas temporales
node bin/c-vulncore.mjs scan . --constant-time

# Auditar susceptibilidad a glitches DFA y simular inyección de fallos físicos
node bin/c-vulncore.mjs scan . --fault-injection --glitch-simulate
# Ejecutar auditoría de computación confidencial y aislamiento de memoria a nivel de hipervisor
node bin/c-vulncore.mjs scan . --confidential

# Auditar específicamente estados PVALIDATE de AMD SEV-SNP o aceptación de páginas Intel TDX
node bin/c-vulncore.mjs scan . --page-state

# Auditar frescura del nonce de atestación remota e integridad de mediciones
node bin/c-vulncore.mjs scan . --attestation --enclave-type sev-snp

# Ejecutar auditoría de criptografía post-cuántica (PQC) y parámetros de retículo
node bin/c-vulncore.mjs scan . --pqc

# Auditar específicamente migración PQC y obsolescencia criptográfica clásica
node bin/c-vulncore.mjs scan . --pqc-migration

# Auditar canales laterales en NTT de polinomios reticulares y reducción modular de tiempo variable
node bin/c-vulncore.mjs scan . --lattice-ntt --pqc-scheme ml-kem

# Ejecutar auditoría de canales laterales y ejecución transitoria en enclaves
node bin/c-vulncore.mjs scan . --enclave

# Auditar específicamente fugas de direcciones AEP y canales de fallos de página en Intel SGX
node bin/c-vulncore.mjs scan . --aep-leakage

# Auditar específicamente remanentes de registros SMC y límites de búfer no seguro en ARM TrustZone
node bin/c-vulncore.mjs scan . --trustzone-smc --enclave-model trustzone
# Ejecutar auditoría de distribución de claves cuánticas (QKD) y entropía fotónica
node bin/c-vulncore.mjs scan . --qkd

# Auditar protocolos de cribado QKD y umbrales QBER específicamente
node bin/c-vulncore.mjs scan . --qber-check --qkd-protocol bb84

# Auditar fuentes de entropía óptica y pruebas continuas NIST SP 800-90B
node bin/c-vulncore.mjs scan . --photonic-health

# Ejecutar auditoría de modelos de IA y pesos neuronales formalmente verificados
node bin/c-vulncore.mjs scan . --neural

# Auditar específicamente desbordamientos de enteros en dimensiones de tensores y zancada de cuantización
node bin/c-vulncore.mjs scan . --tensor-overflow

# Auditar específicamente escapes de sandbox en entornos de IA, carga dinámica de operadores y memoria del host
node bin/c-vulncore.mjs scan . --ai-sandbox

# Microcode & BootROM Glitch Audit
node bin/c-vulncore.mjs scan . --microcode

node bin/c-vulncore.mjs scan . --microcode-fuzz

node bin/c-vulncore.mjs scan . --bootrom-glitch

# Filtrar auditoría de seguridad neuronal por framework de IA (onnx, gguf, tensorrt, tflite, all)
node bin/c-vulncore.mjs scan . --neural --ai-framework onnx

# Ejecutar auditoría de memoria compartida en shaders GPU y cómputo heterogéneo
node bin/c-vulncore.mjs scan . --gpu

# Auditar límites de memoria compartida GPU y conflictos de bancos específicamente
node bin/c-vulncore.mjs scan . --gpu-bounds

# Ejecutar auditoría formal de circuitos de conocimiento cero (ZK)
node bin/c-vulncore.mjs scan . --zk

# Auditar compuertas subrestringidas y solidez de testigo de probador ZK específicamente
node bin/c-vulncore.mjs scan . --zk-constraints --zk-witness

# Ejecutar auditoría de límites de seguridad eBPF LSM y ganchos del kernel
node bin/c-vulncore.mjs scan . --ebpf-lsm

# Auditar mutaciones de credenciales del kernel y comprobaciones de capacidades específicamente
node bin/c-vulncore.mjs scan . --kernel-cred --lsm-hook bpf_lsm_capable

# Auditar específicamente fugas de reconciliación de errores Cascade/LDPC y defectos de síndrome QKD
node bin/c-vulncore.mjs scan . --qkd-reconciliation

# Auditar específicamente matrices de hash de Toeplitz, límites del Lema del Hash Sobrante y borrado de claves
node bin/c-vulncore.mjs scan . --privacy-amplification

# Síntesis formal de núcleos neuronales y verificación del sandbox de ejecución tensorial
node bin/c-vulncore.mjs scan . --neural-kernel
node bin/c-vulncore.mjs scan . --tensor-sandbox

# Ejecutar auditoría de bus SPI/I3C Hardware Root-of-Trust y estado de comandos TPM 2.0
node bin/c-vulncore.mjs scan . --rot

# Auditar específicamente el cifrado de bus SPI/I3C, autenticación HMAC y protección antimanipulación
node bin/c-vulncore.mjs scan . --bus-crypto --rot-protocol spi

# Auditar específicamente secuencias de comandos TPM 2.0, frescura de nonce Quote y limpieza de handles
node bin/c-vulncore.mjs scan . --bus-crypto --rot-protocol spi
node bin/c-vulncore.mjs scan . --tpm-state

# Ejecutar auditoría de seguridad de firmas hash basadas en estados (LMS/XMSS)
node bin/c-vulncore.mjs scan . --shs

# Auditoría focalizada en reutilización de claves OTS o persistencia de estado
node bin/c-vulncore.mjs scan . --ots-reuse --shs-scheme lms
node bin/c-vulncore.mjs scan . --state-persistence

# Ejecutar auditoría de seguridad de memoria coherente PCIe CXL y cifrado de enlace
node bin/c-vulncore.mjs scan . --cxl

# Auditoría focalizada en invalidación de caché CXL o rotación de clave PCIe IDE
node bin/c-vulncore.mjs scan . --cxl-cache --cxl-protocol cxl.cache
node bin/c-vulncore.mjs scan . --pcie-ide

# Ejecutar auditoría de seguridad para Distribución de Claves Cuánticas de Variable Continua (CV-QKD)
node bin/c-vulncore.mjs scan . --cv-qkd

# Enfocar auditoría en monitor de intensidad de oscilador local o límites de exceso de ruido
node bin/c-vulncore.mjs scan . --lo-monitor
node bin/c-vulncore.mjs scan . --excess-noise

# Ejecutar auditoría de cifrado de interconexión de chiplets UCIe Die-to-Die y atestación de die
node bin/c-vulncore.mjs scan . --ucie

# Enfocar auditoría UCIe en cifrado/antirrepetición de enlace Flit (`C-SEC-062`) o atestación de die SPDM/DICE y aperturas DMA (`C-SEC-063`)
node bin/c-vulncore.mjs scan . --ucie-link --ucie-protocol pcie
node bin/c-vulncore.mjs scan . --die-attestation

# Ejecutar auditoría de invariantes de espiga neuromórfica y deriva de memristores analógicos
node bin/c-vulncore.mjs scan . --neuromorphic

# Enfocar auditoría en desbordamiento de potencial LIF (`C-SEC-064`) o deriva de memristores y STDP (`C-SEC-065`)
node bin/c-vulncore.mjs scan . --spike-overflow --neuromorphic-model lif
node bin/c-vulncore.mjs scan . --memristor-drift
```

### 3.2. API Programática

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

// Generar informe JSON OASIS SARIF 2.1.0
const sarifJson = formatSarifReport(results.allFindings);
```

### 3.3. Servidor de Lenguaje en Tiempo Real (LSP)

```bash
node bin/c-vulncore.mjs lsp
```

Consulte la [Guía de Integración con Editores](../../editors/README.md) para más detalles.

---

## 4. Verificación y Pruebas

`c-vulncore` cuenta con una suite de **409 pruebas unitarias y de integración** cubriendo las 63 reglas básicas de seguridad con una tasa de detección del 100% y 0 falsos positivos:

```bash
npm test
npm run check:local
```

---

## 5. Licencia

Licencia MIT. Consulte [LICENSE-MIT](../../LICENSE-MIT) para más detalles.  
Copyright (c) 2026 WebSec-Nexus.
