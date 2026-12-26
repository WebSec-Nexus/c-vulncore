# c-vulncore (हिन्दी प्रलेखन)

[![CI](https://img.shields.io/badge/CI-passing-brightgreen.svg)](#)
[![Version](https://img.shields.io/badge/version-4.6.0-blue.svg)](../../package.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../../LICENSE-MIT)
[![Node.js](https://img.shields.io/badge/node-%3E%3D18.0.0-informational.svg)](../../package.json)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-success.svg)](../../package.json)
[![OWASP 2026 Compliant](https://img.shields.io/badge/OWASP%20Top%2010-2026%20Compliant-orange.svg)](#)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0%20OASIS-purple.svg)](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning)

> **एंटरप्राइज़ C/C++ (C11/C23, C++20) AST स्टैटिक एप्लीकेशन सुरक्षा परीक्षण (SAST), `vcpkg`/`Conan`/`CMake` आपूर्ति श्रृंखला (SCA), मल्टी-टारगेट LLVM IR/WebAssembly क्रॉस-सत्यापन, पाथ-सेंसिटिव SMT इनवेरिएंट सत्यापन, डिफरेंशियल सिक्योरिटी फ़ज़िंग, हार्डवेयर-असिस्टेड मेमोरी सुरक्षा इंजन (ARMv8.5-A MTE / CHERI), इन-मेमोरी बाइनरी हॉटपैच सिंथेसाइज़र, माइक्रोआर्किटेक्चरल स्पेकुलेशन लिंटिंग, लिनक्स कर्नेल eBPF JIT सत्यापनकर्ता, क्रिप्टोग्राफिक स्थिर-समय (Constant-Time) / दोष इंजेक्शन (Fault Injection) सत्यापन, हाइपरवाइजर-स्तरीय गोपनीय कंप्यूटिंग (AMD SEV-SNP, Intel TDX, ARM CCA) & पोस्ट-क्वांटम क्रिप्टोग्राफी (PQC: ML-KEM, ML-DSA, SLH-DSA), GPU शेडर मेमोरी सीमाएं, ZK अंकगणितीय बाधाएं, eBPF LSM सुरक्षा सीमाएं, हार्डवेयर एन्क्लेव पेज फॉल्ट इनवेरिएंट एवं माइक्रोआर्किटेक्चरल मेमोरी क्लोकिंग सत्यापनकर्ता, न्यूरल कर्नेल औपचारिक संश्लेषण एवं सत्यापित टेंसर निष्पादन सैंडबॉक्स, हार्डवेयर रूट-ऑफ-ट्रस्ट (RoT) SPI/I3C बस क्रिप्टोग्राफिक इंटरसेप्टर एवं TPM 2.0 कमांड स्थिति सत्यापन, क्वांटम-प्रतिरोधी स्टेटफुल हैश-आधारित हस्ताक्षर (LMS/XMSS) पैरामीटर एवं वन-टाइम कुंजी पुन: उपयोग सत्यापन & हार्डवेयर PCIe CXL कोहेरेंट मेमोरी कैश संदूषण एवं लिंक एन्क्रिप्शन सत्यापन इंजन & सतत-चर क्वांटम कुंजी वितरण (CV-QKD) चरण शोर एवं स्थानीय थरथरानवाला सत्यापन इंजन & सिलिकॉन डाई-टू-डाई (Die-to-Die) UCIe चिपलेट इंटरकनेक्ट एन्क्रिप्शन एवं डाई प्रमाणीकरण सत्यापन & स्वायत्त न्यूरोमॉर्फिक सिनैप्टिक स्पाइक वजन इनवेरिएंट एवं एनालॉग मेमरिस्टर बहाव सत्यापन इंजन**  
> शुद्ध Node.js ESM कार्यान्वयन, **शून्य बाहरी रनटाइम निर्भरता (Zero Dependencies)**।

---

## 🌐 Language Documentation / बहुभाषी प्रलेखन

<details open>
<summary><b>Select Language / भाषा चयन</b></summary>

| Language | Document | Language | Document |
|---|---|---|---|
| 🇬🇧 **English** (Default) | [README.md](../../README.md) | 🇰🇷 **한국어 (Korean)** | [README.ko.md](README.ko.md) |
| 🇯🇵 **日本語 (Japanese)** | [README.ja.md](README.ja.md) | 🇨🇳 **简体中文 (Chinese)** | [README.zh-CN.md](README.zh-CN.md) |
| 🇪🇸 **Español (Spanish)** | [README.es.md](README.es.md) | 🇫🇷 **Français (French)** | [README.fr.md](README.fr.md) |
| 🇩🇪 **Deutsch (German)** | [README.de.md](README.de.md) | 🇷🇺 **Русский (Russian)** | [README.ru.md](README.ru.md) |
| 🇸🇦 **العربية (Arabic)** | [README.ar.md](README.ar.md) | 🇮🇳 **हिन्दी (Hindi)** | [README.hi.md](README.hi.md) |

</details>

---

## 1. अवलोकन एवं मुख्य सिद्धांत

C और C++ ऑपरेटिंग सिस्टम, लिनक्स कर्नेल सबसिस्टम, उच्च-प्रदर्शन नेटवर्किंग स्टैक, वेब सर्वर (Nginx, Envoy), डेटाबेस (PostgreSQL, SQLite), और क्रिप्टोग्राफिक लाइब्रेरी (OpenSSL) का मूल आधार हैं। सिस्टम सॉफ़्टवेयर में 70% से अधिक गंभीर सुरक्षा खामियां मेमोरी सुरक्षा की विफलता के कारण होती हैं।

`c-vulncore` बिना किसी कंपाइलर टूलचेन (`clang`/`gcc`/`msvc`) के शुद्ध जावास्क्रिप्ट रनटाइम पर C/C++ सोर्स कोड AST और आपूर्ति श्रृंखला सुरक्षा का तीव्र गति से विश्लेषण करता है:

1. **शून्य बाहरी रनटाइम निर्भरताएं (Zero Dependencies)**: पूरी तरह से Node.js मानक मॉड्यूल (`fs`, `path`, `crypto`, `node:test`) पर निर्मित।
2. **समर्पित C/C++ प्रीप्रोसेसर और Pratt AST पार्सर**: `#include`, `#define`, सशर्त मैक्रोज़, संरचनाएं, पॉइंटर्स, C++20 `concept` और कोरूटीन का समर्थन।
3. **इंटर-प्रोसीजरल मेमोरी फ्लो और पॉइंटर लाइफसाइकिल स्टेट मशीन**: पॉइंटर अवस्थाओं (`ALLOCATED`, `FREED`, `NULL_CHECKED`, `SAFE_NULL`, `TAINTED_LENGTH`, `MOVED`, `ESCAPED_RAW`) की निगरानी।
4. **65 मुख्य सुरक्षा नियम (OWASP Top 10 2026 अनुरूप)**: बफर ओवरफ्लो, UAF, डबल फ्री, फॉर्मेट स्ट्रिंग, स्मार्ट पॉइंटर एस्केप, यूज़-आफ्टर-मूव, लिनक्स कर्नेल लॉकिंग, eBPF सीमाओं, SMT-सत्यापित ऐरे बाउंड्स उल्लंघन, डिफरेंशियल फ़ज़िंग क्रैश डाइवर्जेंस, ARMv8.5-A MTE टैग डीसिंक्रोनाइज़ेशन, CHERI कैपेबिलिटी प्रोवेनेंस हानि, हॉटपैच ट्रैम्पोलिन इनवेरिएंट उल्लंघन, माइक्रोआर्किटेक्चरल स्पेकुलेशन साइड-चैनल लीक (Spectre-v1, Spectre-v4), eBPF/JIT विशेषाधिकार सीमाएं, गैर-स्थिर-समय गुप्त प्रवाह (टाइमिंग ऑरेकल), भौतिक दोष इंजेक्शन / DFA ग्लिच संवेदनशीलता, गोपनीय कंप्यूटिंग एन्क्लेव मेमोरी अलगाव दोष (AMD SEV-SNP PVALIDATE, Intel TDX accept, ARM CCA RIPAS, रिमोट सत्यापन नॉनस रीप्ले), पोस्ट-क्वांटम क्रिप्टोग्राफी (PQC), क्वांटम कुंजी वितरण (QKD), न्यूरल वेट्स और एआई सैंडबॉक्सिंग, माइक्रोकॉड और BootROM ग्लिच, GPU शेडर मेमोरी सीमाएं, ZK बाधा प्रणालियां, eBPF LSM सुरक्षा सीमाएं एवं कर्नेल क्रेडेंशियल म्यूटेशन, हार्डवेयर एन्क्लेव पेज फॉल्ट इनवेरिएंट और माइक्रोआर्किटेक्चरल मेमोरी क्लोकिंग दोष, न्यूरल कर्नेल औपचारिक संश्लेषण और सत्यापित टेंसर निष्पादन सैंडबॉक्स दोष, हार्डवेयर रूट-ऑफ-ट्रस्ट (RoT) SPI/I3C बस क्रिप्टोग्राफिक इंटरसेप्शन एवं TPM 2.0 कमांड स्थिति दोष (`C-SEC-054`, `C-SEC-055`), क्वांटम-प्रतिरोधी स्टेटफुल हैश-आधारित हस्ताक्षर (LMS/XMSS) OTS कुंजी पुन: उपयोग एवं स्थिति निरंतरता दोष (`C-SEC-056`, `C-SEC-057`), हार्डवेयर PCIe CXL कोहेरेंट मेमोरी कैश संदूषण एवं लिंक एन्क्रिप्शन दोष (`C-SEC-058`, `C-SEC-059`), सतत-चर क्वांटम कुंजी वितरण (CV-QKD) चरण शोर और स्थानीय थरथरानवाला दोष (अनियंत्रित स्थानीय थरथरानवाला शक्ति छेड़छाड़, संतुलित होमोडाइन फोटोडायोड संतृप्ति क्लिपिंग, असंरचित पायलट टोन चरण शोर बहाव, स्थिर/हार्डकोडेड शॉट शोर इकाई अंशांकन, अतिरिक्त शोर सीमा थ्रेशोल्ड निरस्तीकरण चूक, और नकारात्मक असममित गुप्त कुंजी आसवन क्षमता) (`C-SEC-060`, `C-SEC-061`), सिलिकॉन डाई-टू-डाई (Die-to-Die) UCIe चिपलेट इंटरकनेक्ट एन्क्रिप्शन और डाई प्रमाणीकरण दोष (अनएन्क्रिप्टेड चिपलेट अपर्चर Flit ट्रांसमिशन, कुंजी युग रोलओवर के बिना अनुक्रम/IV काउंटर थकावट, इनकमिंग Flit MAC और स्लाइडिंग रीप्ले विंडो की चूक, मल्टी-डाई SPDM/DICE प्रमाणपत्र श्रृंखला सत्यापन बाईपास, क्रॉस-चिपलेट DMA अपर्चर Die-ID मास्क की चूक, और सुरक्षा फ़्यूज़ को दरकिनार करते हुए अप्रमाणित JTAG/DCI हार्डवेयर डिबग अनलॉक) (`C-SEC-062`, `C-SEC-063`), एवं न्यूरोमॉर्फिक सिनैप्टिक स्पाइक वजन इनवेरिएंट और एनालॉग मेमरिस्टर बहाव दोष (स्पाइकिंग न्यूरल नेटवर्क LIF/ALIF मेम्ब्रेन विभव पूर्णांक ओवरफ्लो, रेफ्रैक्टरी अवधि उलटी गिनती बाईपास, स्पाइक पश्चात मेम्ब्रेन विभव रीसेट चूक, सिनैप्टिक वजन परिमाणीकरण ओवरफ्लो, एनालॉग मेमरिस्टर क्रॉसबार समय चालकता बहाव अंशांकन चूक, HRS/LRS स्थिति अनुपात पतन, क्लोज्ड-लूप राइट-वेरिफाई प्रोग्रामिंग पल्स चूक, और STDP अनबाउंडेड वजन अद्यतन)।
5. **मल्टी-मेनिफेस्ट SCA इंजन**: `vcpkg.json`, `conanfile.txt`, `conan.lock` और CMake `FetchContent_Declare`/`find_package` का ऑडिट।
6. **Clang / CMake संकलन डेटाबेस समर्थन**: `compile_commands.json` के माध्यम से सम्पूर्ण परियोजना का शून्य-कॉन्फ़िगरेशन स्कैन।
7. **FIRST.org CVSS v3.1 सटीक स्कोरिंग इंजन**: स्कोप परिवर्तन एवं अपरिवर्तित सूत्रों का सटीक कार्यान्वयन।
8. **रीयल-टाइम लैंग्वेज सर्वर प्रोटोकॉल (LSP 3.17)**: stdio आधारित नेटिव डेमॉन जो VS Code, Neovim और Helix में लाइव डायग्नोस्टिक्स, होवर प्रलेखन और वन-क्लिक QuickFix सुधार प्रदान करता है।
9. **एआई-सहायता प्राप्त शोषण संभावना भविष्यवाणी एवं इंटेलिजेंट ट्राइएज**: अंतर-प्रक्रियात्मक एएसटी कॉल ग्राफ (Call Graph) का निर्माण, प्रवेश बिंदुओं (`main`, कर्नेल हुक, सॉकेट हैंडलर) से बीएफएस सबसे छोटे मार्ग की पहुंच (Reachability) विश्लेषण, तथा 4-स्तरीय प्राथमिकताओं (`P1-Immediate` से `P4-Dead Code`) के साथ 5-कारक शोषण स्कोरिंग।
10. **मल्टी-टारगेट इंटरमीडिएट रिप्रेजेंटेशन (IR) एवं बाइनरी लिफ्ट**: LLVM IR टेक्स्ट (`.ll`) एवं बिटकोड (`.bc`) SSA मेमोरी फ्लो का अंतर्ग्रहण तथा WebAssembly (`.wasm`/`.wat`) रैखिक मेमोरी सैंडबॉक्स सुरक्षा ऑडिट, साथ ही सोर्स AST निष्कर्षों का बाइनरी सिंबल्स के साथ स्वचालित क्रॉस-सत्यापन (`CONFIRMED_IN_IR`, `OPTIMIZED_OUT_IN_IR`, `BINARY_ONLY`)।
11. **पाथ-सेंसिटिव SMT इनवेरिएंट सॉल्वर (फॉर्मल वेरिफिकेशन)**: शुद्ध Node.js आधारित QF_LIA प्रेसबर्गर लीनियर इंटीजर अरिथमेटिक SMT सॉल्वर, ब्रांच कंडीशन पाथ संचय, ऐरे बाउंड्स का गणितीय सत्यापन और काउंटर-एग्जांपल मॉडल जेनरेशन।
12. **डिफरेंशियल सिक्योरिटी फ़ज़िंग एवं क्रैश ऑरेकल (Differential Fuzzing & Crash Oracle)**: इन-मेमोरी कवरेज-निर्देशित कॉर्पस सिंथेसाइज़र (सीमा पूर्णांक, प्रारूप स्ट्रिंग्स, बफर ओवरफ्लो, डिलीमीटर पेलोड), AddressSanitizer (ASan) और UndefinedBehaviorSanitizer (UBSan) क्रैश ट्रेस सहसंबंध एवं दोष ऑरेकल, डिफरेंशियल निष्पादन डाइवर्जेंस का पता लगाना, और स्वचालित संकलनीय C भाषा PoC हार्नेस निर्माण।
13. **हार्डवेयर-असिस्टेड मेमोरी सुरक्षा (MTE एवं CHERI)**: ARMv8.5-A MTE के 16-बाइट ग्रैन्यूल संरेखण, प्रोसेस टैग्ड एड्रेस नियंत्रण (`PR_SET_TAGGED_ADDR_CTRL`), एलोकेशन टैग सत्यापन (`__arm_mte_set_tag`), तथा CHERI की 128-बिट कैपेबिलिटीज की एकरसता (Monotonicity), प्रोवेनेंस संरक्षण और सीमाओं का शुद्ध Node.js स्टैटिक और सिम्बॉलिक सत्यापन।
14. **इन-मेमोरी बाइनरी रीराइटिंग एवं स्वचालित हॉटपैच सिंथेसाइज़र**: x86_64, ARM64 और WebAssembly के लिए शुद्ध Node.js निर्देश सेट एन्कोडिंग, पूर्ण रजिस्टर संरक्षण और फ़ॉलबैक त्रुटि पथों के साथ गैर-बाधित ट्रैम्पोलिन डिटूर केव्स (Detour Caves), CRC32/SHA-256 सत्यापन के साथ ट्रांजैक्शनल इन-मेमोरी बाइट रीराइटिंग, परमाणु रोलबैक जर्नल और स्वचालित संकलनीय C हॉटपैच स्टब्स।
15. **माइक्रोआर्किटेक्चरल स्पेकुलेशन एवं साइड-चैनल लिंटिंग (Spectre/Meltdown)**: Spectre-v1 बाउंड्स चेक बाईपास गैजेट्स (`if (x < size) { y = arr2[arr1[x] * 512]; }`) का शुद्ध Node.js स्टैटिक पता लगाना, स्पेकुलेशन सीरियलाइज़िंग बैरियर सत्यापन (`_mm_lfence()`, `csdb`, `array_index_nospec()`), क्रिप्टोग्राफिक टेबल/S-बॉक्स लुकअप में कैश लाइन टाइमिंग लीक और स्पेक्युलेटिव स्टोर बाईपास (SSB / Spectre-v4) जोखिमों का विश्लेषण।
16. **स्वायत्त लिनक्स कर्नेल eBPF बाइटकोड सत्यापनकर्ता और JIT सुरक्षा इंजन**: लिनक्स कर्नेल BPF सत्यापनकर्ता (`kernel/bpf/verifier.c`) का अनुकरण करने वाली शुद्ध Node.js इन-मेमोरी अमूर्त व्याख्या, रजिस्टर स्थितियां (`r0`-`r10`), 512-बाइट स्टैक सीमाएं, असंगत मेमोरी एक्सेस डिटेक्शन, `data_end` के विरुद्ध पैकेट सीमा सत्यापन, JIT स्थिरांक ब्लाइंडिंग (`BPF_JIT_BLIND_CONSTANTS`), और विशेषाधिकार सीमा ऑडिटिंग।
17. **क्रिप्टोग्राफिक स्थिर-समय (Constant-Time) एवं दोष इंजेक्शन (DFA) सत्यापन**: परिवर्तनशील-समय बफर तुलना टाइमिंग ऑरेकल (OpenSSL/libsodium `memcmp`), प्रारंभिक-निकास लूप और गुप्त-निर्भर शाखाओं का शुद्ध Node.js स्थैतिक पता लगाना, डिफरेंशियल फॉल्ट एनालिसिस (DFA) ग्लिच सिमुलेशन, एकल-जांच निर्णय द्वारों की पहचान, मल्टी-बिट हैमिंग स्थिति सत्यापन, तथा RSA-CRT बेलकोर सुरक्षा का प्रति-सत्यापन।
18. **हाइपरवाइजर-स्तरीय गोपनीय कंप्यूटिंग एवं मेमोरी अलगाव स्थैतिक सत्यापन**: शुद्ध Node.js आधारित AMD SEV-SNP रिवर्स मैप टेबल (RMP) पेज स्टेट सत्यापन (`pvalidate()`), Intel TDX प्राइवेट GPA मेमोरी स्वीकृति (`TDG_MEM_PAGE_ACCEPT`), ARM CCA रेल्म सर्विसेज इंटरफेस (`rsi_ipa_state_set`), होस्ट हाइपरकॉल सीमाओं पर साझा/निजी मेमोरी पॉइंटर भ्रम का पता लगाना, और रिमोट सत्यापन (Remote Attestation) नॉनस रीप्ले एवं माप अखंडता का स्थैतिक ऑडिट।
19. **पोस्ट-क्वांटम क्रिप्टोग्राफी (PQC) एवं लैटिस पैरामीटर स्थैतिक सत्यापन**: गैर-हाइब्रिड शास्त्रीय सार्वजनिक कुंजी प्रिमिटिव्स (RSA/ECDSA/DH) के अप्रचलन की चेतावनी, FIPS 203 ML-KEM पैरामीटर स्थिरता ($q=3329, k \in \{2,3,4\}$), डीकैप्सुलेशन विफलता पर स्थिर-समय अंतर्निहित अस्वीकृति (Implicit Rejection), FIPS 204 ML-DSA हस्ताक्षर वेक्टर अनंत नॉर्म सीमा ($\|z\|_\infty < \gamma_1 - \beta$), और लैटिस बहुपद NTT गुणन में चर-समय मॉड्यूलर कमी शाखाओं की शुद्ध Node.js स्थैतिक पहचान।

20. **एन्क्लेव क्षणिक निष्पादन और नियंत्रित चैनल साइड-चैनल ऑडिटर**: Intel SGX और ARM TrustZone एन्क्लेव अलगाव सीमाओं का शुद्ध Node.js स्थैतिक सत्यापन। गुप्त-निर्भर नियंत्रण प्रवाह विचलन और बहु-पृष्ठ लुकअप तालिकाओं पर अतुल्यकालिक एन्क्लेव पेज फॉल्ट (AEP) नियंत्रित चैनल पता रिसाव का ऑडिट (C-SEC-034), साथ ही Secure Monitor Call (smc) विश्व संक्रमण रजिस्टर रीसेट, Confused Deputy हमलों के विरुद्ध गैर-सुरक्षित बफर सीमा सत्यापन और विश्व स्थिति संक्रमण क्रमांकन (C-SEC-035)।
21. **क्वांटम कुंजी वितरण (QKD) और फोटोनिक एन्ट्रापी स्रोत लेखा परीक्षक**: BB84, decoy-state QKD और ऑप्टिकल एन्ट्रापी स्रोत ड्राइवरों का शुद्ध Node.js स्थैतिक सत्यापन। त्रुटि समाधान से पहले QBER निरस्तीकरण सीमा चूक (`C-SEC-036`), परीक्षण बिट रिसाव, NIST SP 800-90B निरंतर स्वास्थ्य परीक्षण (RCT/APT), अनकंडीशन्ड ऑप्टिकल बायस और SPAD आफ्टरपल्स सहसंबंध विंडो चूक (`C-SEC-037`) का ऑडिट।
22. **औपचारिक रूप से सत्यापित न्यूरल वेट्स एवं एआई मॉडल सैंडबॉक्सिंग इंजन**: एम्बेडेड ONNX, GGUF/GGML और TensorRT रनटाइम C/C++ मेमोरी लेआउट का शुद्ध Node.js आधारित स्टेटिक एवं फॉर्मल सत्यापन। टेंसर आयामों के गुणनफल में पूर्णांक ओवरफ्लो (`__builtin_mul_overflow`), क्वांटाइजेशन स्ट्राइड संरेखण एवं डीक्वांटाइजेशन कोडबुक पहुंच सीमाओं का ऑडिट (`C-SEC-038`), कस्टम ऑपरेटर हस्ताक्षर सत्यापन, सैंडबॉक्स मेमोरी एरीना सीमाएं एवं अप्रतिबंधित सिस्टम कॉल्स पर प्रतिबंध (`C-SEC-039`)।

23. **स्वायत्त रीयल-टाइम माइक्रोकॉड हार्डवेयर फॉल्ट इंजेक्शन और क्षणिक आर्किटेक्चरल फ़ज़िंग इंजन**: शुद्ध Node.js इन-मेमोरी x86/ARM माइक्रोकॉड क्षणिक गैजेट फ़ज़र जो सट्टा निर्देश अनुक्रम विसंगतियों, असुरक्षित MSR अनुक्रमों (`C-SEC-040`), और एम्बेडेड BootROM के लिए क्लॉक-ग्लिच और वोल्टेज-ड्रूप फॉल्ट भेद्यता विश्लेषण (`C-SEC-041`) का पता लगाता है।
24. **स्वायत्त GPU शेडर मेमोरी सीमाएं एवं विषम संगणना सत्यापनकर्ता**: Vulkan SPIR-V, CUDA PTX और OpenCL कर्नेल साझा/स्थानीय मेमोरी सीमाओं (`__shared__`, `__local`), वर्कग्रुप रेस खतरों और 32-वे बैंक संघर्षों (`C-SEC-042`) के लिए शुद्ध Node.js आधारित स्टेटिक एवं सिम्बॉलिक सत्यापन, साथ ही सहयोगात्मक मैट्रिक्स अंश रीसेट और ताना धागों (warp threads) के बीच अवशिष्ट डेटा रिसाव का ऑडिट (`C-SEC-043`)।
25. **स्वायत्त शून्य-ज्ञान (ZK) सर्किट और अंकगणितीय बाधा सत्यापनकर्ता**: C/C++ प्रूवर्स में Circom, Halo2 और PlonK R1CS बाधा प्रणालियों का शुद्ध Node.js आधारित फॉर्मल एवं सिम्बॉलिक सत्यापन। कम-बाधित बहुपद विभाजन द्वारों और गैर-शून्य भाजक बाधाओं की चूक (`C-SEC-044`), प्रूवर विटनेस जेनरेशन दोषों, श्रेणी प्रमाण चूकों और गतिशील शाखा असंक्रमण (`C-SEC-045`) का पता लगाता है।
26. **स्वायत्त रीयल-टाइम eBPF LSM सुरक्षा सीमाएं एवं कर्नेल हुक सत्यापनकर्ता**: Linux Security Module (LSM) BPF हुक (`SEC("lsm/...")`, `SEC("lsm.s/...")`, `bpf_lsm_*`) का शुद्ध Node.js आधारित स्टेटिक एवं सिम्बॉलिक सत्यापन। सकारात्मक या उल्टे त्रुटि कोड जो अनजाने में अनुमति देते हैं, बिना `bpf_d_path()` के डेंट्री पथ बाईपास (`C-SEC-046`), बिना RCU कॉपी-ऑन-राइट के सीधे `struct cred` म्यूटेशन (`prepare_creds()` / `commit_creds()`), तथा `bpf_lsm_capable()` में अप्रतिबंधित कंटेनर क्षमता ओवरराइड (`C-SEC-047`) का पता लगाता है।
27. **स्वायत्त ऑप्टिकल और फोटोनिक QKD बिट-स्तरीय त्रुटि सुधार और गोपनीयता प्रवर्धन सत्यापनकर्ता**: Cascade, Winnow और LDPC त्रुटि समाधान प्रोटोकॉल के साथ-साथ Toeplitz सार्वभौमिक हैश मैट्रिक्स गोपनीयता प्रवर्धन का शुद्ध Node.js स्थैतिक सत्यापन। शास्त्रीय चैनलों पर सार्वजनिक समता/सिंड्रोम विनिमय में अनट्रैक संचयी रिसाव ($Leak_{IR}$) (`C-SEC-048`), चर-समय `memcmp` सिंड्रोम तुलना टाइमिंग ऑरेकल, असीमित पुनरावृत्ति सुधार लूप और अनियंत्रित गतिशील ब्लॉक आकार की जांच, साथ ही कमजोर PRNG बीज (`rand()`, `srand()`), लेफ्टओवर हैश लेम्मा (Leftover Hash Lemma) संपीड़न सीमा उल्लंघन और सिफ्टेड कच्ची कुंजी मेमोरी बफ़र्स को मिटाने में चूक (`C-SEC-049`) का ऑडिट।
28. **स्वायत्त हार्डवेयर एन्क्लेव पेज फॉल्ट इनवेरिएंट एवं माइक्रोआर्किटेक्चरल मेमोरी क्लोकिंग सत्यापनकर्ता**: AMD SEV-SNP, Intel TDX, और ARM CCA पेज फॉल्ट अपवाद हैंडलर (`#VC`, `#VE`, Realm abort) का शुद्ध Node.js स्थैतिक औपचारिक सत्यापन। प्राइवेट GPA सीमा सत्यापन एवं RMP मान्य स्थिति प्रतिज्ञान (`C-SEC-050`), अनस्क्रब्ड आर्किटेक्चरल रजिस्टर रिसाव, और डायनामिक पेज रूपांतरण सिंक्रोनाइज़ेशन का ऑडिट, साथ ही CPU भौतिक बिट्स डायनामिक शेयर्ड-बिट व्युत्पत्ति एवं पेज आकार बेमेल हैंडलिंग (`C-SEC-051`)।
29. **न्यूरल कर्नेल औपचारिक संश्लेषण एवं सत्यापित टेंसर निष्पादन सैंडबॉक्स इंजन**: C/C++ टेंसर ऑपरेटर कर्नेल (Conv2D, GEMM, डेप्थवाइज़ कन्वोल्यूशन, पूलिंग, Softmax) का शुद्ध Node.js स्थैतिक औपचारिक सत्यापन। संकलन-समय सीमाबद्ध अभिकथनों (`assert(stride > 0 && stride <= MAX_STRIDE)`) के लिए लूप स्ट्राइड और फैलाव चरणों का ऑडिट करता है, बफ़र ओवररन को रोकने के लिए SMT-सिद्ध क्षमता अभिकथनों के साथ बहुआयामी रैखिक बफ़र संदर्भों को सत्यापित करता है, और रिडक्शन आयाम इनवेरिएंट (`C-SEC-052`) की जांच करता है। साथ ही C99/C11 `restrict` क्वालिफायर्स और रनटाइम डिसजॉइंटनेस अभिकथनों (`assert(ai_tensors_are_disjoint(in, len, out, len))`) का ऑडिट करके निष्पादन गैर-हस्तक्षेप लागू करता है, टेनेंट्स के बीच साझा स्थिर कार्यक्षेत्र संदूषण को समाप्त करता है, और संवेदनशील भार-निर्भर शाखा टाइमिंग साइड-चैनलों (`C-SEC-053`) को रोकता है।
30. **हार्डवेयर रूट-ऑफ-ट्रस्ट (RoT) SPI/I3C बस क्रिप्टोग्राफिक इंटरसेप्टर एवं TPM 2.0 कमांड स्थिति सत्यापन इंजन**: SPI, I3C, eSPI, और MCTP-over-SPDM हार्डवेयर रूट-ऑफ-ट्रस्ट बसों तथा TSS2/ESAPI TPM 2.0 कमांड स्टेट मशीनों का शुद्ध Node.js स्थैतिक प्रतीकात्मक सत्यापन। SPDM/AES-GCM/`TPMA_SESSION_ENCRYPT` एन्क्रिप्शन के बिना अनएन्क्रिप्टेड संवेदनशील SPI/I3C बस स्थानांतरण, HMAC-SHA256 फ्रेम प्रमाणीकरण टैग और `MAX_BUS_FRAME` लंबाई सीमा जांच की चूक, एकरस `seq_num` एंटी-रीप्ले सत्यापन के बिना विशेषाधिकार प्राप्त कमांड निष्पादन, और अनियंत्रित भौतिक छेड़छाड़/स्थिति रजिस्टर या अनस्क्रब्ड DMA स्क्रैच बफ़र्स (`C-SEC-054`) का पता लगाता है। साथ ही, TPM 2.0 स्थिति संक्रमण (`IDLE -> PRIMARY_CREATED -> SESSION_STARTED -> POLICY_BOUND -> QUOTED_OR_UNSEALED -> FLUSHED`) का मॉडलिंग करके पुराने या स्थिर `TPM2_Quote` नॉनस, स्थिर-समय `extraData` जांच की चूक, `TPM2_RH_NULL` पदानुक्रम एवं कमांड अनुक्रम असंतुलन, `TPM2_VerifySignature` द्वारा असत्यापित `TPM2_PolicyAuthorize` checkTicket, और `TPM2_FlushContext` सफाई छूटने से होने वाले अस्थायी TPM हैंडल रिसाव (`C-SEC-055`) की सटीक पहचान करता है।
31. **क्वांटम-प्रतिरोधी स्टेटफुल हैश-आधारित हस्ताक्षर (LMS/XMSS) पैरामीटर एवं वन-टाइम कुंजी पुन: उपयोग सत्यापनकर्ता**: RFC 8554 (LMS/HSS) और RFC 8391 (XMSS/XMSS-MT) C/C++ कार्यान्वयन का शुद्ध Node.js स्थैतिक औपचारिक सत्यापन। स्थिर अनुक्रमित वन-टाइम हस्ताक्षर (OTS) कुंजी का विनाशकारी पुन: उपयोग, हस्ताक्षर पूर्व काउंटर थकावट ($q \ge 2^h$), और अवैध Winternitz/ट्री ऊंचाई पैरामीटर दोष (`C-SEC-056`), साथ ही गैर-वाष्पशील भंडारण कमिट के बिना वाष्पशील काउंटर वृद्धि, `fsync()` या परमाणु `rename()` के बिना गैर-परमाणु स्थिति फ़ाइल लेखन, म्यूटेक्स के बिना समवर्ती हस्ताक्षर रेस खतरे और हस्ताक्षर की पूर्व-कमिट रिहाई (`C-SEC-057`) का पता लगाता है।
32. **हार्डवेयर PCIe CXL कोहेरेंट मेमोरी कैश संदूषण एवं लिंक एन्क्रिप्शन सत्यापनकर्ता**: Compute Express Link (CXL.io, CXL.cache, CXL.mem) कोहेरेंट मेमोरी फ्लश, कैश संदूषण, और पुरानी डायरेक्टरी स्थिति रिसाव (`C-SEC-058`), साथ ही PCI-SIG PCIe 6.0 IDE (Integrity and Data Encryption) क्रिप्टोग्राफिक लिंक सत्र कुंजी असंतुलन, स्ट्रीम रोक/निकासी, अनएन्क्रिप्टेड साइडबैंड चैनल, और स्थिर-समय MAC सत्यापन (`C-SEC-059`) का शुद्ध Node.js स्थैतिक औपचारिक सत्यापन।
33. **स्वायत्त फोटोनिक सतत-चर क्वांटम कुंजी वितरण (CV-QKD) चरण शोर एवं स्थानीय थरथरानवाला सत्यापनकर्ता**: गॉसियन-मॉड्यूलेटेड सुसंगत अवस्थाओं (GMCS), प्रेषित एवं स्थानीय थरथरानवाला (TLO/LLO) ऑप्टिकल प्रणालियों, और संतुलित होमोडाइन पहचान रूटीन का शुद्ध Node.js स्थैतिक औपचारिक एवं प्रतीकात्मक सत्यापन। ऑप्टिकल अंधाधुंध और तीव्रता छेड़छाड़ हमलों के खिलाफ वास्तविक समय LO तीव्रता निगरानी सीमाओं और फोटोडायोड संतृप्ति सीमाओं (`C-SEC-060`) का ऑडिट, साथ ही गतिशील वैक्यूम शॉट शोर इकाई ($N_0$) अंशांकन, इलेक्ट्रॉनिक थर्मल शोर घटाव, चैनल अतिरिक्त शोर सीमा अभिकथन ($\xi \le \xi_{\text{threshold}}$), और असममित गुप्त कुंजी आसवन क्षमता सत्यापन ($K = \beta I(A; B) - \chi(B; E) > 0$) (`C-SEC-061`)।
34. **स्वायत्त सिलिकॉन डाई-टू-डाई (Die-to-Die) UCIe चिपलेट इंटरकनेक्ट एन्क्रिप्शन एवं डाई प्रमाणीकरण सत्यापनकर्ता**: Universal Chiplet Interconnect Express (UCIe 1.1/2.0) डाई-टू-डाई (`D2D`) लिंक और 2.5D/3D मल्टी-चिपलेट सिस्टम-इन-पैकेज (SiP) ट्रस्ट सीमाओं (`C-SEC-062`, `C-SEC-063`) का शुद्ध Node.js स्थैतिक औपचारिक एवं प्रतीकात्मक सत्यापन। यह UCIe प्रोटोकॉल स्टैक (PCIe, CXL, Streaming) और 256-बिट/68-बाइट Flit हेडर सुरक्षा बिट कॉन्फ़िगरेशन (`AES-GCM-256` लिंक एन्क्रिप्शन), एकरस 64-बिट Flit रीप्ले-सुरक्षा अनुक्रम सत्यापन, रोलओवर थकावट से पहले कुंजी युग रोटेशन, तथा साइडबैंड प्रबंधन लेन अखंडता (`C-SEC-062`) का ऑडिट करता है, साथ ही डाई ब्रिंग-अप के दौरान SPDM/DICE प्रमाणपत्र श्रृंखला हस्ताक्षर सत्यापन, स्थिर-समय माप डाइजेस्ट जांच, अंतर-चिपलेट DMA/MMIO मेमोरी अपर्चर ACL प्रवर्तन, और भौतिक चिपलेट्स में उत्पादन JTAG/DCI डिबग-फ़्यूज़ लॉकिंग (`C-SEC-063`) को सुनिश्चित करता है।
35. **स्वायत्त न्यूरोमॉर्फिक सिनैप्टिक स्पाइक वजन इनवेरिएंट एवं एनालॉग मेमरिस्टर बहाव सत्यापन इंजन**: Spiking Neural Network (SNN) Leaky Integrate-and-Fire (LIF / ALIF / Izhikevich) मेम्ब्रेन विभव संचय, संतृप्त अंकगणितीय ओवरफ्लो सीमाएं, रेफ्रैक्टरी अवधि उलटी गिनती गार्ड, स्पाइक उत्सर्जन पश्चात मेम्ब्रेन विभव रीसेट तर्क, सिनैप्टिक वजन परिमाणीकरण सीमाएं, एनालॉग मेमरिस्टर क्रॉसबार समय चालकता बहाव अंशांकन, HRS/LRS स्थिति पतन रोकथाम, क्लोज्ड-लूप राइट-वेरिफाई (write-and-verify) प्रोग्रामिंग लूप, और Spike-Timing-Dependent Plasticity (STDP) वजन हार्ड बाउंड क्लिपिंग का शुद्ध Node.js स्थैतिक औपचारिक एवं प्रतीकात्मक सत्यापन (`C-SEC-064`, `C-SEC-065`)।

---

## 2. 65 मुख्य सुरक्षा नियमों का मैट्रिक्स

| नियम ID | CWE | OWASP 2026 | भेद्यता का नाम | असुरक्षित पैटर्न | सुरक्षित पैटर्न |
|---|---|---|---|---|---|
| **`C-SEC-001`** | `CWE-120` | `A08:2026` | बफर ओवरफ्लो (Buffer Overflow) | `strcpy(dest, src); sprintf(buf, ...);` | `strncpy(dest, src, sizeof(dest)-1); snprintf(...)` |
| **`C-SEC-002`** | `CWE-416` | `A08:2026` | उपयोग के बाद मुक्ति (Use-After-Free) | `free(ptr); int val = ptr->data;` | `free(ptr); ptr = NULL;` |
| **`C-SEC-003`** | `CWE-415` | `A08:2026` | दोहरा विमोचन (Double Free) | `free(ptr); ... free(ptr);` | `free(ptr); ptr = NULL;` |
| **`C-SEC-004`** | `CWE-134` | `A05:2026` | फॉर्मेट स्ट्रिंग भेद्यता | `printf(user_str); syslog(pri, str);` | `printf("%s", user_str); syslog(pri, "%s", str);` |
| **`C-SEC-005`** | `CWE-190` | `A08:2026` | आवंटन में पूर्णांक ओवरफ्लो | `malloc(count * sizeof(int));` | `if (count > SIZE_MAX / sizeof(int)) return -1;` |
| **`C-SEC-006`** | `CWE-78` | `A05:2026` | कमांड इंजेक्शन (Command Injection) | `system(cmd_buf); popen(cmd, "r");` | `execve(binary, argv, envp);` |
| **`C-SEC-007`** | `CWE-22` | `A01:2026` | पाथ ट्रैवर्सल एवं सिम्बॉलिक लिंक रेस | `fopen(user_path, "r");` | `realpath()` या `open(..., O_NOFOLLOW)` |
| **`C-SEC-008`** | `CWE-798` | `A07:2026` | हार्डकोडेड गुप्त कुंजियाँ | `const char* k = "-----BEGIN PRIVATE KEY-----";` | `getenv("SECRET_KEY")` या कुंजी वॉल्ट |
| **`C-SEC-009`** | `CWE-338` | `A02:2026` | असुरक्षित छद्म-यादृच्छिक जनरेटर | `int token = rand(); srand(time(NULL));` | `getrandom()`, `arc4random_buf()`, `RAND_bytes()` |
| **`C-SEC-010`** | `CWE-476` | `A08:2026` | नल पॉइंटर डिरेफरेंस | `char *p = malloc(64); *p = 'A';` | `if (!p) return -1; *p = 'A';` |
| **`C-SEC-011`** | `CWE-125` | `A08:2026` | सीमा से बाहर मेमोरी पढ़ना | `memcpy(out, in, untrusted_len);` | `untrusted_len <= sizeof(in)` जांचें |
| **`C-SEC-012`** | `CWE-377` | `A01:2026` | असुरक्षित अस्थायी फ़ाइल निर्माण | `tmpnam(buf); mktemp(template);` | `mkstemp(template)` मोड `0600` के साथ |
| **`C-SEC-013`** | `CWE-672` | `A08:2026` | स्मार्ट पॉइंटर लाइफटाइम एस्केप | `int *p = uptr.get(); uptr.reset(); *p;` | लाइफटाइम को बांधें या स्मार्ट पॉइंटर का उपयोग करें |
| **`C-SEC-014`** | `CWE-672` | `A08:2026` | स्थानांतरण उपरांत उपयोग (Move) | `b = std::move(a); a.push_back(1);` | `std::move` के बाद ऑब्जेक्ट को एक्सेस न करें |
| **`C-SEC-015`** | `CWE-667` | `A08:2026` | कर्नेल एटॉमिक संदर्भ में स्लीप कॉल | `spin_lock(l); msleep(10);` | स्लीप से पहले लॉक छोड़ें या `GFP_ATOMIC` लें |
| **`C-SEC-016`** | `CWE-772` | `A08:2026` | कर्नेल लॉक असंतुलन एवं समयपूर्व निकास | `spin_lock(l); if (err) return -1;` | सभी निकास मार्गों पर लॉक को सममित रूप से छोड़ें |
| **`C-SEC-017`** | `CWE-125` | `A08:2026` | eBPF पैकेट सीमा जांच में चूक | `eth = data; if (eth->h_proto)` | एक्सेस से पहले `eth + 1 <= data_end` जांचें |
| **`C-SEC-018`** | `CWE-416` | `A08:2026` | sk_buff लाइफसाइकिल एवं Tailroom | `kfree_skb(skb); skb->len;` | रिलीज के बाद शून्य करें और `skb_tailroom` जांचें |
| **`C-SEC-019`** | `CWE-129` | `A08:2026` | फॉर्मल ऐरे सीमा उल्लंघन | `int a[10]; for (int i=0; i<=10; i++) a[i];` | `for (int i=0; i<10; i++) a[i];` (सख्त `<`) |
| **`C-SEC-020`** | `CWE-754` | `A08:2026` | फ़ज़िंग क्रैश डाइवर्जेंस | `if (len <= 32) { memcpy(b, in, len); b[len] = 0; }` | `if (len >= 0 && len < sizeof(b)) { ... }` (सख्त `<`) |
| **`C-SEC-021`** | `CWE-132` | `A08:2026` | ARMv8.5-A MTE टैग डीसिंक्रोनाइज़ेशन | `__arm_mte_create_random_tag(p, 0); *p;` | `__arm_mte_set_tag(p); *p;` |
| **`C-SEC-022`** | `CWE-682` | `A08:2026` | CHERI कैपेबिलिटी सीमा एवं प्रोवेनेंस उल्लंघन | `(char * __capability)(uintptr_t)cap;` | `cheri_bounds_set(cap, sub_len);` |
| **`C-SEC-023`** | `CWE-682` | `A08:2026` | हॉटपैच ट्रैम्पोलिन इनवेरिएंट | `mprotect(..., W+X); memcpy(...);` | `mprotect(..., R+X)` पुनर्स्थापित करें और फ़ॉलबैक दें |
| **`C-SEC-024`** | `CWE-1037` | `A08:2026` | स्पेक्युलेटिव बाउंड्स बाईपास (Spectre-v1) | `if (x < size) { y = arr2[arr1[x]*512]; }` | `if (x < size) { _mm_lfence(); y = ...; }` |
| **`C-SEC-025`** | `CWE-1037` | `A02:2026` | स्पेक्युलेटिव स्टोर बाईपास एवं कैश टाइमिंग | `out[i] = sbox[key[i]];` | `out[i] = constant_time_lookup(key[i]);` |
| **`C-SEC-026`** | `CWE-119` | `A08:2026` | eBPF सत्यापनकर्ता अपरिवर्तनीय और रजिस्टर सुरक्षा उल्लंघन | `eth = data; if (eth->proto) ...;` | `if ((void*)(data+sizeof(*eth)) > data_end) return 0;` |
| **`C-SEC-027`** | `CWE-862` | `A01:2026` | eBPF JIT विशेषाधिकार सीमा और स्थिरांक छिड़काव उल्लंघन | `bpf_probe_read(...); imm = 0x90909090;` | `if (!capable(CAP_BPF)) return -1; imm = (VAL ^ KEY);` |
| **`C-SEC-028`** | `CWE-208` | `A02:2026` | गैर-स्थिर-समय गुप्त प्रवाह और टाइमिंग लीक | `memcmp(computed_mac, expected_mac, len);` | `CRYPTO_memcmp(computed_mac, expected_mac, len);` |
| **`C-SEC-029`** | `CWE-1256` | `A02:2026` | भौतिक दोष इंजेक्शन और ग्लिच संवेदनशीलता | `if (verify_token(token) == SUCCESS) grant();` | `if ((t1 == SUCCESS) && (t2 == SUCCESS) && ((t1 ^ t2) == 0))` |
| **`C-SEC-030`** | `CWE-119` | `A04:2026` | गोपनीय वीएम अप्रमाणित पेज स्थिति और एन्क्लेव पलायन | `void *p = alloc_pages(1); *p;` / `vmmcall(priv);` | `pvalidate(vaddr, 0, 1); if (rc) abort();` / `swiotlb` |
| **`C-SEC-031`** | `CWE-294` | `A02:2026` | सत्यापन नॉनस रीप्ले और माप डाइवर्जेंस | `uint8_t n[64]={0}; snp_get_report(n, r);` | `getrandom(n, ...); if (memcmp(r->meas, golden)) ...` |
| **`C-SEC-032`** | `CWE-327` | `A02:2026` | पोस्ट-क्वांटम माइग्रेशन दोष और FIPS 203/204 पैरामीटर उल्लंघन | `RSA_generate_key_ex(...); if (c != c') return -1;` | `derive_hybrid_session_key(); mlkem_implicit_reject_select();` |
| **`C-SEC-033`** | `CWE-208` | `A02:2026` | लैटिस बहुपद NTT चर-समय मॉड्यूलर कमी टाइमिंग लीक | `if (val >= 3329) val -= 3329; if (r > 1664) r -= 3329;` | `val = ct_barrett_reduce_q3329(val); r = ct_centered_reduce(r);` |
| **`C-SEC-034`** | `CWE-200` | `A02:2026` | एन्क्लेव AEP नियंत्रित चैनल एड्रेस रिसाव | `if ((secret >> i) & 1) ...; sbox[secret];` | `enclave_oblivious_lookup_32(); ct_select(); scrub_fault_addr();` |
| **`C-SEC-035`** | `CWE-862` | `A05:2026` | TrustZone वर्ल्ड स्विच रजिस्टर और SMC रिसाव | `smc_return(); memcpy(sec, nw_buf, len);` | `trustzone_validate_ns_buffer(); trustzone_scrub_and_return();` |
| **`C-SEC-036`** | `CWE-754` | `A02:2026` | QKD सिफ्टिंग प्रोटोकॉल एवं QBER थ्रेशोल्ड बाईपास | `if (qber > 0.11) printf("Warning"); ...;` | `if (qber > 0.11) { memset_s(...); return -1; }` |
| **`C-SEC-037`** | `CWE-338` | `A02:2026` | फोटोनिक एन्ट्रापी स्रोत की पूर्वअनुमेयता | `sample_photonic_adc(raw); memcpy(pool, raw);` | `if (!sp80090b_check(raw)) abort(); toeplitz(...);` |
| **`C-SEC-038`** | `CWE-190` | `A08:2026` | न्यूरल वेट टेंसर डायमेंशन पूर्णांक ओवरफ्लो | `malloc(batch * ch * h * w * sizeof(float));` | `__builtin_mul_overflow(...) || checked_tensor_alloc()` |
| **`C-SEC-039`** | `CWE-862` | `A05:2026` | गैर-सुरक्षित एआई रनटाइम सैंडबॉक्स पलायन | `dlopen(custom_op, RTLD_NOW); memcpy(t->data,...);` | `verify_plugin_signature() && ai_sandbox_validate()` |
| **`C-SEC-040`** | `CWE-1256` | `A02:2026` | क्षणिक माइक्रोकॉड फॉल्ट इंजेक्शन संवेदनशीलता | `wrmsr; aesenc (...);` | `lfence; wrmsr; lfence; fault_canary_check();` |
| **`C-SEC-041`** | `CWE-1256` | `A02:2026` | BootROM ग्लिच विंडो जोखिम | `if (verify_sig() == 0) boot();` | `dual_rail_check() && step_counter == DONE` |
| **`C-SEC-042`** | `CWE-125` | `A08:2026` | GPU साझा मेमोरी वर्कग्रुप सीमा उल्लंघन एवं रेस | `__shared__ float s[64]; s[threadIdx.x] = in[tx];` | `if (tx < 64) { s[tx] = in[tx]; } __syncthreads();` |
| **`C-SEC-043`** | `CWE-200` | `A01:2026` | विषम संगणना उपसमूह डेटा अवशेष रिसाव | `wmma::mma_sync(c, uninit_frag, b, c);` | `wmma::fill_fragment(frag, 0.0f); cudaMemset(key,0);` |
| **`C-SEC-044`** | `CWE-682` | `A08:2026` | ZK कम-बाधित बहुपद विभाजन गेट भेद्यता | `Fr_div(&q, &a, &b); out = a * b;` | `assert(!Fr_isZero(&b)); cs->enforce(&a, &b, &out);` |
| **`C-SEC-045`** | `CWE-682` | `A08:2026` | प्रूवर विटनेस सुदृढ़ता दोष एवं बाधा असंक्रमण | `signal[i] = (val >> 4) & 1;` | `check_range(val, 64); cs->enforce(&bit, &1_sub, &0);` |
| **`C-SEC-046`** | `CWE-862` | `A01:2026` | eBPF LSM सुरक्षा हुक बाईपास एवं गैर-संसाधित रिटर्न कोड | `return EPERM; / dentry->d_name.name` | `return -EPERM; / bpf_d_path(&f->f_path, ...)` |
| **`C-SEC-047`** | `CWE-362` | `A04:2026` | कर्नेल क्रेडेंशियल म्यूटेशन रेस एवं टास्क स्ट्रक्चर एक्सेस | `task->cred->uid.val = 0; / lsm_capable` | `prepare_creds() / commit_creds() / &init_user_ns` |
| **`C-SEC-048`** | `CWE-200` | `A02:2026` | QKD सूचना समाधान रिसाव एवं सिंड्रोम दोष | `exchange_parity(p); / while(err);` | `ctx->leak_ir += 1; / pass < MAX_PASSES` |
| **`C-SEC-049`** | `CWE-338` | `A02:2026` | गोपनीयता प्रवर्धन Toeplitz मैट्रिक्स दोष एवं असंशोधित एन्ट्रापी | `seed[i] = rand(); / out = in;` | `qrng_read() / m <= n(1-h) - leak - 2s / memset_s` |
| **`C-SEC-050`** | `CWE-119` | `A04:2026` | गोपनीय एन्क्लेव मेमोरी क्लोकिंग जोखिम | `service_page(regs->cr2); vmmcall();` | `if (!is_private_gpa(cr2) || !rmp_check(cr2)) abort();` |
| **`C-SEC-051`** | `CWE-682` | `A04:2026` | हाइपरवाइज़र GPA एलियासिंग दोष | `gpa | (1ULL << 51); pvalidate(...);` | `gpa | (1ULL << (phys_bits - 1)); SIZEMISMATCH split` |
| **`C-SEC-052`** | `CWE-129` | `A08:2026` | न्यूरल कर्नेल औपचारिक सीमा निश्चर उल्लंघन | `for (h=0; h<H; h+=stride) out[h*W+w] = ...;` | `assert(stride <= MAX_STRIDE); assert(idx < cap);` |
| **`C-SEC-053`** | `CWE-862` | `A01:2026` | टेंसर निष्पादन गैर-हस्तक्षेप विफलता एवं कार्यक्षेत्र दोष | `static float scratchpad[1024]; kernel(in, out);` | `restrict pointers / assert(is_disjoint(in, out));` |
| **`C-SEC-054`** | `CWE-319` | `A02:2026` | हार्डवेयर बस क्रिप्टोग्राफिक अवरोधन एवं छेड़छाड़ जोखिम | `spi_sync(dev, &plain_key_msg); rot_recv_frame(f);` | `spdm_secured_message(); hmac_verify(); seq_num > last_seq` |
| **`C-SEC-055`** | `CWE-345` | `A08:2026` | TPM 2.0 कमांड स्थिति असंतुलन एवं Quote रीप्ले दोष | `Esys_Quote(ctx, h, static_nonce); /* no FlushContext */` | `Esys_VerifySignature(); Esys_PolicyAuthorize(); Esys_FlushContext();` |
| **`C-SEC-056`** | `CWE-326` | `A02:2026` | स्टेटफुल हैश-आधारित हस्ताक्षर OTS कुंजी पुन: उपयोग एवं काउंटर थकावट | `lms_sign(priv, msg, len, 0); key->q++;` | `if (key->q >= (1ULL << key->h)) return -1; reserved_q = key->q++;` |
| **`C-SEC-057`** | `CWE-362` | `A04:2026` | स्टेटफुल हस्ताक्षर स्थिति निरंतरता गैर-परमाणु फ्लश रेस खतरा | `key->q++; return sig; / fopen("state", "w");` | `pthread_mutex_lock(); commit_state_atomic_fsync(); pthread_mutex_unlock();` |
| **`C-SEC-058`** | `CWE-662` | `A04:2026` | CXL कोहेरेंट मेमोरी कैश अमान्यीकरण बाईपास एवं डायरेक्टरी स्थिति रिसाव | `cxl_mem_write(dev, addr, val, len); cxl_dev_bias_flip(dev, BIAS_DEV);` | `_mm_clwb(addr); _mm_sfence(); cxl_cache_invalidate(); cxl_drain_transactions();` |
| **`C-SEC-059`** | `CWE-320` | `A02:2026` | PCIe IDE लिंक सत्र कुंजी असंतुलन एवं अनएन्क्रिप्टेड साइडबैंड दोष | `pcie_ide_key_refresh(stream, key, epoch); pcie_send_sideband(...);` | `pcie_ide_pause_stream(); pcie_ide_drain_stream(); cxl_ide_constant_time_memcmp();` |
| **`C-SEC-060`** | `CWE-319` | `A02:2026` | CV-QKD स्थानीय थरथरानवाला तीव्रता छेड़छाड़ दोष | `bhd_read_lo(lo_power); photodiode_sample();` | `if (fabs(lo - lo_ref)/lo_ref > 0.05) abort(); calibrate_pilot_phase();` |
| **`C-SEC-061`** | `CWE-326` | `A02:2026` | फोटोनिक होमोडाइन क्वाड्रैचर अतिरिक्त शोर सीमा उल्लंघन | `calc_excess_noise(&xi); raw_var = var_x;` | `if (xi > XI_MAX_NULL_KEY) return -1; snu_norm = raw_var / N0; assert(snu_norm >= 1.0);` |
| **`C-SEC-062`** | `CWE-319` | `A02:2026` | UCIe चिपलेट लिंक अनएन्क्रिप्टेड Flit, रीप्ले एवं युग रोलओवर | `ucie_configure_link(0); ucie_send_flit(hdr, seq);` | `ucie_enable_aes_gcm_link(UCIE_FLIT_256B); ucie_verify_flit_replay();` |
| **`C-SEC-063`** | `CWE-345` | `A07:2026` | मल्टी-डाई प्रमाणीकरण बाईपास, असुरक्षित DMA एवं खुला डिबग फ़्यूज़ | `if (accept_die()) set_dma_aperture(ALL);` | `spdm_verify_dice_chain(); lock_die_debug_fuses();` |
| **`C-SEC-064`** | `CWE-190` | `A03:2026` | न्यूरोमॉर्फिक स्पाइक विभव ओवरफ्लो एवं रेफ्रैक्टरी बाईपास दोष | `v_mem += weight * spike; if (v_mem >= V_TH) emit();` | `if (refractory > 0) return; __builtin_add_overflow(...); v_mem = V_RESET;` |
| **`C-SEC-065`** | `CWE-399` | `A02:2026` | सिनैप्टिक मेमरिस्टर चालकता बहाव एवं STDP अनबाउंडेड अद्यतन दोष | `g = read_raw(); apply_pulse(); w += delta_w;` | `g = crossbar_drift_compensate(); program_and_verify(); w = clamp(w);` |

---

## 3. स्थापना एवं उपयोग विधि

### 3.1. CLI कमांड

```bash
# रिपॉजिटरी क्लोन करें
git clone https://github.com/WebSec-Nexus/c-vulncore.git
cd c-vulncore

# वर्तमान निर्देशिका का ऑडिट करें
node bin/c-vulncore.mjs scan .

# compile_commands.json का उपयोग करके सम्पूर्ण प्रोजेक्ट स्कैन
node bin/c-vulncore.mjs -p build/compile_commands.json --format sarif -o results.sarif

# LLVM IR (.ll) या बिटकोड (.bc) के साथ क्रॉस-सत्यापन
node bin/c-vulncore.mjs scan . --ir build/output.ll --cross-verify

# WebAssembly बाइनरी (.wasm) या .wat मॉड्यूल का ऑडिट
node bin/c-vulncore.mjs scan . --wasm dist/app.wasm --cross-verify

# पाथ-सेंसिटिव SMT फॉर्मल वेरिफिकेशन चलाएं और गणितीय प्रमाण प्रिंट करें
node bin/c-vulncore.mjs scan . --formal --smt-dump

# कवरेज-निर्देशित डिफरेंशियल फ़ज़िंग चलाएं और C PoC हार्नेस उत्पन्न करें
node bin/c-vulncore.mjs scan . --fuzz --fuzz-iterations 200 --poc-dir ./fuzz_pocs

# Clang/GCC AddressSanitizer (ASan) क्रैश डंप लॉग्स सहसंबंधित करें
node bin/c-vulncore.mjs scan . --asan-log ./asan_crash.log

# OASIS SARIF 2.1.0 मानक प्रारूप में निर्यात करें
node bin/c-vulncore.mjs scan . --format sarif --output results.sarif

# कार्यकारी Markdown रिपोर्ट बनाएं
node bin/c-vulncore.mjs scan . --format markdown --output report.md

# शोषण क्षमता ट्राइएज और कॉल ग्राफ विश्लेषण चलाएं
node bin/c-vulncore.mjs scan . --triage --call-graph

# P1 स्तर के जोखिम पाए जाने पर CI को रोकें
node bin/c-vulncore.mjs scan . --triage --min-exploitability 7.5 --fail-on-triage p1

# High या Critical भेद्यता होने पर त्रुटि कोड 1 के साथ बाहर निकलें
node bin/c-vulncore.mjs scan . --fail-on high

# ARMv8.5-A MTE और CHERI के लिए हार्डवेयर-असिस्टेड मेमोरी सुरक्षा ऑडिट
node bin/c-vulncore.mjs scan . --hardware

# हार्डवेयर ऑडिट को ARMv8.5-A MTE या CHERI कैपेबिलिटीज पर केंद्रित करें
node bin/c-vulncore.mjs scan . --mte
node bin/c-vulncore.mjs scan . --cheri

# स्वचालित इन-मेमोरी हॉटपैच संश्लेषित करें और C स्टब्स व हेक्स डिफ निर्यात करें
node bin/c-vulncore.mjs scan . --patch --patch-arch x86_64 --patch-out ./patches

# ट्रैम्पोलिन सुरक्षा इनवेरिएंट्स के लिए बाइनरी हॉटपैच विनिर्देश सत्यापित करें
node bin/c-vulncore.mjs --hotpatch-verify ./patches/hotpatch_manifest.json

# लिनक्स कर्नेल eBPF बाइटकोड सत्यापनकर्ता और JIT सुरक्षा ऑडिट चलाएं
node bin/c-vulncore.mjs scan . --ebpf

# विशेष रूप से eBPF पैकेट सीमा, स्टैक सीमा और रजिस्टर सुरक्षा का ऑडिट करें
node bin/c-vulncore.mjs scan . --ebpf-verifier

# विशेष रूप से eBPF JIT विशेषाधिकार सीमा और स्थिरांक ब्लाइंडिंग का ऑडिट करें
node bin/c-vulncore.mjs scan . --ebpf-jit

# क्रिप्टोग्राफिक स्थिर-समय और दोष इंजेक्शन सुरक्षा ऑडिट चलाएं
node bin/c-vulncore.mjs scan . --crypto

# विशेष रूप से स्थिर-समय गुप्त प्रवाह और टाइमिंग लीक का ऑडिट करें
node bin/c-vulncore.mjs scan . --constant-time

# DFA ग्लिच संवेदनशीलता का ऑडिट करें और भौतिक दोष इंजेक्शन का अनुकरण करें
node bin/c-vulncore.mjs scan . --fault-injection --glitch-simulate
# हाइपरवाइजर-स्तरीय गोपनीय कंप्यूटिंग और मेमोरी अलगाव सुरक्षा ऑडिट चलाएं
node bin/c-vulncore.mjs scan . --confidential

# विशेष रूप से AMD SEV-SNP PVALIDATE या Intel TDX पेज स्वीकृति स्थितियों का ऑडिट करें
node bin/c-vulncore.mjs scan . --page-state

# रिमोट सत्यापन नॉनस ताजगी और माप अखंडता का ऑडिट करें
node bin/c-vulncore.mjs scan . --attestation --enclave-type sev-snp

# पोस्ट-क्वांटम क्रिप्टोग्राफी (PQC) और लैटिस पैरामीटर सुरक्षा ऑडिट चलाएं
node bin/c-vulncore.mjs scan . --pqc

# PQC माइग्रेशन और शास्त्रीय क्रिप्टो एल्गोरिदम के अप्रचलन का विशेष रूप से ऑडिट करें
node bin/c-vulncore.mjs scan . --pqc-migration

# लैटिस बहुपद NTT साइड-चैनल और चर-समय मॉड्यूलर कमी शाखाओं का ऑडिट करें
node bin/c-vulncore.mjs scan . --lattice-ntt --pqc-scheme ml-kem

# एन्क्लेव क्षणिक निष्पादन और नियंत्रित चैनल साइड-चैनल ऑडिट चलाएं
node bin/c-vulncore.mjs scan . --enclave

# विशेष रूप से Intel SGX / एन्क्लेव AEP पता रिसाव और पेज फॉल्ट चैनलों का ऑडिट करें
node bin/c-vulncore.mjs scan . --aep-leakage

# विशेष रूप से ARM TrustZone SMC विश्व संक्रमण रजिस्टर अवशेष और गैर-सुरक्षित बफर सीमाओं का ऑडिट करें
node bin/c-vulncore.mjs scan . --trustzone-smc --enclave-model trustzone
# क्वांटम कुंजी वितरण (QKD) और फोटोनिक एन्ट्रापी ऑडिट चलाएं
node bin/c-vulncore.mjs scan . --qkd

# विशेष रूप से QKD सिफ्टिंग प्रोटोकॉल और QBER सीमा अभिकथन का ऑडिट करें
node bin/c-vulncore.mjs scan . --qber-check --qkd-protocol bb84

# ऑप्टिकल एन्ट्रापी स्रोत और NIST SP 800-90B निरंतर स्वास्थ्य परीक्षण का ऑडिट करें
node bin/c-vulncore.mjs scan . --photonic-health

# औपचारिक रूप से सत्यापित न्यूरल वेट्स और एआई मॉडल सैंडबॉक्सिंग सुरक्षा ऑडिट चलाएं
node bin/c-vulncore.mjs scan . --neural

# टेंसर डायमेंशन पूर्णांक ओवरफ्लो और क्वांटाइजेशन स्ट्राइड दोषों का समर्पित ऑडिट
node bin/c-vulncore.mjs scan . --tensor-overflow

# एआई रनटाइम सैंडबॉक्स पलायन, कस्टम ऑपरेटर लोडिंग और होस्ट मेमोरी सीमाओं का ऑडिट
node bin/c-vulncore.mjs scan . --ai-sandbox

# माइक्रोकॉड हार्डवेयर फॉल्ट इंजेक्शन और एम्बेडेड BootROM ग्लिच ऑडिट चलाएं
node bin/c-vulncore.mjs scan . --microcode

# क्षणिक माइक्रोकॉड निर्देश स्किपिंग और MSR अनुक्रमों का समर्पित ऑडिट
node bin/c-vulncore.mjs scan . --microcode-fuzz

# एम्बेडेड BootROM सिंगल-चेक गेट्स और फ्यूज लूप्स का समर्पित ऑडिट
node bin/c-vulncore.mjs scan . --bootrom-glitch

# एआई फ्रेमवर्क के अनुसार न्यूरल सुरक्षा ऑडिट फ़िल्टर करें (onnx, gguf, tensorrt, tflite, all)
node bin/c-vulncore.mjs scan . --neural --ai-framework onnx

# GPU शेडर मेमोरी सीमाएं एवं विषम संगणना ऑडिट
node bin/c-vulncore.mjs scan . --gpu

# GPU साझा मेमोरी सीमाएं एवं बैंक संघर्ष विशेष ऑडिट
node bin/c-vulncore.mjs scan . --gpu-bounds

# सबग्रुप कोऑपरेटिव मैट्रिक्स एवं ताना-शफ़ल (warp shuffle) अवशिष्ट रिसाव ऑडिट
node bin/c-vulncore.mjs scan . --subgroup-leak

# शून्य-ज्ञान (ZK) सर्किट का औपचारिक ऑडिट
node bin/c-vulncore.mjs scan . --zk

# कम-बाधित गेट्स एवं प्रूवर विटनेस सुदृढ़ता का ऑडिट
node bin/c-vulncore.mjs scan . --zk-constraints --zk-witness

# eBPF LSM सुरक्षा सीमाएं एवं कर्नेल हुक ऑडिट
node bin/c-vulncore.mjs scan . --ebpf-lsm

# कर्नेल क्रेडेंशियल म्यूटेशन एवं क्षमता जांच का ऑडिट
node bin/c-vulncore.mjs scan . --kernel-cred --lsm-hook bpf_lsm_capable

# QKD Cascade/LDPC त्रुटि समाधान रिसाव और सिंड्रोम दोषों का ऑडिट
node bin/c-vulncore.mjs scan . --qkd-reconciliation

# Toeplitz हैश मैट्रिक्स, लेफ्टओवर हैश लेम्मा सीमाएं और कुंजी बफर मिटाने का ऑडिट
node bin/c-vulncore.mjs scan . --privacy-amplification

# न्यूरल ऑपरेटर कर्नेल की सीमाबद्ध स्ट्राइड, SMT क्षमता इनवेरिएंट और टेंसर गैर-हस्तक्षेप का ऑडिट
node bin/c-vulncore.mjs scan . --neural-kernel --tensor-sandbox

# हार्डवेयर रूट-ऑफ-ट्रस्ट (RoT) SPI/I3C बस क्रिप्टोग्राफिक इंटरसेप्शन और TPM 2.0 स्टेट मशीन ऑडिट चलाएं
node bin/c-vulncore.mjs scan . --rot

# SPI/I3C बस फ्रेमिंग एवं एंटी-रीप्ले या TPM 2.0 कमांड स्थिति का समर्पित ऑडिट
node bin/c-vulncore.mjs scan . --bus-crypto --rot-protocol spi
node bin/c-vulncore.mjs scan . --tpm-state

# क्वांटम-प्रतिरोधी स्टेटफुल हैश-आधारित हस्ताक्षर (LMS/XMSS) सुरक्षा ऑडिट चलाएं
node bin/c-vulncore.mjs scan . --shs

# OTS कुंजी पुन: उपयोग या स्थिति निरंतरता का समर्पित ऑडिट
node bin/c-vulncore.mjs scan . --ots-reuse --shs-scheme lms
node bin/c-vulncore.mjs scan . --state-persistence

# हार्डवेयर PCIe CXL कोहेरेंट मेमोरी एवं लिंक एन्क्रिप्शन सुरक्षा ऑडिट चलाएं
node bin/c-vulncore.mjs scan . --cxl

# CXL कैश अमान्यीकरण या PCIe IDE लिंक कुंजी रोलओवर का समर्पित ऑडिट
node bin/c-vulncore.mjs scan . --cxl-cache --cxl-protocol cxl.cache
node bin/c-vulncore.mjs scan . --pcie-ide

# सतत-परिवर्तनीय क्वांटम कुंजी वितरण (CV-QKD) सुरक्षा ऑडिट निष्पादित करें
node bin/c-vulncore.mjs scan . --cv-qkd

# विशेष रूप से स्थानीय थरथरानवाला (LO) तीव्रता मॉनिटर या अतिरिक्त शोर सीमा पर ध्यान केंद्रित करें
node bin/c-vulncore.mjs scan . --lo-monitor
node bin/c-vulncore.mjs scan . --excess-noise

# सिलिकॉन डाई-टू-डाई (Die-to-Die) UCIe चिपलेट इंटरकनेक्ट एन्क्रिप्शन और डाई प्रमाणीकरण ऑडिट चलाएं
node bin/c-vulncore.mjs scan . --ucie

# विशेष रूप से UCIe Flit लिंक एन्क्रिप्शन/रीप्ले (`C-SEC-062`) या SPDM/DICE डाई प्रमाणीकरण एवं DMA अपर्चर (`C-SEC-063`) का ऑडिट करें
node bin/c-vulncore.mjs scan . --ucie-link --ucie-protocol pcie
node bin/c-vulncore.mjs scan . --die-attestation

# न्यूरोमॉर्फिक स्पाइक वजन इनवेरिएंट एवं एनालॉग मेमरिस्टर चालकता बहाव सुरक्षा ऑडिट चलाएं
node bin/c-vulncore.mjs scan . --neuromorphic

# LIF स्पाइक विभव ओवरफ्लो (`C-SEC-064`) या मेमरिस्टर बहाव एवं STDP (`C-SEC-065`) पर केंद्रित ऑडिट
node bin/c-vulncore.mjs scan . --spike-overflow --neuromorphic-model lif
node bin/c-vulncore.mjs scan . --memristor-drift
```

### 3.2. प्रोग्रामेटिक API उपयोग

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
  microcode: true,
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

// OASIS SARIF 2.1.0 JSON रिपोर्ट उत्पन्न करें
const sarifJson = formatSarifReport(results.allFindings);
```

### 3.3. रीयल-टाइम लैंग्वेज सर्वर (LSP)

```bash
node bin/c-vulncore.mjs lsp
```

विस्तृत सेटअप के लिए [संपादक एकीकरण मार्गदर्शिका](../../editors/README.md) देखें।

---

## 4. सत्यापन एवं परीक्षण

`c-vulncore` को सभी 63 कोर सुरक्षा नियमों के तहत **409 यूनिट और एकीकरण परीक्षणों** द्वारा सत्यापित किया गया है, जो 100% पहचान दर और 0 गलत सकारात्मक परिणाम सुनिश्चित करता है:

```bash
npm test
npm run check:local
```

---

## 5. लाइसेंस

MIT लाइसेंस। अधिक जानकारी के लिए [LICENSE-MIT](../../LICENSE-MIT) देखें।  
कॉपीराइट (c) 2026 WebSec-Nexus.
