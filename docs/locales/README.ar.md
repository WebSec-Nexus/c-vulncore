# c-vulncore (الوثائق باللغة العربية)

[![CI](https://img.shields.io/badge/CI-passing-brightgreen.svg)](#)
[![Version](https://img.shields.io/badge/version-4.6.0-blue.svg)](../../package.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../../LICENSE-MIT)
[![Node.js](https://img.shields.io/badge/node-%3E%3D18.0.0-informational.svg)](../../package.json)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-success.svg)](../../package.json)
[![OWASP 2026 Compliant](https://img.shields.io/badge/OWASP%20Top%2010-2026%20Compliant-orange.svg)](#)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0%20OASIS-purple.svg)](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning)

> **محرك مؤسسي لاختبار أمان التطبيقات الثابت (SAST) على شجرة الصرف المجردة (AST) للغات C/C++ (C11/C23, C++20)، وتدقيق سلاسل الإمداد (SCA) لحزم `vcpkg`/`Conan`/`CMake`، والتحقق المتبادل لـ LLVM IR/WebAssembly، والتحقق الشكلي لثوابت SMT، ومحرك اختبار الأمان التفاضلي (Differential Fuzzing)، ومحرك أمان الذاكرة بمساعدة العتاد (ARMv8.5-A MTE / CHERI)، ومُركِّب التعديل الثنائي للرقع الفورية في الذاكرة (Hotpatch Synthesizer)، وتدقيق التخمين المعماري الدقيق، ومدقق eBPF JIT لنواة لينكس، ومحرك التحقق التشفيري للوقت الثابت (Constant-Time) وحقن الأعطال (Fault Injection)، والحوسبة السرية على مستوى المشرف الآلي (AMD SEV-SNP, Intel TDX, ARM CCA)، وتشفير ما بعد الكم (PQC: ML-KEM, ML-DSA, SLH-DSA)، وتدقيق التنفيذ العابر والقنوات الجانبية للجيوب، وتوزيع المفاتيح الكمومية (QKD) والإنتروبيا الفوتونية، وأوزان الشبكات العصبية الموثقة وعزل نماذج الذكاء الاصطناعي، وحقن أعطال الرمز الدقيق (Microcode)، وتدقيق ذاكرة برامج تظليل GPU، وقيود دوائر ZK، وحدود أمان eBPF LSM، وثوابت أخطاء صفحات الجيوب المعمارية وتخفي الذاكرة، والتوليف الشكلي للنواة العصبية وبيئة عزل تنفيذ الموترات الموثقة، ومحرك اعتراض تشفير ناقل SPI/I3C لجذر الثقة المادي (Hardware RoT) ومدقق حالة أوامر TPM 2.0 & مدقق معلمات وإعادة استخدام مفاتيح التوقيع الرقمي القائم على الحالة والمقاوم للكم (LMS/XMSS) & مدقق تلوث ذاكرة التخزين المؤقت المتسقة لـ PCIe CXL وتشفير الروابط & مدقق ضوضاء الطور والمذبذب المحلي لتوزيع المفاتيح الكمومية للمتغير المستمر (CV-QKD) & محرك التحقق من تشفير التوصيل البيني للشرائح الفرعية السيليكونية Die-to-Die UCIe ومصادقة الرقائق & محرك التحقق من ثوابت أوزان إشارات المشابك العصبية الاصطناعية وانحراف موصلية الميمريستور التناظري المستقل**  
> مبني بالكامل على Node.js ESM مع **صفر تبعيات تشغيل خارجية (Zero Dependencies)**.

---

## 🌐 Language Documentation / التوثيق متعدد اللغات

<details open>
<summary><b>Select Language / اختيار اللغة</b></summary>

| Language | Document | Language | Document |
|---|---|---|---|
| 🇬🇧 **English** (Default) | [README.md](../../README.md) | 🇰🇷 **한국어 (Korean)** | [README.ko.md](README.ko.md) |
| 🇯🇵 **日本語 (Japanese)** | [README.ja.md](README.ja.md) | 🇨🇳 **简体中文 (Chinese)** | [README.zh-CN.md](README.zh-CN.md) |
| 🇪🇸 **Español (Spanish)** | [README.es.md](README.es.md) | 🇫🇷 **Français (French)** | [README.fr.md](README.fr.md) |
| 🇩🇪 **Deutsch (German)** | [README.de.md](README.de.md) | 🇷🇺 **Русский (Russian)** | [README.ru.md](README.ru.md) |
| 🇸🇦 **العربية (Arabic)** | [README.ar.md](README.ar.md) | 🇮🇳 **हिन्दी (Hindi)** | [README.hi.md](README.hi.md) |

</details>

---

## 1. نظرة عامة والمبادئ الأساسية

تشكل لغتا C و C++ الركيزة الأساسية لأنظمة التشغيل، وأنظمة نواة Linux الفرعية، وحزم الشبكات السريعة، وخوادم الويب (Nginx, Envoy)، ومحركات التشفير (OpenSSL). يعود أكثر من 70% من الثغرات الأمنية الحرجة في البرمجيات الأصلية إلى فشل أمان الذاكرة.

يوفر `c-vulncore` تحليلاً ثابتاً فائق السرعة ومستقلاً تماماً عن بيئات المترجمات (`clang`/`gcc`/`msvc`) مع تدقيق شامل لسلاسل إمداد حزم C/C++:

1. **صفر تبعيات خارجية (Zero Dependencies)**: مبني حصرياً باستخدام وحدات Node.js المدمجة (`fs`, `path`, `crypto`, `node:test`).
2. **معالج أولي ومحلل Pratt AST مخصص**: يتعامل مع التوجيهات `#include` والماكرو والشروط والمؤشرات و C++20 `concept` والروتينات المساعدة.
3. **آلة حالات دورة حياة المؤشرات وتدفق الذاكرة**: تتبع حالات المؤشرات (`ALLOCATED`, `FREED`, `NULL_CHECKED`, `SAFE_NULL`, `TAINTED_LENGTH`, `MOVED`, `ESCAPED_RAW`).
4. **65 قاعدة أمان أساسية (متوافقة مع معيار OWASP Top 10 لعام 2026)**: اكتشاف طفحان الذاكرة المؤقتة، واستخدام المؤشر بعد التحرير (UAF)، والتحرير المزدوج، وسلاسل التنسيق، وهروب المؤشرات الذكية، والاستخدام بعد النقل (move)، وتعارضات نواة Linux، وحدود eBPF، وانتهاكات حدود المصفوفات المثبتة بـ SMT، وانحرافات انهيار اختبار الأمان التفاضلي، وعدم تزامن وسوم ARMv8.5-A MTE، وفقدان أصل قدرات CHERI، وانتهاكات ثوابت ترامبولين الرقع الفورية (Hotpatch Trampoline)، وتسريبات القنوات الجانبية الناتجة عن التخمين المعماري الدقيق (Spectre-v1، Spectre-v4)، وحدود امتيازات eBPF/JIT، وتدفقات الأسرار غير الثابتة زمنياً (مؤشرات التوقيت)، وقابلية التأثر بالحقن الفيزيائي للأعطال وخلل DFA، وعيوب عزل الذاكرة في الحوسبة السرية (AMD SEV-SNP PVALIDATE, قبول صفحات Intel TDX, وتكرار nonce)، وعيوب الانتقال إلى تشفير ما بعد الكم (PQC)، وتوزيع المفاتيح الكمومية (QKD) وتصحيح الأخطاء وتضخيم الخصوصية عبر مصفوفات Toeplitz، والشبكات العصبية والذكاء الاصطناعي، وخلل الرمز الدقيق و BootROM، وحدود ذاكرة برامج تظليل GPU، وأنظمة قيود ZK، وحدود أمان eBPF LSM وتعديل بيانات اعتماد النواة، وثوابت أخطاء صفحات الجيوب المعمارية وتخفي الذاكرة وعيوب استعارة عناوين GPA، وعيوب التوليف الشكلي للنواة العصبية وبيئة عزل تنفيذ الموترات، وعيوب اعتراض تشفير ناقل SPI/I3C لجذر الثقة المادي وحالة أوامر TPM 2.0 (`C-SEC-054`, `C-SEC-055`)، وعيوب إعادة استخدام مفاتيح OTS واستدامة الحالة في التوقيع الرقمي القائم على الحالة (LMS/XMSS) (`C-SEC-056`, `C-SEC-057`)، وتلوث ذاكرة التخزين المؤقت المتسقة لـ PCIe CXL وتشفير الروابط (`C-SEC-058`, `C-SEC-059`)، وعيوب ضوضاء الطور والمذبذب المحلي في توزيع المفاتيح الكمومية للمتغير المستمر (CV-QKD) (التلاعب غير المراقب بقدرة المذبذب المحلي، وقص تشبع الثنائيات الضوئية المتجانسة المتوازنة، وانجراف طور النغمة الدليلية غير المعوض، والمعايرة الثابتة/المضمنة لوحدة ضوضاء الطلقة، وإهمال عتبة إيقاف الضوضاء الفائضة، وسعة استخلاص المفتاح السري المقاربة السالبة) (`C-SEC-060`, `C-SEC-061`)، وعيوب تشفير التوصيل البيني للشرائح الفرعية السيليكونية Die-to-Die UCIe ومصادقة الرقائق (نقل إطارات Flit عبر نافذة الشريحة الفرعية دون تشفير، واستنفاد عداد التسلسل/IV دون تدوير حقبة المفاتيح، وإهمال التحقق من MAC للإطارات الواردة ونافذة منع إعادة التشغيل المنزلقة، وتجاوز التحقق من سلسلة شهادات SPDM/DICE متعددة الرقائق، وإهمال قناع Die-ID لنافذة DMA عبر الشرائح الفرعية، وفتح تصحيح أخطاء العتاد JTAG/DCI غير المصادق عليه متجاوزاً صمامات الأمان) (`C-SEC-062`, `C-SEC-063`)، وعيوب ثوابت أوزان إشارات المشابك العصبية وانحراف موصلية الميمريستور التناظري (تجاوز سعة الأعداد الصحيحة لجهد غشاء LIF/ALIF في الشبكات العصبية النبضية، وتجاوز العد التنازلي لفترة الجموح، وإهمال إعادة ضبط جهد الغشاء بعد النبضة، وتجاوز سعة تكميم أوزان المشابك العصبية، وإهمال معايرة الانحراف الزمني لموصلية مصفوفة الميمريستور التناظري، وانهيار نسبة حالتي HRS/LRS، وإهمال نبضات البرمجة المغلقة للكتابة والتحقق، وتحديثات الأوزان غير المقيدة في اللدونة المعتمدة على توقيت النبضات STDP).
5. **محرك SCA متعدد البيانات الوصفية**: تدقيق `vcpkg.json` و `conanfile.txt` و `conan.lock` و CMake `FetchContent_Declare`/`find_package`.
6. **دعم قاعدة تجميع Clang / CMake**: فحص شامل للمشاريع عبر `compile_commands.json`.
7. **محرك درجات FIRST CVSS v3.1 الرياضي الدقيق**: حساب دقيق للدرجات مع وبدون تغيير النطاق.
8. **بروتوكول خادم اللغة في الوقت الفعلي (LSP 3.17)**: خادم مدمج عبر stdio يوفر تشخيصات فورية داخل المحرر وتلميحات غنية وإصلاحات سريعة بنقرة واحدة في VS Code و Neovim و Helix.
9. **توقع قابلية الاستغلال المدعوم بالذكاء الاصطناعي والتصنيف الذكي للأولويات**: بناء تلقائي لمخطط استدعاء الدوال عبر الإجراءات (Call Graph) لشجرة AST، وتحليل BFS لأقصر مسار للوصول من نقاط الدخول (`main`، وروتينات النواة، ومستمعي المقابس)، واحتساب درجات قابلية الاستغلال وتصنيفها في 4 مستويات (`P1-Immediate` إلى `P4-Dead Code`).
10. **التمثيل الوسيط متعدد الأهداف (IR) والرفع الثنائي**: معالجة أصلية لتعليمات SSA في نصوص LLVM IR (`.ll`) وبايتكود (`.bc`) وتدقيق بيئات الذاكرة الخطية في WebAssembly (`.wasm`/`.wat`) مع تحقق متبادل تلقائي للرموز الثنائية (`CONFIRMED_IN_IR`, `OPTIMIZED_OUT_IN_IR`, `BINARY_ONLY`).
11. **محلل ثوابت SMT الشكلي الحساس للمسار (Formal Verification)**: محلل SMT نقي في Node.js لحساب بريسبيرغر الخطي للأعداد الصحيحة (QF_LIA)، وتراكم شروط المسار، والتحقق الرياضي من حدود المصفوفات وتوليد نماذج الأمثلة المضادة.
12. **اختبار الأمان التفاضلي وأوراكل الانهيار (Differential Fuzzing & Crash Oracle)**: مُركِّب عينات مدفوع بالتغطية في الذاكرة (أرقام صحيحة حدية، سلاسل تنسيق، طفحان الذاكرة، حزم فواصل)، وربط آثار انهيار أدوات الفحص AddressSanitizer (ASan) و UndefinedBehaviorSanitizer (UBSan)، واكتشاف انحرافات التنفيذ، وتوليد حزم إثبات المفهوم (PoC) بلغة C قابلة للتجميع تلقائياً.
13. **أمان الذاكرة بمساعدة العتاد (MTE و CHERI)**: تحقق شكلي واستاتيكي نقي في Node.js لمحاذاة حبيبات 16 بايت في ARMv8.5-A MTE، والتحكم في عناوين العمليات الموسومة (`PR_SET_TAGGED_ADDR_CTRL`)، وتثبيت وسوم التخصيص (`__arm_mte_set_tag`)، بالإضافة إلى الرتابة والحفاظ على الأصل وحدود قدرات 128 بت في CHERI.
14. **إعادة الكتابة الثنائية في الذاكرة ومُركِّب الرقع الفورية المؤتمت**: ترميز مجموعات التعليمات في Node.js نقي لمعماريات x86_64 و ARM64 و WebAssembly، وإنشاء فجوات تحويل مسار الترامبولين (Detour Caves) غير التعطيلية مع الحفاظ الكامل على سجلات المعالج ومسارات احتياطية للأخطاء، وإعادة كتابة البايتات التبادلية في الذاكرة مع التحقق عبر CRC32/SHA-256، وسجلات التراجع الذري، وتوليد نصوص برمجية بلغة C للرقع الفورية قابلة للتجميع.
15. **تدقيق التخمين المعماري الدقيق والقنوات الجانبية (Spectre/Meltdown)**: اكتشاف استاتيكي نقي في Node.js لأدوات تجاوز فحص الحدود Spectre-v1 (`if (x < size) { y = arr2[arr1[x] * 512]; }`)، والتحقق من حواجز تسلسل التخمين (`_mm_lfence()`, `csdb`, `array_index_nospec()`)، وتسريبات توقيت خطوط الذاكرة المخبأة في جداول التشفير/S-box، ومخاطر تجاوز التخزين التخميني (SSB / Spectre-v4).
16. **مدقق كود بايت eBPF المستقل لنواة لينكس وأمان JIT**: تفسير تجريدي نقي عبر Node.js يحاكي مدقق BPF لنواة لينكس (`kernel/bpf/verifier.c`)، وحالات المسجلات (`r0`-`r10`)، وحدود المكدس البالغة 512 بايت، واكتشاف الوصول غير المحاذي، والتحقق من حدود الحزم بالنسبة إلى `data_end`، وتعمية الثوابت (`BPF_JIT_BLIND_CONSTANTS`)، وتدقيق حدود الامتيازات.
17. **التحقق الشكلي الاستاتيكي من الوقت الثابت للتشفير وحقن الأعطال (DFA)**: اكتشاف استاتيكي نقي عبر Node.js لأوراكل التوقيت في مقارنات المخازن المؤقتة متغيرة الوقت (OpenSSL/libsodium `memcmp`)، وحلقات الخروج المبكر والتفرعات المعتمدة على الأسرار، مدمجاً مع محاكاة أعطال التحليل التفاضلي للأعطال (DFA)، واكتشاف بوابات القرار ذات الفحص الأحادي، والتحقق من حالات هامينغ متعددة البتات، والحماية ضد أعطال RSA-CRT Bellcore.
18. **التحقق الاستاتيكي من الحوسبة السرية وعزل الذاكرة على مستوى المشرف الآلي (Hypervisor)**: تحقق استاتيكي نقي عبر Node.js من صحة حالة صفحة جدول التعيين العكسي (RMP) لـ AMD SEV-SNP (`pvalidate()`), وقبول ذاكرة GPA الخاصة بـ Intel TDX (`TDG_MEM_PAGE_ACCEPT`), وواجهة خدمات Realm لـ ARM CCA (`rsi_ipa_state_set`), واكتشاف خلط مؤشرات الذاكرة المشتركة/الخاصة في استدعاءات hypercall للمضيف، وتدقيق نزاهة قياسات وإعادة إرسال أرقام nonce للشهادة عن بعد (Remote Attestation).
19. **تدقيق تشفير ما بعد الكم (PQC) والتحقق الاستاتيكي من معلمات الشبيكة**: كشف استاتيكي نقي عبر Node.js للتحذير من استخدام البدائيات الكلاسيكية غير الهجينة للمفتاح العام (RSA/ECDSA/DH)، والتحقق من توافق معلمات FIPS 203 ML-KEM ($q=3329, k \in \{2,3,4\}$)، والرفض الضمني للوقت الثابت (Implicit Rejection) عند فشل فك التغليف، والتحقق من حدود معيار اللانهاية لمتجهات توقيع FIPS 204 ML-DSA ($\|z\|_\infty < \gamma_1 - \beta$)، واكتشاف تفرعات التقليص المعياري متغيرة الوقت في ضرب كثيرات الحدود بـ NTT.

20. **مدقق التنفيذ العابر والقنوات الجانبية الخاضعة للتحكم للجيب المعزول (Enclave)**: تحقق ثابت باستخدام Node.js النقي لحدود عزل جيوب Intel SGX وARM TrustZone. تدقيق تسريبات عناوين القنوات الخاضعة للتحكم عبر أخطاء صفحات الجيب غير المتزامنة (AEP) عند وجود تفرعات معتمدة على الأسرار والوصول إلى جداول متعددة الصفحات (C-SEC-034)، بالإضافة إلى تصفير سجلات انتقال العالم في استدعاءات Secure Monitor Call (smc)، والتحقق من حدود المخزن المؤقت غير الآمن ضد هجمات Confused Deputy وتسلسل حالات انتقال العالم (C-SEC-035).
21. **توزيع المفاتيح الكمومية (QKD) وتدقيق مصادر الإنتروبيا الفوتونية**: التحقق الثابت الخالص عبر Node.js لبروتوكولات غربلة BB84 وdecoy-state QKD ومحركات مصادر الإنتروبيا البصرية. يدقق في غياب عتبات إحباط QBER قبل تصحيح الأخطاء (`C-SEC-036`)، وتسرب بتات الاختبار، واختبارات الصحة المستمرة NIST SP 800-90B (RCT/APT)، والانحياز البصري غير المشروط، وتثبيط النبضات اللاحقة SPAD (`C-SEC-037`).
22. **محرك العزل الأمني (Sandboxing) لنماذج الذكاء الاصطناعي وأوزان الشبكات العصبية التي تم التحقق منها رسمياً**: تحقق استاتيكي وشكلي نقي عبر Node.js لتخطيطات ذاكرة C/C++ في بيئات تشغيل ONNX و GGUF/GGML و TensorRT المضمنة. تدقيق حاصل ضرب أبعاد الموترات لمنع طفح الأعداد الصحيحة (`__builtin_mul_overflow`) ومحاذاة خطوات التكميم وحدود الوصول إلى جداول فك التكميم (`C-SEC-038`)، وفرض التحقق من توقيعات العمليات المخصصة الديناميكية وتطويق نطاقات ذاكرة المضيف وتقييد استدعاءات النظام (`C-SEC-039`).

23. **محرك حقن أخطاء العتاد في الرمز الدقيق (Microcode) والتشويش المعماري العابر في الوقت الفعلي**: أداة فحص واختبار أجهزة x86/ARM العابرة في الذاكرة عبر Node.js لاكتشاف شذوذ تسلسل التعليمات التخمينية وتسلسلات MSR غير المحمية (`C-SEC-040`)، وتحليل ثغرات انخفاض الجهد واضطراب تردد الساعة في وحدات BootROM المضمنة (`C-SEC-041`).
24. **مدقق حدود ذاكرة برامج تظليل GPU والحوسبة غير المتجانسة المستقل**: مدقق شكلي واستاتيكي نقي عبر Node.js لحدود الذاكرة المحلية/المشتركة لأنوية Vulkan SPIR-V و CUDA PTX و OpenCL (`__shared__`, `__local`), وتعارضات مجموعات العمل وتنازع البنوك 32-way (`C-SEC-042`)، مع تدقيق تصفير أجزاء المصفوفات التعاونية وتسريب بقايا البيانات عبر خيوط warp (`C-SEC-043`).
25. **مدقق دوائر المعرفة الصفرية (ZK) التشفيرية والقيود الحسابية المستقل**: تحقق شكلي واستاتيكي نقي عبر Node.js لأنظمة قيود Circom و Halo2 و PlonK R1CS في أدوات الإثبات بلغة C/C++. يكتشف بوابات قسمة كثيرات الحدود غير المقيدة كفاية وغياب قيود القاسم غير الصفري (`C-SEC-044`), وعيوب سلامة توليد الشاهد (witness) وإغفال إثباتات النطاق (`C-SEC-045`).
26. **مدقق حدود أمان eBPF LSM وخطافات النواة في الوقت الفعلي المستقل**: تحقق استاتيكي وشكلي نقي عبر Node.js لخطافات Linux Security Module (LSM) BPF (`SEC("lsm/...")`, `SEC("lsm.s/...")`, `bpf_lsm_*`). يكتشف رموز الخطأ الموجبة أو المعكوسة التي تمنح الأذونات خطأً، وتجاوزات فحص مسارات dentry دون تحليل `bpf_d_path()` النظامي (`C-SEC-046`), وتعديل `struct cred` المباشر دون دورة حياة RCU للنسخ عند الكتابة (`prepare_creds()` / `commit_creds()`), وتجاوز قدرات الحاوية غير المقيدة في `bpf_lsm_capable()` دون التحقق من مساحة اسم المستخدم الأولية (`&init_user_ns`) (`C-SEC-047`).
27. **محرك التحقق المستقل من تصحيح أخطاء مستوى البت وتضخيم الخصوصية لـ QKD البصري والفوتوني**: تحقق استاتيكي نقي عبر Node.js لبروتوكولات تسوية وتصحيح الأخطاء Cascade و Winnow و LDPC جنباً إلى جنب مع تضخيم الخصوصية بمصفوفة هاش Toeplitz الشاملة. يدقق في تبادل التكافؤ/المتلازمة العلني عبر القنوات التقليدية لاكتشاف التسرب التراكمي غير المحسوب ($Leak_{IR}$) (`C-SEC-048`), وأوراكل التوقيت لعمليات مقارنة المتلازمات `memcmp` متغيرة الوقت، وحلقات التصحيح التكرارية غير المحدودة، وأحجام الكتل الديناميكية غير المفحوصة، مع تدقيق بذور PRNG الضعيفة (`rand()`, `srand()`), وانتهاكات حدود ضغط مبرهنة هاش المتبقي (Leftover Hash Lemma), وإغفال مسح وتصفير مخازن الذاكرة للمفاتيح الأولية المنخولة (`C-SEC-049`).
28. **مدقق ثوابت أخطاء صفحات الجيوب المعمارية وتخفي الذاكرة المستقل**: تحقق استاتيكي وشكلي نقي عبر Node.js لمعالجات استثناءات أخطاء الصفحات (`#VC`, `#VE`, Realm abort) في AMD SEV-SNP و Intel TDX و ARM CCA. يدقق في التحقق من حدود عناوين GPA الخاصة وتأكيد حالة التحقق في RMP (`C-SEC-050`)، وتسريبات السجلات المعمارية غير المنظفة، ومزامنة تحويلات الذاكرة الديناميكية، بالإضافة إلى اشتقاق قناع GPA المشترك ديناميكياً وفق بتات العناوين الفيزيائية لوحدة المعالجة المركزية ومعالجة عدم تطابق أحجام الصفحات (`C-SEC-051`).
29. **محرك التوليف الشكلي للنواة العصبية وبيئة عزل تنفيذ الموترات الموثقة**: تحقق استاتيكي وشكلي نقي عبر Node.js لأنوية عمليات الموترات بلغة C/C++ (`Conv2D` و `GEMM` والالتفاف العمقي والتجميع و `Softmax`). يدقق في تأكيدات الحدود المقيدة لخطوات الحلقات والتمدد (`assert(stride > 0 && stride <= MAX_STRIDE)`)، ويتحقق من فهارس المخازن الخطية متعددة الأبعاد عبر تأكيدات السعة المثبتة بـ SMT لمنع تجاوز الذاكرة، ويفحص ثوابت أبعاد الاختزال (`C-SEC-052`). كما يفرض عدم التداخل التنفيذي عبر تدقيق محددات `restrict` وفق C99/C11 وتأكيدات انفصال المؤشرات وقت التشغيل (`assert(ai_tensors_are_disjoint(in, len, out, len))`)، ويزيل تلوث مساحة العمل الساكنة المشتركة بين المستأجرين، ويمنع القنوات الجانبية الزمنية المعتمدة على الأوزان الحساسة (`C-SEC-053`).
30. **محرك اعتراض تشفير ناقل SPI/I3C لجذر الثقة المادي (Hardware RoT) ومدقق حالة أوامر TPM 2.0**: تحقق استاتيكي رمزي نقي عبر Node.js عبر نواقل جذر الثقة المادي SPI و I3C و eSPI و MCTP-over-SPDM جنباً إلى جنب مع آلات حالة أوامر TPM 2.0 في TSS2/ESAPI. يكتشف عمليات نقل الأسرار عبر نواقل SPI/I3C بنص واضح دون تشفير جلسات SPDM/AES-GCM/`TPMA_SESSION_ENCRYPT`، وغياب وسوم مصادقة الإطارات HMAC-SHA256 وفحوصات حدود الطول `MAX_BUS_FRAME`، وإعادة تشغيل الأوامر ذات الامتيازات دون التحقق من عداد التسلسل الرتيب `seq_num`، وسجلات التلاعب المادي والحالة غير المفحوصة أو مخازن DMA المؤقتة غير المصفرّة (`C-SEC-054`). وفي الوقت نفسه ينمذج انتقالات حالة TPM 2.0 (`IDLE -> PRIMARY_CREATED -> SESSION_STARTED -> POLICY_BOUND -> QUOTED_OR_UNSEALED -> FLUSHED`) لاكتشاف أرقام nonce الساكنة أو المتقادمة في `TPM2_Quote`، وغياب فحوصات `extraData` بالوقت الثابت، وعدم تزامن هيكلية `TPM2_RH_NULL` وتسلسل الأوامر، وتذاكر `TPM2_PolicyAuthorize` غير المصدقة عبر `TPM2_VerifySignature`، وتسريب مقابض TPM المؤقتة لغياب التنظيف بـ `TPM2_FlushContext` (`C-SEC-055`).
31. **مدقق معلمات وإعادة استخدام مفاتيح التوقيع الرقمي القائم على الحالة والمقاوم للكم (LMS/XMSS)**: تحقق استاتيكي وشكلي نقي عبر Node.js لتطبيقات لغة C/C++ لمعايير RFC 8554 (LMS/HSS) و RFC 8391 (XMSS/XMSS-MT). يكتشف إعادة الاستخدام الكارثي لمفاتيح التوقيع لمرة واحدة (OTS) تحت الفهارس الثابتة، واستنفاذ عداد التوقيع قبل التوقيع ($q \ge 2^h$)، والمعلمات غير الصالحة لارتفاع الشجرة ومعاملات Winternitz (`C-SEC-056`)، بالإضافة إلى زيادة العداد المتطاير دون تثبيت في الذاكرة الدائمة غير المتطايرة، وكتابة ملفات الحالة غير الذرية دون `fsync()` أو `rename()` ذري، ومخاطر التسابق في التوقيع المتزامن دون قفل المزامنة، والتحرير المبكر للتوقيع (`C-SEC-057`).
32. **مدقق تلوث ذاكرة التخزين المؤقت المتسقة لـ PCIe CXL وتشفير الروابط**: تحقق استاتيكي وشكلي نقي عبر Node.js لتفريغ الذاكرة المتسقة لـ Compute Express Link (CXL.io, CXL.cache, CXL.mem)، وتلوث ذاكرة التخزين المؤقت، وتسريبات حالة الدليل المتقادمة (`C-SEC-058`)، بالإضافة إلى عدم تزامن مفاتيح جلسات الروابط التشفيرية PCI-SIG PCIe 6.0 IDE (Integrity and Data Encryption)، وإيقاف وتصريف التدفقات، والقنوات الجانبية غير المشفرة، والتحقق من رموز MAC بالوقت الثابت (`C-SEC-059`).
33. **مدقق ضوضاء الطور والمذبذب المحلي المستقل لتوزيع المفاتيح الكمومية للمتغير المستمر (CV-QKD)**: تحقق استاتيكي شكلي ورمزي نقي عبر Node.js للحالات المترابطة المعدلة غاوسياً (GMCS)، وأنظمة المذبذب المحلي المنقول والمحلي (TLO/LLO) الضوئية، وإجراءات الكشف المتجانس المتوازن. يدقق حدود مراقبة شدة المذبذب المحلي في الوقت الفعلي وحدود تشبع الثنائي الضوئي ضد هجمات الإعماء والتلاعب بالشدة (`C-SEC-060`)، جنباً إلى جنب مع المعايرة الديناميكية لوحدة ضوضاء طلقة الفراغ ($N_0$)، وطرح الضوضاء الحرارية الإلكترونية، وتأكيدات حدود الضوضاء الفائضة للقناة ($\xi \le \xi_{\text{threshold}}$)، والتحقق من سعة استخلاص المفتاح السري المقاربة ($K = \beta I(A; B) - \chi(B; E) > 0$) (`C-SEC-061`).
34. **مدقق تشفير التوصيل البيني للشرائح الفرعية السيليكونية Die-to-Die UCIe ومصادقة الرقائق المستقل**: تحقق استاتيكي شكلي ورمزي نقي عبر Node.js لروابط Universal Chiplet Interconnect Express (UCIe 1.1/2.0) من رقاقة إلى رقاقة (`D2D`) وحدود الثقة في الأنظمة متعددة الشرائح الفرعية داخل الحزمة 2.5D/3D (SiP) (`C-SEC-062`, `C-SEC-063`). يدقق مكدسات بروتوكول UCIe (PCIe، CXL، Streaming) وتكوين بتات الأمان في ترويسة Flit ذات 256 بت / 68 بايت (تشفير الرابط `AES-GCM-256`)، والتحقق الرتيب من تسلسل حماية إعادة التشغيل لإطارات Flit بطول 64 بت، وتدوير حقبة المفاتيح قبل استنفاد التجاوز (rollover)، ونزاهة مسار الإدارة الجانبي (sideband) (`C-SEC-062`)، جنباً إلى جنب مع التحقق من توقيع سلسلة شهادات SPDM/DICE أثناء تهيئة الرقاقة، وفحوصات خلاصات القياس بالوقت الثابت، وفرض قوائم التحكم بالوصول (ACL) لنوافذ ذاكرة DMA/MMIO بين الشرائح الفرعية، وإغلاق صمامات تصحيح أخطاء JTAG/DCI الإنتاجية عبر الشرائح الفرعية المادية (`C-SEC-063`).
35. **محرك التحقق من ثوابت أوزان إشارات المشابك العصبية الاصطناعية وانحراف موصلية الميمريستور التناظري المستقل**: تحقق استاتيكي وشكلي ورمزي نقي عبر Node.js لتراكم جهد غشاء الخلايا العصبية الاصطناعية النبضية (SNN) بنموذج Leaky Integrate-and-Fire (LIF / ALIF / Izhikevich)، وحدود تجاوز السعة في الحساب المشبع، وحراس العد التنازلي لفترة الجموح، ومنطق إعادة ضبط جهد الغشاء بعد النبضة، وحدود تكميم أوزان المشابك العصبية، ومعايرة الانحراف الزمني لموصلية مصفوفات الميمريستور التناظري، ومنع انهيار حالة HRS/LRS، وحلقات البرمجة المغلقة للكتابة والتحقق (write-and-verify)، وتقليم الحدود الصارمة للأوزان في اللدونة المعتمدة على توقيت النبضات (STDP) (`C-SEC-064`, `C-SEC-065`).

---

## 2. مصفوفة قواعد الأمان الـ 65 الأساسية

| معرف القاعدة | CWE | OWASP 2026 | اسم الثغرة | النمط المعرض للخطر | النمط الآمن الموصى به |
|---|---|---|---|---|---|
| **`C-SEC-001`** | `CWE-120` | `A08:2026` | طفحان الذاكرة المؤقتة | `strcpy(dest, src); sprintf(buf, ...);` | `strncpy(dest, src, sizeof(dest)-1); snprintf(...)` |
| **`C-SEC-002`** | `CWE-416` | `A08:2026` | الاستخدام بعد التحرير (UAF) | `free(ptr); int val = ptr->data;` | `free(ptr); ptr = NULL;` |
| **`C-SEC-003`** | `CWE-415` | `A08:2026` | التحرير المزدوج (Double Free) | `free(ptr); ... free(ptr);` | `free(ptr); ptr = NULL;` |
| **`C-SEC-004`** | `CWE-134` | `A05:2026` | ثغرة سلاسل التنسيق | `printf(user_str); syslog(pri, str);` | `printf("%s", user_str); syslog(pri, "%s", str);` |
| **`C-SEC-005`** | `CWE-190` | `A08:2026` | طفحان الأعداد الصحيحة في التخصيص | `malloc(count * sizeof(int));` | `if (count > SIZE_MAX / sizeof(int)) return -1;` |
| **`C-SEC-006`** | `CWE-78` | `A05:2026` | حقن أوامر النظام | `system(cmd_buf); popen(cmd, "r");` | `execve(binary, argv, envp);` |
| **`C-SEC-007`** | `CWE-22` | `A01:2026` | مسار الدليل وسباق الروابط TOCTOU | `fopen(user_path, "r");` | `realpath()` أو `open(..., O_NOFOLLOW)` |
| **`C-SEC-008`** | `CWE-798` | `A07:2026` | المفاتيح الخاصة والرموز المضمنة | `const char* k = "-----BEGIN PRIVATE KEY-----";` | `getenv("SECRET_KEY")` أو خزائن المفاتيح |
| **`C-SEC-009`** | `CWE-338` | `A02:2026` | مولد أرقام عشوائية غير آمن | `int token = rand(); srand(time(NULL));` | `getrandom()`, `arc4random_buf()`, `RAND_bytes()` |
| **`C-SEC-010`** | `CWE-476` | `A08:2026` | إلغاء إشارة المؤشر الفارغ | `char *p = malloc(64); *p = 'A';` | `if (!p) return -1; *p = 'A';` |
| **`C-SEC-011`** | `CWE-125` | `A08:2026` | قراءة الذاكرة خارج الحدود | `memcpy(out, in, untrusted_len);` | التحقق من `untrusted_len <= sizeof(in)` |
| **`C-SEC-012`** | `CWE-377` | `A01:2026` | ملفات مؤقتة غير آمنة | `tmpnam(buf); mktemp(template);` | `mkstemp(template)` بوضع `0600` |
| **`C-SEC-013`** | `CWE-672` | `A08:2026` | هروب مؤشر ذكي إلى مؤشر خام | `int *p = uptr.get(); uptr.reset(); *p;` | ربط دورة الحياة أو استخدام المؤشر الذكي |
| **`C-SEC-014`** | `CWE-672` | `A08:2026` | الاستخدام بعد النقل (Move) | `b = std::move(a); a.push_back(1);` | عدم استخدام الكائن بعد نقله بـ `std::move` |
| **`C-SEC-015`** | `CWE-667` | `A08:2026` | النوم في سياق النواة الذري | `spin_lock(l); msleep(10);` | فك القفل قبل النوم أو استخدام `GFP_ATOMIC` |
| **`C-SEC-016`** | `CWE-772` | `A08:2026` | عدم توازن أقفال النواة عند الخروج | `spin_lock(l); if (err) return -1;` | فك الأقفال بشكل متطابق قبل أي خروج مبكر |
| **`C-SEC-017`** | `CWE-125` | `A08:2026` | إهمال حدود حزم eBPF | `eth = data; if (eth->h_proto)` | التحقق من `eth + 1 <= data_end` قبل المعالجة |
| **`C-SEC-018`** | `CWE-416` | `A08:2026` | دورة حياة sk_buff ومساحة الذيل | `kfree_skb(skb); skb->len;` | تصفير المؤشر والتحقق من `skb_tailroom` |
| **`C-SEC-019`** | `CWE-129` | `A08:2026` | انتهاك حدود المصفوفة الشكلي | `int a[10]; for (int i=0; i<=10; i++) a[i];` | `for (int i=0; i<10; i++) a[i];` (صارم `<`) |
| **`C-SEC-020`** | `CWE-754` | `A08:2026` | انحراف انهيار اختبار الأمان التفاضلي | `if (len <= 32) { memcpy(b, in, len); b[len] = 0; }` | `if (len >= 0 && len < sizeof(b)) { ... }` (صارم `<`) |
| **`C-SEC-021`** | `CWE-132` | `A08:2026` | عدم تزامن وسوم ARMv8.5-A MTE | `__arm_mte_create_random_tag(p, 0); *p;` | `__arm_mte_set_tag(p); *p;` |
| **`C-SEC-022`** | `CWE-682` | `A08:2026` | انتهاك حدود وأصل قدرات CHERI | `(char * __capability)(uintptr_t)cap;` | `cheri_bounds_set(cap, sub_len);` |
| **`C-SEC-023`** | `CWE-682` | `A08:2026` | ثوابت ترامبولين الرقع الفورية | `mprotect(..., W+X); memcpy(...);` | استعادة `mprotect(..., R+X)` وتوفير مسار احتياطي |
| **`C-SEC-024`** | `CWE-1037` | `A08:2026` | تجاوز الحدود التخميني (Spectre-v1) | `if (x < size) { y = arr2[arr1[x]*512]; }` | `if (x < size) { _mm_lfence(); y = ...; }` |
| **`C-SEC-025`** | `CWE-1037` | `A02:2026` | تجاوز التخزين التخميني وتوقيت الذاكرة المخبأة | `out[i] = sbox[key[i]];` | `out[i] = constant_time_lookup(key[i]);` |
| **`C-SEC-026`** | `CWE-119` | `A08:2026` | انتهاك ثوابت مدقق eBPF وأمان المسجلات | `eth = data; if (eth->proto) ...;` | `if ((void*)(data+sizeof(*eth)) > data_end) return 0;` |
| **`C-SEC-027`** | `CWE-862` | `A01:2026` | حدود امتيازات eBPF JIT ورش الثوابت | `bpf_probe_read(...); imm = 0x90909090;` | `if (!capable(CAP_BPF)) return -1; imm = (VAL ^ KEY);` |
| **`C-SEC-028`** | `CWE-208` | `A02:2026` | تدفقات الأسرار غير الثابتة زمنياً | `memcmp(computed_mac, expected_mac, len);` | `CRYPTO_memcmp(computed_mac, expected_mac, len);` |
| **`C-SEC-029`** | `CWE-1256` | `A02:2026` | قابلية التأثر بحقن الأعطال والخلل الفيزيائي | `if (verify_token(token) == SUCCESS) grant();` | `if ((t1 == SUCCESS) && (t2 == SUCCESS) && ((t1 ^ t2) == 0))` |
| **`C-SEC-030`** | `CWE-119` | `A04:2026` | حالة صفحة غير مصدقة في الآلة الافتراضية السرية وهروب الجيب | `void *p = alloc_pages(1); *p;` / `vmmcall(priv);` | `pvalidate(vaddr, 0, 1); if (rc) abort();` / `swiotlb` |
| **`C-SEC-031`** | `CWE-294` | `A02:2026` | إعادة تشغيل nonce للشهادة وتباعد قياسات الإطلاق | `uint8_t n[64]={0}; snp_get_report(n, r);` | `getrandom(n, ...); if (memcmp(r->meas, golden)) ...` |
| **`C-SEC-032`** | `CWE-327` | `A02:2026` | عيوب الانتقال إلى تشفير ما بعد الكم وانتهاك معايير FIPS 203/204 | `RSA_generate_key_ex(...); if (c != c') return -1;` | `derive_hybrid_session_key(); mlkem_implicit_reject_select();` |
| **`C-SEC-033`** | `CWE-208` | `A02:2026` | تسريب توقيت التقليص المعياري متغير الوقت في شبيكة NTT | `if (val >= 3329) val -= 3329; if (r > 1664) r -= 3329;` | `val = ct_barrett_reduce_q3329(val); r = ct_centered_reduce(r);` |
| **`C-SEC-034`** | `CWE-200` | `A02:2026` | تسريب عنوان القناة الخاضعة للرقابة AEP في الجيب الآمن | `if ((secret >> i) & 1) ...; sbox[secret];` | `enclave_oblivious_lookup_32(); ct_select(); scrub_fault_addr();` |
| **`C-SEC-035`** | `CWE-862` | `A05:2026` | تسريب سجلات التبديل العالمي TrustZone ومكالمات SMC | `smc_return(); memcpy(sec, nw_buf, len);` | `trustzone_validate_ns_buffer(); trustzone_scrub_and_return();` |
| **`C-SEC-036`** | `CWE-754` | `A02:2026` | بروتوكول غربلة QKD وتجاوز عتبة QBER | `if (qber > 0.11) printf("Warning"); ...;` | `if (qber > 0.11) { memset_s(...); return -1; }` |
| **`C-SEC-037`** | `CWE-338` | `A02:2026` | إمكانية التنبؤ بمصدر الإنتروبيا الفوتونية | `sample_photonic_adc(raw); memcpy(pool, raw);` | `if (!sp80090b_check(raw)) abort(); toeplitz(...);` |
| **`C-SEC-038`** | `CWE-190` | `A08:2026` | طفح الأعداد الصحيحة في أبعاد موترات الشبكات العصبية | `malloc(batch * ch * h * w * sizeof(float));` | `__builtin_mul_overflow(...) || checked_tensor_alloc()` |
| **`C-SEC-039`** | `CWE-862` | `A05:2026` | هروب من بيئة العزل (Sandbox) لتشغيل الذكاء الاصطناعي | `dlopen(custom_op, RTLD_NOW); memcpy(t->data,...);` | `verify_plugin_signature() && ai_sandbox_validate()` |
| **`C-SEC-040`** | `CWE-1256` | `A02:2026` | قابلية التأثر بحقن أخطاء الرمز الدقيق العابر | `wrmsr; aesenc (...);` | `lfence; wrmsr; lfence; fault_canary_check();` |
| **`C-SEC-041`** | `CWE-1256` | `A02:2026` | تعرض نافذة اضطراب وتخطي فحص BootROM | `if (verify_sig() == 0) boot();` | `dual_rail_check() && step_counter == DONE` |
| **`C-SEC-042`** | `CWE-125` | `A08:2026` | انتهاك حدود الذاكرة المشتركة لـ GPU وتعارض السباق | `__shared__ float s[64]; s[threadIdx.x] = in[tx];` | `if (tx < 64) { s[tx] = in[tx]; } __syncthreads();` |
| **`C-SEC-043`** | `CWE-200` | `A01:2026` | تسريب بقايا بيانات الحوسبة غير المتجانسة بين الخيوط | `wmma::mma_sync(c, uninit_frag, b, c);` | `wmma::fill_fragment(frag, 0.0f); cudaMemset(key,0);` |
| **`C-SEC-044`** | `CWE-682` | `A08:2026` | بوابة قسمة كثيرات الحدود غير المقيدة كفاية في ZK | `Fr_div(&q, &a, &b); out = a * b;` | `assert(!Fr_isZero(&b)); cs->enforce(&a, &b, &out);` |
| **`C-SEC-045`** | `CWE-682` | `A08:2026` | عيب سلامة شاهد المُثبت وعدم تزامن القيود في ZK | `signal[i] = (val >> 4) & 1;` | `check_range(val, 64); cs->enforce(&bit, &1_sub, &0);` |
| **`C-SEC-046`** | `CWE-862` | `A01:2026` | تجاوز خطاف أمان eBPF LSM ورمز خطأ غير معقم | `return EPERM; / dentry->d_name.name` | `return -EPERM; / bpf_d_path(&f->f_path, ...)` |
| **`C-SEC-047`** | `CWE-362` | `A04:2026` | تعارض تعديل بيانات اعتماد النواة والوصول إلى البنية | `task->cred->uid.val = 0; / lsm_capable` | `prepare_creds() / commit_creds() / &init_user_ns` |
| **`C-SEC-048`** | `CWE-200` | `A02:2026` | تسريب تسوية معلومات QKD وعيب المتلازمة | `exchange_parity(p); / while(err);` | `ctx->leak_ir += 1; / pass < MAX_PASSES` |
| **`C-SEC-049`** | `CWE-338` | `A02:2026` | عيب مصفوفة Toeplitz والإنتروبيا غير المنقاة في تضخيم الخصوصية | `seed[i] = rand(); / out = in;` | `qrng_read() / m <= n(1-h) - leak - 2s / memset_s` |
| **`C-SEC-050`** | `CWE-119` | `A04:2026` | مخاطر تخفي ذاكرة الجيب السري وانتهاك ثوابت أخطاء الصفحات | `service_page(regs->cr2); vmmcall();` | `if (!is_private_gpa(cr2) || !rmp_check(cr2)) abort();` |
| **`C-SEC-051`** | `CWE-682` | `A04:2026` | عيب استعارة عناوين GPA على مستوى المشرف الآلي وعدم تطابق الصفحات | `gpa | (1ULL << 51); pvalidate(...);` | `gpa | (1ULL << (phys_bits - 1)); SIZEMISMATCH split` |
| **`C-SEC-052`** | `CWE-129` | `A08:2026` | انتهاك ثوابت الحدود الشكلية للنواة العصبية والخطوات غير المقيدة | `for (h=0; h<H; h+=stride) out[h*W+w] = ...;` | `assert(stride <= MAX_STRIDE); assert(idx < cap);` |
| **`C-SEC-053`** | `CWE-862` | `A01:2026` | فشل عدم التداخل في تنفيذ الموترات وتداخل مساحة العمل | `static float scratchpad[1024]; kernel(in, out);` | `restrict pointers / assert(is_disjoint(in, out));` |
| **`C-SEC-054`** | `CWE-319` | `A02:2026` | مخاطر اعتراض تشفير ناقل العتاد والتلاعب بالإطارات | `spi_sync(dev, &plain_key_msg); rot_recv_frame(f);` | `spdm_secured_message(); hmac_verify(); seq_num > last_seq` |
| **`C-SEC-055`** | `CWE-345` | `A08:2026` | عدم تزامن حالة أوامر TPM 2.0 وعيب إعادة تشغيل Quote | `Esys_Quote(ctx, h, static_nonce); /* no FlushContext */` | `Esys_VerifySignature(); Esys_PolicyAuthorize(); Esys_FlushContext();` |
| **`C-SEC-056`** | `CWE-326` | `A02:2026` | إعادة استخدام مفتاح OTS واستنفاذ العداد في التوقيع القائم على الحالة | `lms_sign(priv, msg, len, 0); key->q++;` | `if (key->q >= (1ULL << key->h)) return -1; reserved_q = key->q++;` |
| **`C-SEC-057`** | `CWE-362` | `A04:2026` | خطر تسابق تفريغ حفظ الحالة غير الذري والتراجع في التوقيع | `key->q++; return sig; / fopen("state", "w");` | `pthread_mutex_lock(); commit_state_atomic_fsync(); pthread_mutex_unlock();` |
| **`C-SEC-058`** | `CWE-662` | `A04:2026` | تجاوز إبطال ذاكرة التخزين المؤقت المتسقة لـ CXL وتسريب حالة الدليل | `cxl_mem_write(dev, addr, val, len); cxl_dev_bias_flip(dev, BIAS_DEV);` | `_mm_clwb(addr); _mm_sfence(); cxl_cache_invalidate(); cxl_drain_transactions();` |
| **`C-SEC-059`** | `CWE-320` | `A02:2026` | عدم تزامن مفتاح جلسة رابط PCIe IDE وعيب القناة الجانبية غير المشفرة | `pcie_ide_key_refresh(stream, key, epoch); pcie_send_sideband(...);` | `pcie_ide_pause_stream(); pcie_ide_drain_stream(); cxl_ide_constant_time_memcmp();` |
| **`C-SEC-060`** | `CWE-319` | `A02:2026` | عيب التلاعب بشدة المذبذب المحلي في CV-QKD | `bhd_read_lo(lo_power); photodiode_sample();` | `if (fabs(lo - lo_ref)/lo_ref > 0.05) abort(); calibrate_pilot_phase();` |
| **`C-SEC-061`** | `CWE-326` | `A02:2026` | انتهاك حد الضوضاء الفائضة في التربيعية الضوئية المتجانسة | `calc_excess_noise(&xi); raw_var = var_x;` | `if (xi > XI_MAX_NULL_KEY) return -1; snu_norm = raw_var / N0; assert(snu_norm >= 1.0);` |
| **`C-SEC-062`** | `CWE-319` | `A02:2026` | إطارات Flit غير المشفرة لرابط شرائح UCIe وإعادة التشغيل وتجاوز الحقبة | `ucie_configure_link(0); ucie_send_flit(hdr, seq);` | `ucie_enable_aes_gcm_link(UCIE_FLIT_256B); ucie_verify_flit_replay();` |
| **`C-SEC-063`** | `CWE-345` | `A07:2026` | تجاوز المصادقة متعددة الرقائق وDMA غير المعزول وصمام التصحيح المفتوح | `if (accept_die()) set_dma_aperture(ALL);` | `spdm_verify_dice_chain(); lock_die_debug_fuses();` |
| **`C-SEC-064`** | `CWE-190` | `A03:2026` | تجاوز سعة جهد غشاء الخلايا العصبية وتجاوز فترة الجموح | `v_mem += weight * spike; if (v_mem >= V_TH) emit();` | `if (refractory > 0) return; __builtin_add_overflow(...); v_mem = V_RESET;` |
| **`C-SEC-065`** | `CWE-399` | `A02:2026` | انحراف موصلية الميمريستور المشبكي وتحديثات STDP غير المقيدة | `g = read_raw(); apply_pulse(); w += delta_w;` | `g = crossbar_drift_compensate(); program_and_verify(); w = clamp(w);` |

---

## 3. التثبيت وطريقة الاستخدام

### 3.1. التشغيل عبر سطر الأوامر (CLI)

```bash
# استنساخ المستودع
git clone https://github.com/WebSec-Nexus/c-vulncore.git
cd c-vulncore

# فحص الدليل الحالي
node bin/c-vulncore.mjs scan .

# فحص المشروع الشامل عبر compile_commands.json
node bin/c-vulncore.mjs -p build/compile_commands.json --format sarif -o results.sarif

# التحقق المتبادل مع تمثيل LLVM IR (.ll) أو Bitcode (.bc)
node bin/c-vulncore.mjs scan . --ir build/output.ll --cross-verify

# تدقيق وحدات WebAssembly الثنائية (.wasm) أو النصية (.wat)
node bin/c-vulncore.mjs scan . --wasm dist/app.wasm --cross-verify

# تشغيل التحقق الشكلي SMT وطباعة البراهين الرياضية
node bin/c-vulncore.mjs scan . --formal --smt-dump

# تشغيل اختبار الأمان التفاضلي الموجه بالتغطية وتوليد حزم إثبات المفهوم (PoC)
node bin/c-vulncore.mjs scan . --fuzz --fuzz-iterations 200 --poc-dir ./fuzz_pocs

# ربط سجلات انهيار أداة فحص العناوين Clang/GCC AddressSanitizer (ASan)
node bin/c-vulncore.mjs scan . --asan-log ./asan_crash.log

# تصدير التقرير بتنسيق OASIS SARIF 2.1.0 القياسي
node bin/c-vulncore.mjs scan . --format sarif --output results.sarif

# تصدير تقرير تنفيذي بتنسيق Markdown
node bin/c-vulncore.mjs scan . --format markdown --output report.md

# تصنيف قابلية الاستغلال وبناء مخطط الاستدعاءات
node bin/c-vulncore.mjs scan . --triage --call-graph

# إيقاف بيئة التكامل المستمر عند رصد مخاطر P1
node bin/c-vulncore.mjs scan . --triage --min-exploitability 7.5 --fail-on-triage p1

# إنهاء التشغيل برمز خطأ 1 عند وجود ثغرات High أو Critical
node bin/c-vulncore.mjs scan . --fail-on high

# تدقيق أمان الذاكرة بمساعدة العتاد لـ ARMv8.5-A MTE و CHERI
node bin/c-vulncore.mjs scan . --hardware

# تركيز التدقيق على ARMv8.5-A MTE أو قدرات CHERI
node bin/c-vulncore.mjs scan . --mte
node bin/c-vulncore.mjs scan . --cheri

# تركيب رقع فورية مؤتمتة في الذاكرة وتصدير هياكل C وفروقات الست عشري
node bin/c-vulncore.mjs scan . --patch --patch-arch x86_64 --patch-out ./patches

# التحقق من مواصفات الرقع الثنائية لضمان ثوابت أمان الترامبولين
node bin/c-vulncore.mjs --hotpatch-verify ./patches/hotpatch_manifest.json

# تشغيل تدقيق مدقق كود بايت eBPF لنواة لينكس وأمان JIT
node bin/c-vulncore.mjs scan . --ebpf

# تدقيق حدود حزم eBPF وحد المكدس وأمان المسجلات تحديداً
node bin/c-vulncore.mjs scan . --ebpf-verifier

# تدقيق حدود امتيازات eBPF JIT وتعمية الثوابت تحديداً
node bin/c-vulncore.mjs scan . --ebpf-jit

# تشغيل تدقيق الأمان للتشفير بالوقت الثابت وحقن الأعطال
node bin/c-vulncore.mjs scan . --crypto

# تدقيق تدفقات الأسرار بالوقت الثابت وتسريبات التوقيت تحديداً
node bin/c-vulncore.mjs scan . --constant-time

# تدقيق قابلية التأثر بخلل DFA ومحاكاة حقن الأعطال الفيزيائية
node bin/c-vulncore.mjs scan . --fault-injection --glitch-simulate
# تشغيل تدقيق أمان الحوسبة السرية وعزل الذاكرة على مستوى المشرف الآلي
node bin/c-vulncore.mjs scan . --confidential

# تدقيق حالات AMD SEV-SNP PVALIDATE أو قبول صفحات Intel TDX تحديداً
node bin/c-vulncore.mjs scan . --page-state

# تدقيق حداثة nonce للشهادة عن بعد وسلامة القياسات
node bin/c-vulncore.mjs scan . --attestation --enclave-type sev-snp

# تشغيل تدقيق أمان تشفير ما بعد الكم (PQC) ومعلمات الشبيكة
node bin/c-vulncore.mjs scan . --pqc

# تدقيق الانتقال إلى PQC واستبعاد الخوارزميات الكلاسيكية تحديداً
node bin/c-vulncore.mjs scan . --pqc-migration

# تدقيق القنوات الجانبية لـ NTT وتفرعات التقليص المعياري متغيرة الوقت
node bin/c-vulncore.mjs scan . --lattice-ntt --pqc-scheme ml-kem

# تشغيل تدقيق التنفيذ العابر والقنوات الخاضعة للتحكم للجيب
node bin/c-vulncore.mjs scan . --enclave

# تدقيق تسريب عناوين AEP وقنوات أخطاء الصفحات لـ Intel SGX بشكل خاص
node bin/c-vulncore.mjs scan . --aep-leakage

# تدقيق بقايا سجلات SMC وحدود المخزن المؤقت غير الآمن لـ ARM TrustZone بشكل خاص
node bin/c-vulncore.mjs scan . --trustzone-smc --enclave-model trustzone
# تشغيل تدقيق توزيع المفاتيح الكمومية (QKD) والإنتروبيا الفوتونية
node bin/c-vulncore.mjs scan . --qkd

# تدقيق بروتوكولات غربلة QKD وعتبات QBER بشكل مخصص
node bin/c-vulncore.mjs scan . --qber-check --qkd-protocol bb84

# تدقيق مصادر الإنتروبيا البصرية واختبارات الصحة المستمرة NIST SP 800-90B
node bin/c-vulncore.mjs scan . --photonic-health

# تشغيل تدقيق العزل الأمني لنماذج الذكاء الاصطناعي وأوزان الشبكات العصبية التي تم التحقق منها رسمياً
node bin/c-vulncore.mjs scan . --neural

# تدقيق مخصص لطفح الأعداد الصحيحة في أبعاد الموترات وعيوب خطوة التكميم
node bin/c-vulncore.mjs scan . --tensor-overflow

# تدقيق مخصص لهروب بيئة تشغيل الذكاء الاصطناعي والتحميل الديناميكي للعمليات وحدود ذاكرة المضيف
node bin/c-vulncore.mjs scan . --ai-sandbox

# تدقيق حقن أعطال العتاد في الرمز الدقيق واضطرابات BootROM المضمنة
node bin/c-vulncore.mjs scan . --microcode

# تدقيق مخصص لتخطي تعليمات الرمز الدقيق العابر وتسلسلات MSR
node bin/c-vulncore.mjs scan . --microcode-fuzz

# تدقيق مخصص لبوابات الفحص الأحادي وحلقات الفيوزات في BootROM المضمن
node bin/c-vulncore.mjs scan . --bootrom-glitch

# تصفية تدقيق أمان الشبكات العصبية حسب إطار عمل الذكاء الاصطناعي (onnx, gguf, tensorrt, tflite, all)
node bin/c-vulncore.mjs scan . --neural --ai-framework onnx

# تدقيق حدود ذاكرة برامج تظليل GPU والحوسبة غير المتجانسة
node bin/c-vulncore.mjs scan . --gpu

# تدقيق مخصص لذاكرة GPU المشتركة وتعارض البنوك
node bin/c-vulncore.mjs scan . --gpu-bounds

# تدقيق مخصص لتسريب بقايا المصفوفات التعاونية وخيوط warp
node bin/c-vulncore.mjs scan . --subgroup-leak

# تدقيق شكلي لدوائر المعرفة الصفرية (ZK)
node bin/c-vulncore.mjs scan . --zk

# تدقيق مخصص للبوابات غير المقيدة وسلامة الشاهد
node bin/c-vulncore.mjs scan . --zk-constraints --zk-witness

# تدقيق حدود أمان eBPF LSM وخطافات النواة
node bin/c-vulncore.mjs scan . --ebpf-lsm

# تدقيق مخصص لتعديل بيانات اعتماد النواة والتحقق من القدرات
node bin/c-vulncore.mjs scan . --kernel-cred --lsm-hook bpf_lsm_capable

# تدقيق مخصص لتسريب تسوية أخطاء Cascade/LDPC وعيوب المتلازمة لـ QKD
node bin/c-vulncore.mjs scan . --qkd-reconciliation

# تدقيق مخصص لمصفوفات هاش Toeplitz وحدود مبرهنة هاش المتبقي وتصفير المفاتيح
node bin/c-vulncore.mjs scan . --privacy-amplification

# تدقيق الخطوات المقيدة لأنوية الموترات وثوابت سعة SMT وعدم التداخل التنفيذي
node bin/c-vulncore.mjs scan . --neural-kernel --tensor-sandbox

# تشغيل تدقيق اعتراض تشفير ناقل SPI/I3C لجذر الثقة المادي وآلة حالة TPM 2.0
node bin/c-vulncore.mjs scan . --rot

# تدقيق مخصص لتأطير ناقل SPI/I3C ومنع إعادة التشغيل أو حالة أوامر TPM 2.0
node bin/c-vulncore.mjs scan . --bus-crypto --rot-protocol spi
node bin/c-vulncore.mjs scan . --tpm-state

# تشغيل التدقيق الأمني للتوقيع الرقمي القائم على الحالة والمقاوم للكم (LMS/XMSS)
node bin/c-vulncore.mjs scan . --shs

# تدقيق مخصص لإعادة استخدام مفاتيح OTS أو استدامة الحالة
node bin/c-vulncore.mjs scan . --ots-reuse --shs-scheme lms
node bin/c-vulncore.mjs scan . --state-persistence

# تشغيل تدقيق أمان الذاكرة المتسقة لـ PCIe CXL وتشفير الروابط
node bin/c-vulncore.mjs scan . --cxl

# تدقيق مخصص لإبطال ذاكرة التخزين المؤقت لـ CXL أو تجديد مفاتيح PCIe IDE
node bin/c-vulncore.mjs scan . --cxl-cache --cxl-protocol cxl.cache
node bin/c-vulncore.mjs scan . --pcie-ide

# تشغيل تدقيق أمان توزيع المفاتيح الكمومية بالمتغيرات المستمرة (CV-QKD)
node bin/c-vulncore.mjs scan . --cv-qkd

# التركيز على مراقبة شدة المذبذب المحلي أو حدود الضوضاء الفائضة تحديداً
node bin/c-vulncore.mjs scan . --lo-monitor
node bin/c-vulncore.mjs scan . --excess-noise

# تشغيل تدقيق تشفير التوصيل البيني للشرائح الفرعية السيليكونية Die-to-Die UCIe ومصادقة الرقائق
node bin/c-vulncore.mjs scan . --ucie

# التركيز في تدقيق UCIe على تشفير رابط Flit ومنع إعادة التشغيل (`C-SEC-062`) أو مصادقة الرقائق SPDM/DICE ونوافذ DMA (`C-SEC-063`)
node bin/c-vulncore.mjs scan . --ucie-link --ucie-protocol pcie
node bin/c-vulncore.mjs scan . --die-attestation

# تشغيل تدقيق ثوابت إشارات النبضات العصبية وانحراف موصلية الميمريستور التناظري
node bin/c-vulncore.mjs scan . --neuromorphic

# التركيز في التدقيق على تجاوز جهد نبضات LIF (`C-SEC-064`) أو انحراف الميمريستور و STDP (`C-SEC-065`)
node bin/c-vulncore.mjs scan . --spike-overflow --neuromorphic-model lif
node bin/c-vulncore.mjs scan . --memristor-drift
```

### 3.2. واجهة برمجة التطبيقات البرمجية (API)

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

// إنشاء تقرير OASIS SARIF 2.1.0 بتنسيق JSON
const sarifJson = formatSarifReport(results.allFindings);
```

### 3.3. خادم بروتوكول اللغة في الوقت الفعلي (LSP)

```bash
node bin/c-vulncore.mjs lsp
```

للحصول على إرشادات تكوين المحررات راجع [دليل تكامل المحررات](../../editors/README.md).

---

## 4. التحقق والاختبارات

يأتي `c-vulncore` مزوداً بحزمة اختبارات تضم **409 اختبارات للوحدات والتكامل** عبر كافة القواعد الـ 63 محققاً نسبة اكتشاف 100% وبدون أي إنذار كاذب:

```bash
npm test
npm run check:local
```

---

## 5. الترخيص

ترخيص MIT. انظر [LICENSE-MIT](../../LICENSE-MIT) لمزيد من التفاصيل.  
حقوق النشر (c) 2026 WebSec-Nexus.
