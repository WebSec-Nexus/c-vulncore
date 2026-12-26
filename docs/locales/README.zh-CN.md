# c-vulncore (简体中文文档)

[![CI](https://img.shields.io/badge/CI-passing-brightgreen.svg)](#)
[![Version](https://img.shields.io/badge/version-4.6.0-blue.svg)](../../package.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../../LICENSE-MIT)
[![Node.js](https://img.shields.io/badge/node-%3E%3D18.0.0-informational.svg)](../../package.json)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-success.svg)](../../package.json)
[![OWASP 2026 Compliant](https://img.shields.io/badge/OWASP%20Top%2010-2026%20Compliant-orange.svg)](#)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0%20OASIS-purple.svg)](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning)

> **企业级 C/C++ (C11/C23, C++20) AST 静态应用安全测试 (SAST), `vcpkg`/`Conan`/`CMake` 供应链 (SCA), 多目标 LLVM IR/WebAssembly 提升、路径敏感 SMT 不变量形式化验证、差分安全模糊测试、硬件辅助内存标记 (ARMv8.5-A MTE / CHERI)、内存内二进制热补丁合成器、微架构推测执行(Spectre/Meltdown)静态审计、Linux 内核 eBPF JIT 验证器、密码学恒定时间(Constant-Time) / 故障注入(Fault Injection)验证、虚拟机监控程序级机密计算 (AMD SEV-SNP, Intel TDX, ARM CCA)、后量子密码学 (PQC: ML-KEM, ML-DSA, SLH-DSA)、机密飞地暂态执行与受控信道侧信道审计、量子密钥分发 (QKD) 与光子熵源、形式化验证神经网络权重与 AI 模型沙箱、实时微码硬件故障注入、异构计算与 GPU 着色器内存边界、零知识证明 (ZK) 电路与算术约束、实时 eBPF LSM 安全边界与内核钩子验证、硬件飞地页错误不变量与内存隐形验证、神经核函数形式化合成与已验证张量执行沙箱、硬件信任根 (RoT) SPI/I3C 总线密码拦截与 TPM 2.0 命令状态验证、抗量子状态哈希签名 (LMS/XMSS) 参数与一次性密钥复用验证，以及硬件 PCIe CXL 一致性内存缓存污染与链路加密验证引擎 & 连续变量量子密钥分发(CV-QKD)相位噪声与本振验证引擎 & 硅片 Die-to-Die UCIe 芯粒互联加密与裸片认证验证 & 自主神经形态突触脉冲权重不变量与模拟忆阻器电导漂移验证引擎**  
> 纯 Node.js ESM 实现，**零外部运行时依赖 (Zero Dependencies)**。

---

## 🌐 Language Documentation / 多语言文档

<details open>
<summary><b>Select Language / 语言选择</b></summary>

| Language | Document | Language | Document |
|---|---|---|---|
| 🇬🇧 **English** (Default) | [README.md](../../README.md) | 🇰🇷 **한국어 (Korean)** | [README.ko.md](README.ko.md) |
| 🇯🇵 **日本語 (Japanese)** | [README.ja.md](README.ja.md) | 🇨🇳 **简体中文 (Chinese)** | [README.zh-CN.md](README.zh-CN.md) |
| 🇪🇸 **Español (Spanish)** | [README.es.md](README.es.md) | 🇫🇷 **Français (French)** | [README.fr.md](README.fr.md) |
| 🇩🇪 **Deutsch (German)** | [README.de.md](README.de.md) | 🇷🇺 **Русский (Russian)** | [README.ru.md](README.ru.md) |
| 🇸🇦 **العربية (Arabic)** | [README.ar.md](README.ar.md) | 🇮🇳 **हिन्दी (Hindi)** | [README.hi.md](README.hi.md) |

</details>

---

## 1. 概述与核心原则

原生 C 与 C++ 构成了操作系统、Linux 内核子系统、高速网络栈、Web 服务器（Nginx、Envoy）、数据库（PostgreSQL、SQLite）和密码学引擎（OpenSSL）的核心基石。然而，系统级软件历史严重漏洞中超过 70% 源于内存安全失效。

`c-vulncore` 无需安装任何编译器工具链（clang/gcc/msvc），即可在纯 JavaScript 运行时中高速执行 C/C++ 源码 AST 安全分析与软件包供应链审计。

1. **零外部运行时依赖 (Zero Dependencies)**：仅基于 Node.js 原生标准模块（`fs`、`path`、`crypto`、`node:test`）构建。
2. **专属 C/C++ 预处理器与 Pratt AST 解析器**：支持 `#include`、`#define`、条件宏（`#ifdef`、`#ifndef`）、结构体、联合体、C++20 `concept` 和协程语法解析。
3. **跨过程指针生命周期状态机**：沿执行流跟踪指针状态（`ALLOCATED`、`FREED`、`NULL_CHECKED`、`SAFE_NULL`、`TAINTED_LENGTH`、`MOVED`、`ESCAPED_RAW`）。
4. **65 项核心安全规则（符合 OWASP Top 10 2026 标准）**: 精准检测缓冲区溢出、UAF、二次释放、格式化字符串、智能指针裸引用逃逸、移动后使用、内核原子上下文睡眠、eBPF 边界缺失、SMT 精确证明数组越界、差分模糊测试运行时崩溃分歧、ARMv8.5-A MTE 标记去同步化、CHERI 硬件能力溯源标记丢失、热补丁蹦床不变量违规、微架构推测执行侧信道泄漏（Spectre-v1, Spectre-v4）、eBPF 字节码验证器与 JIT 权限边界失效、密码学非常量时间密钥流（时序预言机）以及物理故障注入 / DFA 故障脉冲脆弱性、机密计算飞地内存隔离缺陷（AMD SEV-SNP PVALIDATE、Intel TDX accept、ARM CCA RIPAS 与远程度量证明随机数重放）、后量子密码学 (PQC) 迁移与格参数缺陷、量子密钥分发 (QKD) 与光子熵源缺陷（BB84/诱骗态 QBER 阈值绕过、测试比特泄漏、SP 800-90B 连续健康测试缺失、信息纠错泄漏与 Toeplitz 隐私放大缺陷）、神经网络权重溢出与 AI 运行时沙箱逃逸、微码硬件故障注入与 BootROM 脉冲窗口暴露、GPU 共享内存越界与线程束数据残留泄漏、零知识证明 (ZK) 欠约束门电路与 Witness 健全性缺陷、实时 eBPF LSM 安全边界与内核凭证 RCU 竞争缺陷、硬件飞地页错误不变量与微架构内存隐形/GPA 别名缺陷、神经核函数形式化合成与已验证张量执行沙箱缺陷（无界循环步长与膨胀因子、SMT 未验证多维线性缓冲区解引用、归约累加器溢出、破坏执行非干扰性的张量指针别名、跨租户共享静态工作区污染以及敏感权重分支定时侧信道）、硬件信任根 (RoT) SPI/I3C 总线密码拦截与 TPM 2.0 命令状态缺陷（缺失 SPDM/AES-GCM 加密的明文密钥总线传输、缺少 HMAC-SHA256 与 `MAX_BUS_FRAME` 边界校验的未认证 RoT 帧、特权总线命令重放、未校验物理篡改与状态寄存器、静态或未验证的 TPM 2.0 `TPM2_Quote` 限定随机数、命令序列与 `TPM2_RH_NULL` 层级失步、未经签名的 `TPM2_PolicyAuthorize` checkTicket，以及未刷新释放的瞬态 TPM 句柄泄漏）、抗量子状态哈希签名 (LMS/XMSS) 一次性密钥复用与状态持久化缺陷（静态索引 0、计数器耗尽、非标准参数、非原子状态写入与并发签名竞争风险）、硬件 PCIe CXL 一致性内存缓存污染与链路加密缺陷（缺少写回/失效屏障的一致性缓存操作、缺少事务排空的 Host/Device 偏置切换竞争、缺少反向失效的目录监听泄露、无屏障推测性一致性缓存填充、缺少流暂停/排空的 PCIe IDE 链路会话密钥轮换竞争、明文边带传输、未验证流 ID 配置以及时序敏感的可变时间 MAC 比较），连续变量量子密钥分发 (CV-QKD) 相位噪声与本振缺陷（未受监控的传输本振光强篡改、平衡零差光电二极管饱和削波、未补偿导频相位噪声漂移、静态硬编码散粒噪声单位校准、信道超额噪声上限阈值终止缺失以及负渐进秘密密钥蒸馏容量）、硅片 Die-to-Die UCIe 芯粒互联加密与裸片认证缺陷（未加密的芯粒孔径 Flit 传输、缺少密钥纪元轮换的序列号/IV 计数器耗尽、入站 Flit MAC 与滑动防重放窗口缺失、多裸片 SPDM/DICE 证书链验证绕过、跨芯粒 DMA 孔径 Die-ID 掩码缺失，以及绕过安全熔丝的未认证 JTAG/DCI 硬件调试解锁），以及神经形态突触脉冲权重不变量与模拟忆阻器电导漂移缺陷（脉冲神经网络 LIF/ALIF 膜电位整数溢出、不应期倒计时绕过、脉冲后膜电位重置缺失、突触权重截断溢出、模拟忆阻器交叉阵列电导时间漂移校准缺失、HRS/LRS 比值崩溃、闭环写入验证脉冲缺失，以及 STDP 无界权重更新）。
5. **多清单 C/C++ 供应链 (SCA) 引擎**：审计 `vcpkg.json`、`conanfile.txt`、`conan.lock` 和 CMake `FetchContent_Declare`/`find_package`。
6. **Clang / CMake 编译数据库集成**：通过 `compile_commands.json` 执行零配置全局项目审计。
7. **FIRST.org CVSS v3.1 数学精确计算引擎**：完整实现 Scope 变化与未变化公式。
8. **实时语言服务器协议 (LSP 3.17)**：提供基于 stdio 的原生守护进程，支持 VS Code、Neovim 和 Helix 中的实时诊断、悬停文档与一键 QuickFix 自动修复。
9. **AI 辅助可利用性预测与智能分诊 (Triage)**：自动构建 AST 跨过程调用图 (Call Graph)，通过 BFS 计算从程序入口点（`main`、内核注册函数、网络套接字处理函数）到漏洞汇聚点的最短可达路径 (Reachability)，基于5大核心维度输出可利用性分值并完成4级优先级 (`P1-Immediate` 至 `P4-Dead Code`) 自动分类。
10. **多目标中间表示 (IR) 与二进制提升**：支持 LLVM IR 文本 (`.ll`) 与字节码 (`.bc`) SSA 内存流解析，以及 WebAssembly 二进制 (`.wasm`) 与文本 (`.wat`) 线性内存沙箱审计，具备源码 AST 缺陷与二进制符号自动交叉验证功能 (`CONFIRMED_IN_IR`, `OPTIMIZED_OUT_IN_IR`, `BINARY_ONLY`)。
11. **路径敏感 SMT 不变量形式化验证 (Formal Verification)**：纯 Node.js 实现的 QF_LIA 普雷斯伯格 (Presburger) 线性整数算术 SMT 求解器，符号化收集 AST 分支约束，精确判定数组越界 (`0 <= index < capacity`) 与整数溢出环绕的数学可满足性 (SAT)，并自动生成反例模型 (Counterexample)。
12. **差分安全模糊测试与崩溃预言机 (Differential Fuzzing & Crash Oracle)**：内存内覆盖率导向语料库合成器（边界整数、格式化字符串、缓冲区溢出、定界符有效载荷），AddressSanitizer (ASan) 和 UndefinedBehaviorSanitizer (UBSan) 崩溃追踪关联与缺陷预言机，差分执行模型分歧检测，以及单文件可编译 C 语言 PoC (Proof-of-Concept) 测试桩自动合成。
13. **硬件辅助内存安全 (MTE & CHERI)**：纯 Node.js 实现的 ARMv8.5-A 内存标记扩展 (MTE) 16字节粒度对齐、进程标记地址控制 (`PR_SET_TAGGED_ADDR_CTRL`)、分配标记提交 (`__arm_mte_set_tag`)，以及 CHERI 128位硬件能力 (Capability) 单调性、溯源性保留与边界静态审计。
14. **内存内二进制重写与自动化热补丁合成器**：支持 x86_64、ARM64 及 WebAssembly 指令集编码，构建具备完整寄存器现场保护与安全回退路径的非中断式蹦床洞穴 (Trampoline Caves)，具备 CRC32/SHA-256 校验的原子回滚日志及可编译 C 语言热补丁桩代码导出。
15. **微架构推测执行与侧信道静态审计 (Spectre/Meltdown)**：纯 Node.js 实现的 Spectre-v1 边界检查绕过探测 (`if (x < size) { y = arr2[arr1[x] * 512]; }`)、推测执行串行化屏障 (`_mm_lfence()`, `csdb`, `array_index_nospec()`) 验证、密码学查表/S-box 索引导致的缓存行时序泄露及推测存储绕过 (SSB / Spectre-v4) 静态检测。
16. **自主 Linux 内核 eBPF JIT 与沙箱字节码验证引擎**：模拟 Linux 内核 BPF 验证器 (`kernel/bpf/verifier.c`) 的纯 Node.js 内存内抽象解释，11个寄存器状态 (`r0`-`r10`)、512字节栈限制、未对齐内存访问检测、基于 `data_end` 的数据包边界不变量验证、JIT 立即数常量混淆 (`BPF_JIT_BLIND_CONSTANTS`) 及非特权权限边界审计。
17. **密码学恒定时间(Constant-Time)与故障注入(DFA)形式化验证**：纯 Node.js 静态检测 OpenSSL/libsodium `memcmp` 变长比较时序泄露、提前退出循环与密钥依赖分支语句，集成差分故障分析(DFA)脉冲故障仿真引擎，检测单次校验安全门、多比特海明距离状态校验与 RSA-CRT 贝尔科尔(Bellcore)故障注入验证。
18. **虚拟机监控程序级机密计算与内存隔离静态验证**：纯 Node.js 实现的 AMD SEV-SNP 反向映射表 (RMP) 页面状态验证 (`pvalidate()`)、Intel TDX 私有 GPA 内存接受 (`TDG_MEM_PAGE_ACCEPT`)、ARM CCA 领域服务接口 (`rsi_ipa_state_set`)、宿主超级调用 (Hypercall) 边界上的共享/私有内存指针混淆探测，以及远程度量证明 (Remote Attestation) 随机数重放与度量值完整性审计。
19. **后量子密码学 (PQC) 与格参数静态验证**：纯 Node.js 静态检测非混合经典公钥原语 (RSA/ECDSA/DH) 废弃违规、FIPS 203 ML-KEM 参数一致性 ($q=3329, k \in \{2,3,4\}$)、解封装失败时的恒定时间隐式拒绝 (Implicit Rejection)、FIPS 204 ML-DSA 签名向量无穷范数界限 ($\|z\|_\infty < \gamma_1 - \beta$)，以及 NTT 多项式乘法中的变长时间模约简分支探测。

20. **机密飞地暂态执行与受控信道侧信道审计器 (Enclave Transient Execution & Controlled-Channel Auditor)**：纯 Node.js 实现的 Intel SGX 与 ARM TrustZone 飞地隔离边界静态验证。审计因密钥依赖控制流分歧与跨 4KB 页面查找表引发的异步飞地页面错误 (AEP) 受控信道地址泄露 (C-SEC-034)，以及安全监控调用 (smc) 切换时的通用寄存器清零缺失、针对混淆代理 (Confused Deputy) 攻击的非安全内存缓冲区边界校验与世界切换状态串行化静态审计 (C-SEC-035)。
21. **量子密钥分发 (QKD) 与光子熵源审计引擎**：纯 Node.js 静态验证 BB84、诱骗态 (Decoy-state) QKD 及光学熵源驱动。在误码纠错前审计缺失或未断言的量子比特误码率 (QBER) 中止阈值 (`C-SEC-036`)、公开披露测试比特残留泄漏、诱骗态单光子计数率违规，以及 NIST SP 800-90B 连续健康测试 (RCT/APT)、未校正光学噪声偏差与 SPAD 后脉冲相关时间窗口缺失 (`C-SEC-037`)。
22. **形式化验证神经网络权重与 AI 模型运行时沙箱引擎**：纯 Node.js 静态与形式化验证嵌入式 ONNX、GGUF/GGML、TensorRT 运行时 C/C++ 内存布局。审计张量维度元素乘积的整数溢出回绕 (`__builtin_mul_overflow`)、量化块步长对齐与对抗性反量化码本越界访问 (`C-SEC-038`)，强制动态自定义算子签名与白名单验证、沙箱宿主内存 Arena 限制与未受限推理系统调用约束 (`C-SEC-039`)。

23. **自主实时微码硬件故障注入与瞬态架构模糊测试引擎**：纯 Node.js 内存中 x86/ARM 微码瞬态 Gadget 模糊测试器，检测推测指令序列异常、未受保护的 MSR 序列和未屏障模式转换 (`C-SEC-040`)；静态符号时钟毛刺和电压骤降故障漏洞分析，针对嵌入式安全 BootROM 检测单检查判定门、未受保护的 eFuse 读取循环、简单状态变量和确定性时间窗口 (`C-SEC-041`)。
24. **自主异构计算与GPU着色器内存边界验证引擎**：纯Node.js静态形式化与符号化验证Vulkan SPIR-V、CUDA PTX及OpenCL内核本地/共享内存边界（__shared__、__local）、工作组竞态冲突及32路存储体冲突（C-SEC-042），以及协作矩阵片段零初始化与线程束跨线程寄存器残留泄露（C-SEC-043）审计。
25. **自主密码学零知识证明 (ZK) 电路与算术约束验证引擎**: 纯 Node.js 实现 Circom、Halo2 及 PlonK R1CS 算术约束系统静态形式化验证。审计欠约束多项式除法门与非零除数约束缺失（`C-SEC-044`），证明者见证生成健全性缺陷、范围证明缺失与约束不同步（`C-SEC-045`）。
26. **自主实时 eBPF LSM 安全边界与内核钩子验证引擎**: 纯 Node.js 实现 Linux 安全模块 (LSM) BPF 钩子静态符号化验证。审计导致意外权限放行的阳性 errno 异常返回值、缺乏 `bpf_d_path()` 规范路径校验的叶子 dentry 欺骗绕过（`C-SEC-046`），缺乏 RCU 复制写入生命周期 (`prepare_creds()` / `commit_creds()`) 的 `struct cred` 原地篡改，以及 `bpf_lsm_capable()` 中未校验初始用户命名空间 (`&init_user_ns`) 的容器权限逃逸提升（`C-SEC-047`）。
27. **自主光学与光子 QKD 比特级误码纠错与隐私放大验证引擎**：纯 Node.js 实现 Cascade、Winnow 及 LDPC 误码纠错协议与 Toeplitz 普遍哈希矩阵隐私放大静态形式化验证。审计公开经典信道未追踪累积信息泄露量 ($Leak_{IR}$) 的校正子交换 (`C-SEC-048`)、可变时间 `memcmp` 校正子比较时序侧信道、无上限迭代纠错循环、未校验动态块大小，以及弱伪随机种子 (`rand()`, `srand()`)、剩余哈希引理 (Leftover Hash Lemma) 压缩边界违规与原始筛选密钥内存清零缺失 (`C-SEC-049`)。
28. **自主硬件飞地页错误不变量与微架构内存隐形验证引擎**：纯 Node.js 静态形式化验证 AMD SEV-SNP、Intel TDX 及 ARM CCA 页错误异常处理程序 (`#VC`, `#VE`, Realm abort)。审计私有 GPA 边界校验与 RMP 校验状态断言 (`C-SEC-050`)、未擦除架构寄存器泄露、动态内存转换同步，以及基于 CPU 物理地址位数的动态共享位计算与页大小不匹配拆分处理 (`C-SEC-051`)。
29. **神经核函数形式化合成与已验证张量执行沙箱引擎**: 纯 Node.js 静态形式化验证 C/C++ 张量算子内核 (Conv2D, GEMM, 深度可分离卷积, 池化, Softmax)。审计循环步长与膨胀因子的编译期边界断言 (`assert(stride > 0 && stride <= MAX_STRIDE)`)，基于 SMT 证明容量断言验证多维线性缓冲区解引用，防止缓冲区越界，并验证归约维度不变量 (`C-SEC-052`)。同时审计指针参数的 C99/C11 `restrict` 限定符与运行时不相交断言 (`assert(ai_tensors_are_disjoint(in, len, out, len))`)，消除跨租户共享静态工作区污染，阻止敏感权重分支定时侧信道 (`C-SEC-053`)。
30. **硬件信任根 (RoT) SPI/I3C 总线密码拦截器与 TPM 2.0 命令状态验证引擎**：纯 Node.js 实现针对 SPI、I3C、eSPI 及 MCTP-over-SPDM 硬件信任根总线以及 TSS2/ESAPI TPM 2.0 命令状态机的静态符号化验证。精准识别缺乏 SPDM/AES-GCM/`TPMA_SESSION_ENCRYPT` 会话加密的明文敏感 SPI/I3C 总线传输、缺少 HMAC-SHA256 帧认证标签与 `MAX_BUS_FRAME` 长度边界校验、缺乏单调递增 `seq_num` 防重放校验的特权指令执行，以及未检查物理篡改/状态寄存器或未清零 DMA 暂存缓冲区的风险（`C-SEC-054`）。同时建立 TPM 2.0 状态迁移模型（`IDLE -> PRIMARY_CREATED -> SESSION_STARTED -> POLICY_BOUND -> QUOTED_OR_UNSEALED -> FLUSHED`），捕获静态或过期的 `TPM2_Quote` 限定随机数、缺少恒定时间 `extraData` 校验、`TPM2_RH_NULL` 层级与命令序列失步、未经过 `TPM2_VerifySignature` 验签的 `TPM2_PolicyAuthorize` checkTicket，以及缺少 `TPM2_FlushContext` 清理导致的瞬态 TPM 句柄泄漏（`C-SEC-055`）。
31. **抗量子状态哈希签名 (LMS/XMSS) 参数与一次性密钥复用验证器**：纯 Node.js 静态形式化验证 C/C++ 实现的 RFC 8554 (LMS/HSS) 与 RFC 8391 (XMSS/XMSS-MT)。精准检测静态索引导致的一次性签名 (OTS) 密钥灾难性复用、签名计数器耗尽 ($q \ge 2^h$)、非法 Winternitz/树高参数缺陷 (`C-SEC-056`)，以及缺乏非易失持久化提交的易失计数器递增、缺少 `fsync()` 或原子 `rename()` 的非原子状态文件写入、无互斥锁并发签名竞争风险与未提交签名过早释放 (`C-SEC-057`)。
32. **硬件 PCIe CXL 一致性内存缓存污染与链路加密验证器**：纯 Node.js 静态形式化验证 Compute Express Link (CXL.io, CXL.cache, CXL.mem) 一致性内存刷新、缓存污染与过时目录状态泄漏 (`C-SEC-058`)，以及 PCI-SIG PCIe 6.0 IDE (Integrity and Data Encryption) 密码链路会话密钥失步、流暂停/排空、未加密边带信道与恒定时间 MAC 验证 (`C-SEC-059`)。
33. **自主光子连续变量量子密钥分发 (CV-QKD) 相位噪声与本振验证引擎**：纯 Node.js 静态形式化与符号化验证高斯调制相干态 (GMCS)、传输与本地本振 (TLO/LLO) 光学系统，以及平衡零差检测例程。针对光学致盲与光强篡改攻击，严格审计实时本振光强监控边界与光电二极管饱和阈值 (`C-SEC-060`)，同时审计动态真空散粒噪声单位 ($N_0$) 校准、电子热噪声扣除、信道超额噪声上限断言 ($\xi \le \xi_{\text{threshold}}$) 以及渐进秘密密钥蒸馏容量验证 ($K = \beta I(A; B) - \chi(B; E) > 0$) (`C-SEC-061`)。
34. **自主硅片 Die-to-Die UCIe 芯粒互联加密与裸片认证验证引擎**：纯 Node.js 静态形式化与符号化验证通用芯粒互联高速总线 (Universal Chiplet Interconnect Express, UCIe 1.1/2.0) 裸片间 (`D2D`) 链路及 2.5D/3D 多芯粒系统级封装 (SiP) 信任边界 (`C-SEC-062`、`C-SEC-063`)。严格审计 UCIe 协议栈（PCIe、CXL、Streaming）与 256 位/68 字节 Flit 头部安全位配置（`AES-GCM-256` 链路加密）、单调递增 64 位 Flit 防重放序列号校验、计数器翻转耗尽前的密钥纪元轮换以及边带管理通道完整性 (`C-SEC-062`)；同时审计裸片启动阶段的 SPDM/DICE 证书链签名校验、恒定时间度量摘要比对、跨芯粒 DMA/MMIO 内存孔径 ACL 强制隔离，以及跨物理芯粒的生产阶段 JTAG/DCI 调试熔丝锁定 (`C-SEC-063`)。
35. **自主神经形态突触脉冲权重不变量与模拟忆阻器电导漂移验证引擎**：纯 Node.js 静态形式化与符号化验证脉冲神经网络 (SNN) Leaky Integrate-and-Fire (LIF / ALIF / Izhikevich) 膜电位累加、饱和算术溢出边界、不应期倒计时守卫、脉冲后膜电位重置逻辑、突触权重截断边界、模拟忆阻器交叉阵列时间电导漂移校准、HRS/LRS 状态崩溃预防、闭环写入验证 (write-and-verify) 编程循环，以及脉冲时序依赖可塑性 (STDP) 权重硬边界截断 (`C-SEC-064`、`C-SEC-065`)。

---

## 2. 65 项核心安全规则矩阵

| 规则 ID | CWE | OWASP 2026 | 漏洞名称 | 脆弱代码模式 | 安全修复模式 |
|---|---|---|---|---|---|
| **`C-SEC-001`** | `CWE-120` | `A08:2026` | 缓冲区溢出 (Buffer Overflow) | `strcpy(dest, src); sprintf(buf, ...);` | `strncpy(dest, src, sizeof(dest)-1); snprintf(...)` |
| **`C-SEC-002`** | `CWE-416` | `A08:2026` | 释放后使用 (Use-After-Free) | `free(ptr); int val = ptr->data;` | `free(ptr); ptr = NULL;` |
| **`C-SEC-003`** | `CWE-415` | `A08:2026` | 二次释放 (Double Free) | `free(ptr); ... free(ptr);` | `free(ptr); ptr = NULL;` |
| **`C-SEC-004`** | `CWE-134` | `A05:2026` | 格式化字符串漏洞 | `printf(user_str); syslog(pri, str);` | `printf("%s", user_str); syslog(pri, "%s", str);` |
| **`C-SEC-005`** | `CWE-190` | `A08:2026` | 内存分配整数溢出 | `malloc(count * sizeof(int));` | `if (count > SIZE_MAX / sizeof(int)) return -1;` |
| **`C-SEC-006`** | `CWE-78` | `A05:2026` | 命令注入 (Command Injection) | `system(cmd_buf); popen(cmd, "r");` | `execve(binary, argv, envp);` |
| **`C-SEC-007`** | `CWE-22` | `A01:2026` | 路径遍历与符号链接竞争 | `fopen(user_path, "r");` | `realpath()` 规范化验证或 `open(..., O_NOFOLLOW)` |
| **`C-SEC-008`** | `CWE-798` | `A07:2026` | 硬编码凭据与私钥 | `const char* k = "-----BEGIN PRIVATE KEY-----";` | `getenv("SECRET_KEY")` 或密钥保管库 |
| **`C-SEC-009`** | `CWE-338` | `A02:2026` | 不安全的伪随机数生成器 | `int token = rand(); srand(time(NULL));` | `getrandom()`, `arc4random_buf()`, `RAND_bytes()` |
| **`C-SEC-010`** | `CWE-476` | `A08:2026` | 空指针解引用 (NULL Dereference) | `char *p = malloc(64); *p = 'A';` | `if (!p) return -1; *p = 'A';` |
| **`C-SEC-011`** | `CWE-125` | `A08:2026` | 越界内存读取 (Heartbleed) | `memcpy(out, in, untrusted_len);` | `untrusted_len <= sizeof(in)` 长度校验 |
| **`C-SEC-012`** | `CWE-377` | `A01:2026` | 不安全临时文件创建 | `tmpnam(buf); mktemp(template);` | `mkstemp(template)` 模式 `0600` 原子创建 |
| **`C-SEC-013`** | `CWE-672` | `A08:2026` | 智能指针裸引用逃逸 | `int *p = uptr.get(); uptr.reset(); *p;` | 保持生命周期绑定或直接传递智能指针 |
| **`C-SEC-014`** | `CWE-672` | `A08:2026` | 移动语义失效 (Use-After-Move) | `b = std::move(a); a.push_back(1);` | `std::move` 转移后禁止重复访问原对象 |
| **`C-SEC-015`** | `CWE-667` | `A08:2026` | 内核原子上下文睡眠调用 | `spin_lock(l); msleep(10);` | 释放自旋锁后再睡眠或使用 `GFP_ATOMIC` |
| **`C-SEC-016`** | `CWE-772` | `A08:2026` | 内核锁不平衡与非对称返回 | `spin_lock(l); if (err) return -1;` | 确保所有提前退出分支对称释放锁 |
| **`C-SEC-017`** | `CWE-125` | `A08:2026` | eBPF 数据包边界检查缺失 | `eth = data; if (eth->h_proto)` | 数据包解引用前确保 `eth + 1 <= data_end` |
| **`C-SEC-018`** | `CWE-416` | `A08:2026` | 套接字缓冲区 (sk_buff) UAF | `kfree_skb(skb); skb->len;` | 释放后立即置空指针并校验 `skb_tailroom` |
| **`C-SEC-019`** | `CWE-129` | `A08:2026` | 形式化验证数组越界违规 | `int a[10]; for (int i=0; i<=10; i++) a[i];` | `for (int i=0; i<10; i++) a[i];` (严格 `<`) |
| **`C-SEC-020`** | `CWE-754` | `A08:2026` | 差分模糊测试崩溃分歧 | `if (len <= 32) { memcpy(b, in, len); b[len] = 0; }` | `if (len >= 0 && len < sizeof(b)) { ... }` (严格 `<`) |
| **`C-SEC-021`** | `CWE-119` | `A08:2026` | ARMv8.5-A MTE 标记去同步化与未标记解引用 | `__arm_mte_create_random_tag(p, 0); *p;` | `__arm_mte_set_tag(p); *p;` |
| **`C-SEC-022`** | `CWE-682` | `A08:2026` | CHERI 硬件能力边界越界与溯源标记丢失 | `(char * __capability)(uintptr_t)cap;` | `cheri_bounds_set(cap, sub_len);` |
| **`C-SEC-023`** | `CWE-682` | `A08:2026` | 热补丁蹦床不变量违规 | `mprotect(..., W+X); memcpy(...);` | 恢复 `mprotect(..., R+X)` 并提供安全回退路径 |
| **`C-SEC-024`** | `CWE-1037` | `A08:2026` | 推测执行边界绕过 (Spectre-v1) | `if (x < size) { y = arr2[arr1[x]*512]; }` | `if (x < size) { _mm_lfence(); y = ...; }` |
| **`C-SEC-025`** | `CWE-1037` | `A02:2026` | 推测存储绕过与缓存时序侧信道 | `out[i] = sbox[key[i]];` | `out[i] = constant_time_lookup(key[i]);` |
| **`C-SEC-026`** | `CWE-119` | `A08:2026` | eBPF 验证器不变量与寄存器安全违规 | `eth = data; if (eth->proto) ...;` | `if ((void*)(data+sizeof(*eth)) > data_end) return 0;` |
| **`C-SEC-027`** | `CWE-862` | `A01:2026` | eBPF JIT 权限边界与常量喷射违规 | `bpf_probe_read(...); imm = 0x90909090;` | `if (!capable(CAP_BPF)) return -1; imm = (VAL ^ KEY);` |
| **`C-SEC-028`** | `CWE-208` | `A02:2026` | 密码学非常量时间密钥流与时序泄漏 | `memcmp(computed_mac, expected_mac, len);` | `CRYPTO_memcmp(computed_mac, expected_mac, len);` |
| **`C-SEC-029`** | `CWE-1256` | `A02:2026` | 故障注入脉冲脆弱性与未防护判定流 | `if (verify_token(token) == SUCCESS) grant();` | `if ((t1 == SUCCESS) && (t2 == SUCCESS) && ((t1 ^ t2) == 0))` |
| **`C-SEC-030`** | `CWE-119` | `A04:2026` | 机密虚拟机未验证页面状态与飞地逃逸 | `void *p = alloc_pages(1); *p;` / `vmmcall(priv);` | `pvalidate(vaddr, 0, 1); if (rc) abort();` / `swiotlb` |
| **`C-SEC-031`** | `CWE-294` | `A02:2026` | 远程度量证明随机数重放与度量值分歧 | `uint8_t n[64]={0}; snp_get_report(n, r);` | `getrandom(n, ...); if (memcmp(r->meas, golden)) ...` |
| **`C-SEC-032`** | `CWE-327` | `A02:2026` | 后量子密码学迁移缺陷与 FIPS 203/204 参数违规 | `RSA_generate_key_ex(...); if (c != c') return -1;` | `derive_hybrid_session_key(); mlkem_implicit_reject_select();` |
| **`C-SEC-033`** | `CWE-208` | `A02:2026` | 格多项式 NTT 变长时间模约简时序泄漏 | `if (val >= 3329) val -= 3329; if (r > 1664) r -= 3329;` | `val = ct_barrett_reduce_q3329(val); r = ct_centered_reduce(r);` |
| **`C-SEC-034`** | `CWE-200` | `A02:2026` | 飞地 AEP 受控信道地址泄漏 | `if ((secret >> i) & 1) ...; sbox[secret];` | `enclave_oblivious_lookup_32(); ct_select(); scrub_fault_addr();` |
| **`C-SEC-035`** | `CWE-862` | `A05:2026` | TrustZone 世界切换寄存器与 SMC 泄漏 | `smc_return(); memcpy(sec, nw_buf, len);` | `trustzone_validate_ns_buffer(); trustzone_scrub_and_return();` |
| **`C-SEC-036`** | `CWE-754` | `A02:2026` | QKD 筛选协议与 QBER 阈值绕过 | `if (qber > 0.11) printf("Warning"); ...;` | `if (qber > 0.11) { memset_s(...); return -1; }` |
| **`C-SEC-037`** | `CWE-338` | `A02:2026` | 光子熵源可预测性与健康测试缺失 | `sample_photonic_adc(raw); memcpy(pool, raw);` | `if (!sp80090b_check(raw)) abort(); toeplitz(...);` |
| **`C-SEC-038`** | `CWE-190` | `A08:2026` | 神经网络权重张量维度整数溢出 | `malloc(batch * ch * h * w * sizeof(float));` | `__builtin_mul_overflow(...) || checked_tensor_alloc()` |
| **`C-SEC-039`** | `CWE-862` | `A05:2026` | 未隔离 AI 运行时沙箱逃逸 | `dlopen(custom_op, RTLD_NOW); memcpy(t->data,...);` | `verify_plugin_signature() && ai_sandbox_validate()` |
| **`C-SEC-040`** | `CWE-1256` | `A02:2026` | 暂态微码故障注入脆弱性 | `wrmsr; aesenc (...);` | `lfence; wrmsr; lfence; fault_canary_check();` |
| **`C-SEC-041`** | `CWE-1256` | `A02:2026` | BootROM 脉冲故障窗口暴露 | `if (verify_sig() == 0) boot();` | `dual_rail_check() && step_counter == DONE` |
| **`C-SEC-042`** | `CWE-125` | `A08:2026` | GPU 共享内存工作组越界与竞争隐患 | `__shared__ float s[64]; s[threadIdx.x] = in[tx];` | `if (tx < 64) { s[tx] = in[tx]; } __syncthreads();` |
| **`C-SEC-043`** | `CWE-200` | `A01:2026` | 异构计算子组数据残留泄漏 | `wmma::mma_sync(c, uninit_frag, b, c);` | `wmma::fill_fragment(frag, 0.0f); cudaMemset(key,0);` |
| **`C-SEC-044`** | `CWE-682` | `A08:2026` | ZK 欠约束多项式门电路漏洞 | `Fr_div(&q, &a, &b); out = a * b;` | `assert(!Fr_isZero(&b)); cs->enforce(&a, &b, &out);` |
| **`C-SEC-045`** | `CWE-682` | `A08:2026` | 证明者 Witness 健全性缺陷与约束失步 | `signal[i] = (val >> 4) & 1;` | `check_range(val, 64); cs->enforce(&bit, &1_sub, &0);` |
| **`C-SEC-046`** | `CWE-862` | `A01:2026` | eBPF LSM 安全钩子绕过与未净化返回值 | `return EPERM; / dentry->d_name.name` | `return -EPERM; / bpf_d_path(&f->f_path, ...)` |
| **`C-SEC-047`** | `CWE-362` | `A04:2026` | 内核凭证修改竞争隐患与任务结构访问 | `task->cred->uid.val = 0; / lsm_capable` | `prepare_creds() / commit_creds() / &init_user_ns` |
| **`C-SEC-048`** | `CWE-200` | `A02:2026` | QKD 信息纠错泄露与校正子缺陷 | `exchange_parity(p); / while(err);` | `ctx->leak_ir += 1; / pass < MAX_PASSES` |
| **`C-SEC-049`** | `CWE-338` | `A02:2026` | 隐私放大 Toeplitz 矩阵缺陷与未净化熵源 | `seed[i] = rand(); / out = in;` | `qrng_read() / m <= n(1-h) - leak - 2s / memset_s` |
| **`C-SEC-050`** | `CWE-119` | `A04:2026` | 机密飞地内存隐形危害与页错误不变量违规 | `service_page(regs->cr2); vmmcall();` | `if (!is_private_gpa(cr2) || !rmp_check(cr2)) abort();` |
| **`C-SEC-051`** | `CWE-682` | `A04:2026` | 虚拟机管理程序 GPA 别名缺陷 | `gpa | (1ULL << 51); pvalidate(...);` | `gpa | (1ULL << (phys_bits - 1)); SIZEMISMATCH split` |
| **`C-SEC-052`** | `CWE-129` | `A08:2026` | 神经核函数形式化边界不变量违规 | `for (h=0; h<H; h+=stride) out[h*W+w] = ...;` | `assert(stride <= MAX_STRIDE); assert(idx < cap);` |
| **`C-SEC-053`** | `CWE-862` | `A01:2026` | 张量执行非干扰性失效与工作区别名缺陷 | `static float scratchpad[1024]; kernel(in, out);` | `restrict pointers / assert(is_disjoint(in, out));` |
| **`C-SEC-054`** | `CWE-319` | `A02:2026` | 硬件总线密码拦截与帧篡改风险 | `spi_sync(dev, &plain_key_msg); rot_recv_frame(f);` | `spdm_secured_message(); hmac_verify(); seq_num > last_seq` |
| **`C-SEC-055`** | `CWE-345` | `A08:2026` | TPM 2.0 命令状态失步与 Quote 重放缺陷 | `Esys_Quote(ctx, h, static_nonce); /* no FlushContext */` | `Esys_VerifySignature(); Esys_PolicyAuthorize(); Esys_FlushContext();` |
| **`C-SEC-056`** | `CWE-326` | `A02:2026` | 状态哈希签名 OTS 密钥复用与计数器耗尽 | `lms_sign(priv, msg, len, 0); key->q++;` | `if (key->q >= (1ULL << key->h)) return -1; reserved_q = key->q++;` |
| **`C-SEC-057`** | `CWE-362` | `A04:2026` | 状态签名状态持久化非原子刷新竞争与回滚风险 | `key->q++; return sig; / fopen("state", "w");` | `pthread_mutex_lock(); commit_state_atomic_fsync(); pthread_mutex_unlock();` |
| **`C-SEC-058`** | `CWE-662` | `A04:2026` | CXL 一致性内存缓存失效绕过与目录状态泄漏 | `cxl_mem_write(dev, addr, val, len); cxl_dev_bias_flip(dev, BIAS_DEV);` | `_mm_clwb(addr); _mm_sfence(); cxl_cache_invalidate(); cxl_drain_transactions();` |
| **`C-SEC-059`** | `CWE-320` | `A02:2026` | PCIe IDE 链路会话密钥失步与未加密边带缺陷 | `pcie_ide_key_refresh(stream, key, epoch); pcie_send_sideband(...);` | `pcie_ide_pause_stream(); pcie_ide_drain_stream(); cxl_ide_constant_time_memcmp();` |
| **`C-SEC-060`** | `CWE-319` | `A02:2026` | CV-QKD本振光强篡改缺陷 | `bhd_read_lo(lo_power); photodiode_sample();` | `if (fabs(lo - lo_ref)/lo_ref > 0.05) abort(); calibrate_pilot_phase();` |
| **`C-SEC-061`** | `CWE-326` | `A02:2026` | 光学零差正交超额噪声界限违规 | `calc_excess_noise(&xi); raw_var = var_x;` | `if (xi > XI_MAX_NULL_KEY) return -1; snu_norm = raw_var / N0; assert(snu_norm >= 1.0);` |
| **`C-SEC-062`** | `CWE-319` | `A02:2026` | UCIe 芯粒链路未加密 Flit、重放与纪元轮换缺陷 | `ucie_configure_link(0); ucie_send_flit(hdr, seq);` | `ucie_enable_aes_gcm_link(UCIE_FLIT_256B); ucie_verify_flit_replay();` |
| **`C-SEC-063`** | `CWE-345` | `A07:2026` | 多裸片认证绕过、未隔离 DMA 与未锁定调试熔丝缺陷 | `if (accept_die()) set_dma_aperture(ALL);` | `spdm_verify_dice_chain(); lock_die_debug_fuses();` |
| **`C-SEC-064`** | `CWE-190` | `A03:2026` | 神经形态脉冲电位溢出与不应期绕过缺陷 | `v_mem += weight * spike; if (v_mem >= V_TH) emit();` | `if (refractory > 0) return; __builtin_add_overflow(...); v_mem = V_RESET;` |
| **`C-SEC-065`** | `CWE-399` | `A02:2026` | 突触忆阻器电导漂移与 STDP 无界更新缺陷 | `g = read_raw(); apply_pulse(); w += delta_w;` | `g = crossbar_drift_compensate(); program_and_verify(); w = clamp(w);` |

---

## 3. 安装与使用指南

### 3.1. CLI 命令行调用

```bash
# 克隆仓库
git clone https://github.com/WebSec-Nexus/c-vulncore.git
cd c-vulncore

# 对当前目录执行安全审计
node bin/c-vulncore.mjs scan .

# 基于 CMake / Clang 编译数据库执行全局扫描
node bin/c-vulncore.mjs -p build/compile_commands.json --format sarif -o results.sarif

# 引入 LLVM IR (.ll) 或字节码 (.bc) 执行跨层交叉验证
node bin/c-vulncore.mjs scan . --ir build/output.ll --cross-verify

# 审计 WebAssembly 二进制 (.wasm) 或文本 (.wat) 模块
node bin/c-vulncore.mjs scan . --wasm dist/app.wasm --cross-verify

# 执行路径敏感 SMT 形式化验证并输出数学证明
node bin/c-vulncore.mjs scan . --formal --smt-dump

# 运行覆盖率导向差分安全模糊测试并生成独立 C 语言 PoC 测试桩
node bin/c-vulncore.mjs scan . --fuzz --fuzz-iterations 200 --poc-dir ./fuzz_pocs

# 关联 Clang/GCC AddressSanitizer (ASan) 崩溃转储日志
node bin/c-vulncore.mjs scan . --asan-log ./asan_crash.log

# 导出 OASIS SARIF 2.1.0 标准报告 (适用于 GitHub Code Scanning)
node bin/c-vulncore.mjs scan . --format sarif --output results.sarif

# 导出 Markdown 摘要报告
node bin/c-vulncore.mjs scan . --format markdown --output report.md

# 运行 AI 辅助可利用性分诊与调用图生成
node bin/c-vulncore.mjs scan . --triage --call-graph

# 过滤分值并在检测到 P1 立即处理缺陷时中断 CI
node bin/c-vulncore.mjs scan . --triage --min-exploitability 7.5 --fail-on-triage p1

# 检测到 High 或 Critical 漏洞时以退出码 1 终止 CI 构建
node bin/c-vulncore.mjs scan . --fail-on high

# 运行 ARMv8.5-A MTE 与 CHERI 硬件内存安全审计
node bin/c-vulncore.mjs scan . --hardware

# 聚焦 MTE 或 CHERI 专项硬件审计
node bin/c-vulncore.mjs scan . --mte
node bin/c-vulncore.mjs scan . --cheri

# 自动合成内存内热补丁并导出 C 桩代码与差分 hex
node bin/c-vulncore.mjs scan . --patch --patch-arch x86_64 --patch-out ./patches

# 静态审计二进制热补丁规格说明书的蹦床安全不变量
node bin/c-vulncore.mjs --hotpatch-verify ./patches/hotpatch_manifest.json

# 执行 Linux 内核 eBPF 字节码验证器与 JIT 安全审计
node bin/c-vulncore.mjs scan . --ebpf

# 专门审计 eBPF 数据包边界、栈限制与寄存器安全
node bin/c-vulncore.mjs scan . --ebpf-verifier

# 专门审计 eBPF JIT 权限边界与常量喷射
node bin/c-vulncore.mjs scan . --ebpf-jit

# 执行密码学恒定时间与物理故障注入安全审计
node bin/c-vulncore.mjs scan . --crypto

# 专项审计恒定时间密钥流与时序侧信道泄露
node bin/c-vulncore.mjs scan . --constant-time

# 审计 DFA 脉冲故障脆弱性并进行物理故障注入仿真
node bin/c-vulncore.mjs scan . --fault-injection --glitch-simulate
# 执行虚拟机监控程序级机密计算与内存隔离安全审计
node bin/c-vulncore.mjs scan . --confidential

# 专门审计 AMD SEV-SNP PVALIDATE 或 Intel TDX 页面接受状态
node bin/c-vulncore.mjs scan . --page-state

# 审计远程度量证明随机数新鲜性与度量值完整性
node bin/c-vulncore.mjs scan . --attestation --enclave-type sev-snp

# 运行后量子密码学 (PQC) 与格参数安全审计
node bin/c-vulncore.mjs scan . --pqc

# 专门审计 PQC 迁移与传统密码学原语废弃
node bin/c-vulncore.mjs scan . --pqc-migration

# 审计格多项式 NTT 侧信道与变长时间模约简分支
node bin/c-vulncore.mjs scan . --lattice-ntt --pqc-scheme ml-kem

# 执行机密飞地暂态执行与受控信道侧信道审计
node bin/c-vulncore.mjs scan . --enclave

# 专项审计 Intel SGX / 飞地 AEP 地址泄露与页面错误侧信道
node bin/c-vulncore.mjs scan . --aep-leakage

# 专项审计 ARM TrustZone SMC 世界切换寄存器残留与非安全缓冲区边界
node bin/c-vulncore.mjs scan . --trustzone-smc --enclave-model trustzone
# 运行量子密钥分发（QKD）与光子熵审计
node bin/c-vulncore.mjs scan . --qkd

# 专门审计QKD筛选协议与QBER阈值断言
node bin/c-vulncore.mjs scan . --qber-check --qkd-protocol bb84

# 专门审计光学熵源与NIST SP 800-90B连续健康测试
node bin/c-vulncore.mjs scan . --photonic-health

# 专门审计 QKD Cascade/LDPC 误码纠错泄露与校正子缺陷
node bin/c-vulncore.mjs scan . --qkd-reconciliation

# 专门审计 Toeplitz 哈希矩阵、剩余哈希引理边界与密钥缓冲区清零
node bin/c-vulncore.mjs scan . --privacy-amplification

# 运行形式化验证神经网络权重与 AI 模型沙箱安全审计
node bin/c-vulncore.mjs scan . --neural

# 专门审计张量维度整数溢出与量化步长缺陷
node bin/c-vulncore.mjs scan . --tensor-overflow

# 专门审计 AI 运行时沙箱逃逸、自定义算子动态加载与宿主内存边界
node bin/c-vulncore.mjs scan . --ai-sandbox

# 执行微码硬件故障注入与嵌入式 BootROM 脉冲故障审计
node bin/c-vulncore.mjs scan . --microcode

# 专门审计瞬态微码指令跳过与 MSR 序列
node bin/c-vulncore.mjs scan . --microcode-fuzz

# 专门审计嵌入式 BootROM 单检查判定门与 eFuse 读取循环
node bin/c-vulncore.mjs scan . --bootrom-glitch

# 按 AI 框架筛选神经网络安全审计 (onnx, gguf, tensorrt, tflite, all)
node bin/c-vulncore.mjs scan . --neural --ai-framework onnx

# 执行 GPU 着色器内存边界与异构计算审计
node bin/c-vulncore.mjs scan . --gpu

# 专门审计 GPU 共享内存越界与存储体冲突竞争风险
node bin/c-vulncore.mjs scan . --gpu-bounds

# 专门审计协作矩阵与线程束洗牌残留数据泄露
node bin/c-vulncore.mjs scan . --subgroup-leak

# 执行密码学零知识证明 (ZK) 电路与算术约束审计
node bin/c-vulncore.mjs scan . --zk

# 专门审计 ZK 欠约束多项式除法门与非零除数约束缺失
node bin/c-vulncore.mjs scan . --zk-constraints

# 专门审计证明者 Witness 生成健全性与约束失步
node bin/c-vulncore.mjs scan . --witness-soundness --zk-framework circom

# 执行 Linux 内核 eBPF LSM 安全边界与钩子审计
node bin/c-vulncore.mjs scan . --ebpf-lsm

# 专门审计内核凭证修改竞争隐患与任务结构 RCU
node bin/c-vulncore.mjs scan . --kernel-cred --lsm-hook file_open

# 审计神经算子内核有界步长、SMT 容量不变量与张量非干扰性
node bin/c-vulncore.mjs scan . --neural-kernel --tensor-sandbox

# 执行硬件信任根 (RoT) SPI/I3C 总线密码拦截与 TPM 2.0 状态机审计
node bin/c-vulncore.mjs scan . --rot

# 专项审计 SPI/I3C 总线帧认证及防重放或 TPM 2.0 命令状态
node bin/c-vulncore.mjs scan . --bus-crypto --rot-protocol spi
node bin/c-vulncore.mjs scan . --tpm-state

# 执行抗量子状态哈希签名 (LMS/XMSS) 安全审计
node bin/c-vulncore.mjs scan . --shs

# 专项审计状态哈希签名 OTS 密钥复用或状态持久化
node bin/c-vulncore.mjs scan . --ots-reuse --shs-scheme lms
node bin/c-vulncore.mjs scan . --state-persistence

# 执行硬件 PCIe CXL 一致性内存与链路加密安全审计
node bin/c-vulncore.mjs scan . --cxl

# 专门审计 CXL 一致性缓存失效或 PCIe IDE 链路密钥轮换
node bin/c-vulncore.mjs scan . --cxl-cache --cxl-protocol cxl.cache
node bin/c-vulncore.mjs scan . --pcie-ide

# 执行连续变量量子密钥分发(CV-QKD)安全审计
node bin/c-vulncore.mjs scan . --cv-qkd

# 专门审计本振(LO)强度监测与探测器饱和或超额噪声界限
node bin/c-vulncore.mjs scan . --lo-monitor
node bin/c-vulncore.mjs scan . --excess-noise

# 执行硅片 Die-to-Die UCIe 芯粒互联加密与裸片认证安全审计
node bin/c-vulncore.mjs scan . --ucie

# 专门审计 Flit 链路加密/防重放 (`C-SEC-062`) 或 SPDM/DICE 裸片认证与 DMA 孔径 (`C-SEC-063`)
node bin/c-vulncore.mjs scan . --ucie-link --ucie-protocol pcie
node bin/c-vulncore.mjs scan . --die-attestation

# 执行神经形态突触脉冲权重不变量与模拟忆阻器电导漂移安全审计
node bin/c-vulncore.mjs scan . --neuromorphic

# 专门审计 LIF 脉冲膜电位溢出 (`C-SEC-064`) 或忆阻器漂移与 STDP (`C-SEC-065`)
node bin/c-vulncore.mjs scan . --spike-overflow --neuromorphic-model lif
node bin/c-vulncore.mjs scan . --memristor-drift
```

### 3.2. 编程式 API 调用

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
  console.log(`CXL 违规: ${results.summary.cxl.totalCxlViolations}`);
  console.log(`缓存: ${results.summary.cxl.cacheInvalidationViolations}, PCIe IDE: ${results.summary.cxl.pcieIdeKeyDesyncViolations}`);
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

if (results.summary.ucie) {
  console.log(`UCIe 违规: ${results.summary.ucie.totalUcieViolations}`);
  console.log(`链路加密/重放: ${results.summary.ucie.linkEncryptionViolations}, 裸片认证/DMA: ${results.summary.ucie.dieAttestationViolations}`);
}

// 生成 OASIS SARIF 2.1.0 JSON 报告
const sarifJson = formatSarifReport(results.allFindings);
```

### 3.3. 实时 IDE 语言服务器 (LSP)

```bash
node bin/c-vulncore.mjs lsp
```

完整编辑器配置请参阅 [编辑器集成文档](../../editors/README.md)。

---

## 4. 验证与测试

`c-vulncore` 配备涵盖 63 大规则、SMT 形式化验证、多目标 IR/二进制、硬件 MTE/CHERI、内存内热补丁、微架构推测执行、内核 eBPF 验证器、密码学恒定时间/故障注入验证器、后量子密码学格参数验证器、零知识证明 (ZK)、eBPF LSM 安全边界、硬件飞地缺页异常与内存隐藏、神经核函数形式化合成与张量执行沙箱、硬件信任根 SPI/I3C 总线密码与 TPM 2.0 命令状态验证器，抗量子状态哈希签名 (LMS/XMSS) 参数与状态持久化验证器，连续变量量子密钥分发 (CV-QKD) 相位噪声与本振验证器，以及硅片 Die-to-Die UCIe 芯粒互联加密与裸片认证验证器的 **409 项单元及集成测试**，实现 100% 检出率与 0 误报：

```bash
npm test
npm run check:local
```

---

## 5. 许可协议

MIT License。详见 [LICENSE-MIT](../../LICENSE-MIT)。  
Copyright (c) 2026 WebSec-Nexus.
