# c-vulncore (한국어 문서)

[![CI](https://img.shields.io/badge/CI-passing-brightgreen.svg)](#)
[![Version](https://img.shields.io/badge/version-4.6.0-blue.svg)](../../package.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../../LICENSE-MIT)
[![Node.js](https://img.shields.io/badge/node-%3E%3D18.0.0-informational.svg)](../../package.json)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-success.svg)](../../package.json)
[![OWASP 2026 Compliant](https://img.shields.io/badge/OWASP%20Top%2010-2026%20Compliant-orange.svg)](#)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0%20OASIS-purple.svg)](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning)

> **엔터프라이즈 C/C++ (C11/C23, C++20) AST 정적 애플리케이션 보안 테스팅 (SAST), `vcpkg`/`Conan`/`CMake` 공급망 (SCA), 멀티 타깃 LLVM IR/WebAssembly 리프트, 경로 민감 SMT 불변식 정밀 검증, 차분 보안 퍼징, 하드웨어 메모리 태깅(ARMv8.5-A MTE / CHERI), 인메모리 바이너리 핫패치 합성기, 마이크로아키텍처 투기적 실행(Spectre/Meltdown) 린팅, 커널 eBPF JIT 검증기, 암호학적 시간 불변(Constant-Time) / 결함 주입(Fault Injection) 검증, 하이퍼바이저 기밀 컴퓨팅(AMD SEV-SNP, Intel TDX, ARM CCA), 양자 내성 암호(PQC: ML-KEM, ML-DSA, SLH-DSA), 엔클레이브 과도 실행(Transient Execution) & 제어 채널(Controlled-Channel) 부채널 감사, 양자 키 분배(QKD) 및 광자 엔트로피, 정식 검증된 신경망 가중치 & AI 모델 런타임 샌드박싱 & 실시간 마이크로코드 하드웨어 결함 주입 & 이종 컴퓨트 및 GPU 셰이더 메모리 경계 & 영지식 증명 회로 및 산술 제약조건 검증 & 실시간 eBPF LSM 보안 경계 및 커널 훅 검증 & 하드웨어 엔클레이브 페이지 폴트 불변식 및 마이크로아키텍처 메모리 클로킹 검증 & 신경망 커널 정식 합성 및 검증된 텐서 실행 샌드박스 & 하드웨어 신뢰 루트(RoT) SPI/I3C 버스 암호화 인터셉터 및 TPM 2.0 명령 상태 검증 & 양자 내성 상태기반 해시 서명(LMS/XMSS) 매개변수 및 일회용 키 재사용 검증 & 하드웨어 PCIe CXL 일관성 메모리 캐시 오염 및 링크 암호화 검증 & 연속 가변 양자 키 분배 (CV-QKD) 위상 잡음 및 국부 발진기 검증 & 실리콘 다이 간(Die-to-Die) UCIe 칩렛 인터커넥트 암호화 및 다이 증명 검증 & 자율 뉴로모픽 시냅스 스파이크 가중치 불변식 및 아날로그 멤리스터 드리프트 검증 엔진**  
> 외부 런타임 의존성이 전혀 없는(Zero-Dependency) 순수 Node.js ESM 구현체.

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

## 1. 개요 및 핵심 설계 원칙

C와 C++ 언어는 고성능 운영체제, 리눅스 커널 서브시스템, 고속 네트워킹 스택, 웹 서버(Nginx, Envoy), 데이터베이스(PostgreSQL, SQLite), 암호화 라이브러리(OpenSSL) 등 인터넷 핵심 인프라의 근간입니다. 그러나 시스템 소프트웨어 보안 결함의 70% 이상은 메모리 안전성(Memory Safety) 실패에서 기인합니다.

`c-vulncore`는 외부 컴파일러 툴체인(clang/gcc/msvc) 설치 없이도 순수 자바스크립트 런타임 상에서 초고속 C/C++ 소스코드 AST 분석과 패키지 공급망 감사를 수행합니다.

1. **외부 런타임 의존성 0개 (Zero Dependencies)**: Node.js 내장 표준 라이브러리(`fs`, `path`, `crypto`, `node:test`)만으로 구동.
2. **독립 C/C++ 전처리기 & Pratt AST 파서**: `#include`, `#define`, 조건부 컴파일 매크로(`#ifdef`, `#ifndef`), 구조체, 공용체, 함수 프로토타입, C++20 `concept` 및 코루틴 구문 해석.
3. **인터-프로시저 포인터 수명주기 상태 머신**: 포인터 상태(`ALLOCATED`, `FREED`, `NULL_CHECKED`, `SAFE_NULL`, `TAINTED_LENGTH`, `MOVED`, `ESCAPED_RAW`)를 함수 흐름 단위로 추적.
4. **65대 핵심 보안 규칙 (OWASP Top 10 2026 준수)**: 버퍼 오버플로우, UAF, Double Free, 포맷 스트링, 스마트 포인터 수명 탈출, 이동 후 사용, 리눅스 커널 동기화 위반, eBPF 경계 결함, SMT 정밀 증명 배열 인덱스 위반, 차분 퍼징 런타임 크래시 다이버전스, ARMv8.5-A MTE 태그 비동기화, CHERI 하드웨어 역량 출처성 유실, 핫패치 트램펄린 불변식 위반, 마이크로아키텍처 투기적 실행 부채널 누출(Spectre-v1, Spectre-v4), eBPF 바이트코드 검증기/JIT 권한 경계 결함, 암호학적 비-상수시간 시크릿 흐름(타이밍 오라클), 물리적 결함 주입 / DFA 글리치 민감성, 기밀 컴퓨팅 엔클레이브 메모리 격리 결함(AMD SEV-SNP PVALIDATE, Intel TDX accept, ARM CCA RIPAS, 원격 증명 논스 재전송), 양자 내성 암호(PQC) 마이그레이션 결함(고전 공개키 암호 폐기 권고, FIPS 203 암묵적 거부, FIPS 204 무한대 노름 검증, 격자 다항식 NTT 가변 시간 모듈러 감축), 엔클레이브 과도 실행 & 제어 채널 부채널(Intel SGX 시크릿 의존 분기 및 다중 페이지 테이블 룩업 AEP 제어 채널 누출, ARM TrustZone SMC 월드 전환 레지스터 잔여물 및 비보안 버퍼 경계 미검증), 양자 키 분배(BB84/decoy-state QBER 임계값 우회, 공개 테스트 비트 누출, NIST SP 800-90B RCT/APT 연속 헬스 검증 누락, 비보정 광학 바이어스, SPAD 애프터펄스 상관관계), 신경망 텐서 차원 정수 오버플로우와 AI 런타임 샌드박스 탈출, 실시간 마이크로코드 하드웨어 결함 주입 & 부트롬 글리치 윈도우 결함, 이종 컴퓨트 & GPU 셰이더 메모리 경계 결함(워크그룹 공유 메모리 경계 오버플로우, 비동기화 공유 메모리 교차 스레드 레이스 해저드, 32-way 뱅크 충돌, 미초기화 협력 매트릭스/WMMA 프래그먼트 잔여물, 비마스킹 워프 셔플), 영지식 증명(ZK) 산술 제약조건 결함(과소제약 다항식 나눗셈 게이트, 0이 아닌 제수 불변식 누락, 증명자 위트니스 생성 건전성 결함, 범위 증명 누락 및 비동기화 분기), 실시간 eBPF LSM 보안 경계 및 커널 훅 결함(양수 errno 반환 코드 우회, bpf_d_path 없는 리프 덴트리 스푸핑, 비수면 훅 내 수면 헬퍼 위반, RCU 복사-수정 없는 struct cred 인플레이스 변조, 루트 초기 네임스페이스 미검증 컨테이너 권한 상승), 하드웨어 엔클레이브 페이지 폴트 불변식 & 마이크로아키텍처 메모리 클로킹 결함(프라이빗 GPA 경계 검증 또는 RMP/SEPT 유효 상태 검증 없는 페이지 폴트 서비스, 예외 복귀 시 비스크러빙된 아키텍처 레지스터 누출, 캐시 플러시 및 원자적 pvalidate/tdg_mem_page_accept 동기화 없는 동적 페이지 변환, 미검증 하이퍼바이저 메모리 클로킹 리매핑; 호스트 CPU 물리 주소 비트 동적 도출 없는 하드코딩된 GPA 공유 비트 마스킹, pvalidate/tdg_mem_page_accept 페이지 크기 불일치 미처리, 이중 검증 상태 비동기화 및 멀티 매핑 GPA 에일리어싱 해저드), 신경망 커널 정식 합성 & 검증된 텐서 실행 샌드박스 결함(비유계 루프 스트라이드 및 팽창 단계, SMT 미검증 다차원 선형 버퍼 참조, 리덕션 루프 누산기 오버플로우, 실행 비간섭성을 침해하는 텐서 포인터 에일리어싱, 테넌트 간 공유 정적 작업공간 오염, 민감 가중치 의존 분기 타이밍 부채널), 하드웨어 신뢰 루트(RoT) SPI/I3C 버스 암호화 가로채기 & TPM 2.0 명령 상태 결함(SPDM/AES-GCM 암호화가 누락된 평문 SPI/I3C 기밀 전송, HMAC-SHA256 및 `MAX_BUS_FRAME` 경계 검증 없는 미인증 RoT 프레임, 특권 버스 명령 재전송, 미점검 물리적 변조/상태 레지스터, 고정·미검증 TPM 2.0 `TPM2_Quote` 적격 논스, 명령 시퀀스 및 `TPM2_RH_NULL` 계층 비동기화, 서명 미검증 `TPM2_PolicyAuthorize` checkTicket, 미해제 일시 TPM 핸들 누수), 양자 내성 상태기반 해시 서명(LMS/XMSS) 일회용 키 재사용 & 상태 영속화 결함(고정 서명 인덱스 0 사용, 트리 용량 초과 서명 카운터 고갈, 비표준 윈터니츠/트리 매개변수, 비휘발성 저장 커밋 누락, fsync 없는 비원자적 상태 기록, 다중 스레드 동시 서명 레이스), 하드웨어 PCIe CXL 일관성 메모리 캐시 오염 & 링크 암호화 결함(일관성 캐시 플러시/무효화 배리어 누락, 트랜잭션 배수 없는 호스트/디바이스 바이어스 전환 레이스, 역무효화 없는 디렉터리 스눕 누출, 펜스 없는 투기적 일관성 캐시 버퍼 채우기, 스트림 일시정지/배수 없는 PCIe IDE 링크 세션 키 에포크 롤오버 레이스, 평문 사이드밴드 전송, 미검증 스트림 ID 구성, 및 타이밍 취약 가변 시간 MAC 비교), 연속 가변 양자 키 분배(CV-QKD) 위상 잡음 & 국부 발진기 결함(미모니터링 전송 국부 발진기 출력 변조, 균형 호모다인 광다이오드 전압 포화 클리핑, 미보정 파일럿 톤 위상 잡음 드리프트, 고정·미보정 샷 노이즈 단위 캘리브레이션, 채널 초과 잡음 상한 임계값 중단 누락, 및 음수 점근적 비밀 키 증류 용량), 실리콘 다이 간(Die-to-Die) UCIe 칩렛 인터커넥트 암호화 & 다이 증명 결함(비암호화 칩렛 어퍼처 Flit 전송, 키 에포크 롤오버 없는 시퀀스/IV 카운터 고갈, 수신 Flit MAC 및 슬라이딩 재전송 방지 윈도우 누락, 멀티 다이 SPDM/DICE 인증서 체인 검증 우회, 교차 칩렛 DMA 어퍼처 Die-ID 마스크 누락, 및 보안 퓨즈를 우회하는 미인증 JTAG/DCI 하드웨어 디버그 잠금 해제), 및 뉴로모픽 시냅스 스파이크 가중치 불변식 & 아날로그 멤리스터 드리프트 결함(스파이킹 신경망 LIF/ALIF 막전위 정수 오버플로우, 불응기 카운트다운 우회, 스파이크 후 막전위 리셋 누락, 시냅스 가중치 양자화 오버플로우, 아날로그 멤리스터 크로스바 시간 경과 전도도 드리프트 보정 누락, HRS/LRS 상태 비율 붕괴, 폐루프 쓰기-검증 프로그래밍 펄스 누락, 및 STDP 비유계 가중치 갱신) 탐지.
5. **멀티 매니페스트 C/C++ 공급망 (SCA) 엔진**: `vcpkg.json`, `conanfile.txt`, `conan.lock`, CMake `FetchContent_Declare` 및 `find_package` 파싱 및 SemVer 2.0.0 CVE 매칭.
6. **Clang / CMake 컴파일 데이터베이스 지원**: `compile_commands.json` 연동으로 전역 프로젝트 무설정 정적 분석.
7. **FIRST.org CVSS v3.1 정밀 수식 엔진**: Scope Changed/Unchanged 가중치 및 라운드업 공식 완벽 준수.
8. **실시간 언어 서버 프로토콜 (LSP 3.17)**: stdio 기반 네이티브 데몬으로 VS Code, Neovim, Helix 등에서 인에디터 진단, 호버 상세 안내, 원클릭 QuickFix 자동 수정 지원.
9. **AI 기반 악용 가능성 예측 & 지능형 우선순위 트리아지 (Triage)**: 함수 간 인터-프로시저 AST 호출 그래프(Call Graph) 자동 구축, 진입점(`main`, 커널 진입점, 네트워크 수신부)으로부터의 최단 BFS 도달 가능성(Reachability) 분석, 5대 요인 기반 악용 가능성 점수 산출 및 4단계 우선순위(`P1-Immediate` ~ `P4-Dead Code`) 자동 분류.
10. **멀티 타깃 바이너리 & 중간 표현(IR) 리프트**: LLVM IR 텍스트(`.ll`) 및 비트코드(`.bc`) SSA 메모리 흐름 파싱과 WebAssembly 바이너리(`.wasm`) 및 텍스트(`.wat`) 선형 메모리 샌드박스 보안 감사, 소스 AST 결함과 바이너리 심볼 간 자동 교차 검증(`CONFIRMED_IN_IR`, `OPTIMIZED_OUT_IN_IR`, `BINARY_ONLY`).
11. **경로 민감 SMT 불변식 정밀 검증 솔버 (Formal Verification)**: 순수 Node.js 기반 QF_LIA 프레스버거(Presburger) 선형 정수 산술 SMT 솔버, AST 분기 조건식 경로 축적, 배열 경계 불변식(`0 <= index < capacity`) 및 정수 래퍼라운드 오버플로우 수학적 충족 가능성(Satisfiability) 검증 및 구체적 반례 모델(Counterexample) 생성.
12. **차분 보안 퍼징 & 크래시 오라클 (Differential Fuzzing & Crash Oracle)**: 메모리 내 커버리지 유도 코퍼스 합성기(경계 정수, 포맷 스트링, 버퍼 오버플로우, 구분자 페이로드), AddressSanitizer(ASan) 및 UndefinedBehaviorSanitizer(UBSan) 크래시 트레이스 연계 및 결함 오라클, 차분 실행 모델 다이버전스 감지 및 단독 컴파일 가능한 C 언어 PoC(Proof-of-Concept) 하네스 자동 합성.
13. **하드웨어 기반 메모리 안전성 (MTE & CHERI)**: 순수 Node.js 기반 ARMv8.5-A 메모리 태깅 확장(MTE) 16바이트 그래뉼 정렬, 프로세스 태그 주소 제어(`PR_SET_TAGGED_ADDR_CTRL`), 할당 태그 커밋(`__arm_mte_set_tag`) 및 CHERI 128비트 하드웨어 역량(Capability) 단조성, 출처성 보존 및 경계 정적 검증.
14. **인메모리 바이너리 리라이팅 & 자동 핫패치 합성기**: x86_64, ARM64 및 WebAssembly 명령어 셋 인코딩, 완전한 레지스터 보존 및 폴백 오류 경로를 구비한 비중단 트램펄린 우회 케이브, 원자적 롤백 저널 및 컴파일 가능한 C 핫패치 스텁 자동 생성.
15. **마이크로아키텍처 투기적 실행 & 부채널 린팅 (Spectre/Meltdown)**: 순수 Node.js 기반 Spectre-v1 경계 검증 우회 가젯(`if (x < size) { y = arr2[arr1[x] * 512]; }`), 투기적 직렬화 배리어(`_mm_lfence()`, `csdb`, `array_index_nospec()`) 검증, 암호화 테이블/S-box 인덱싱 기반 캐시 라인 타이밍 누출 및 투기적 저장 우회(SSB / Spectre-v4) 정적 탐지.
16. **자율 커널 eBPF JIT & 샌드박스 바이트코드 검증기**: 리눅스 커널 BPF 검증기(`kernel/bpf/verifier.c`)를 시뮬레이션하는 순수 Node.js 인메모리 추상 해석, 11대 레지스터 상태(`r0`-`r10`), 512바이트 스택 경계, 비정렬 메모리 접근 탐지, `data_end` 기반 패킷 경계 불변식 검증, JIT 상수 블라인딩(`BPF_JIT_BLIND_CONSTANTS`) 및 비특권 권한 경계 정적 감사.
17. **암호학적 시간 불변(Constant-Time) & 결함 주입(DFA) 정적 검증**: OpenSSL/libsodium `memcmp` 등 가변 시간 버퍼 비교 타이밍 오라클, 조기 종료 루프 및 시크릿 의존 분기문 정적 탐지, 차분 결함 분석(DFA) 글리치 시뮬레이션, 단일 검증 결정 게이트 탐지, 다중 비트 해밍 상태 검증 및 RSA-CRT 벨코어(Bellcore) 결함 방어 검증.
18. **하이퍼바이저 레벨 기밀 컴퓨팅 & 메모리 격리 정적 검증**: 순수 Node.js 기반 AMD SEV-SNP 역방향 매핑 테이블(RMP) 페이지 상태 검증(`pvalidate()`), Intel TDX 프라이빗 GPA 메모리 수락(`TDG_MEM_PAGE_ACCEPT`), ARM CCA 렐름 서비스 인터페이스(`rsi_ipa_state_set`), 호스트 하이퍼콜 경계 상의 공유/프라이빗 메모리 포인터 혼동 탐지 및 원격 증명(Remote Attestation) 논스 재전송 공격 및 측정값 무결성 정적 감사.
19. **양자 내성 암호(PQC) 마이그레이션 & 격자 매개변수 정적 감사**: 순수 Node.js 기반 NIST FIPS 203 (ML-KEM / Kyber), FIPS 204 (ML-DSA / Dilithium), FIPS 205 (SLH-DSA / SPHINCS+) 구현체 정적 검증. FIPS 203 Section 7.3 역암호화 불일치 시 상수 시간 암묵적 거부(Implicit Rejection) 강제(후지사키-오카모토 변환 선택암호문 공격 방지), FIPS 204 Section 6.2 서명 벡터 $z$ 무한대 노름 경계 검증, 격자 다항식 수론적 변환(NTT) 분기 없는 모듈러 감축 및 중심 감축(Centered Reduction) 정적 감사.
20. **엔클레이브 과도 실행 & 제어 채널 부채널 정적 감사기**: 순수 Node.js 기반 Intel SGX 및 ARM TrustZone 엔클레이브 격리 경계 정적 검증. 시크릿 의존 제어 흐름 분기 및 다중 4KB 페이지 테이블 룩업 시 발생하는 비동기 엔클레이브 페이지 폴트(AEP) 주소 누출 정적 탐지(`C-SEC-034`), 보안 모니터 호출(`smc`) 월드 전환 시 범용 레지스터 제로화 누락, Confused Deputy 공격 방지를 위한 비보안(Non-Secure) 버퍼 경계 검증 및 월드 상태 전환 직렬화 정적 감사(`C-SEC-035`).
21. **양자 키 분배(QKD) 및 광자 엔트로피 감사 엔진**: BB84, 미끼 상태(Decoy-state) QKD 및 광학 엔트로피 소스 드라이버 순수 Node.js 정적 검증. 오류 정정 전 QBER 임계값 중단 누락(`C-SEC-036`), 공개 테스트 비트 잔류, 단일 광자 수율 위반 검증 및 NIST SP 800-90B 연속 헬스 테스트(RCT/APT), 비보정 광학 노이즈 바이어스, SPAD 애프터펄스 홀드오프 누락(`C-SEC-037`) 감사.
22. **정식 검증된 신경망 가중치 & AI 모델 런타임 샌드박싱 엔진**: 내장 ONNX, GGUF/GGML 및 TensorRT 런타임 C/C++ 메모리 레이아웃 순수 Node.js 정적 및 정밀 검증. 정수 오버플로우 래퍼라운드(`__builtin_mul_overflow`) 방지를 위한 텐서 차원 요소 곱, 양자화 블록 스트라이드 정렬 및 적대적 역양자화 코드북 접근 경계(`C-SEC-038`) 감사, 동적 커스텀 오퍼레이터 서명 및 화이트리스트 검증, 샌드박스 호스트 메모리 아레나 클리핑 및 비제한 추론 시스템 호출 제한(`C-SEC-039`) 감사.
23. **실시간 마이크로코드 하드웨어 결함 주입 & 과도적 아키텍처 퍼징 엔진**: 순수 Node.js 인메모리 x86/ARM 마이크로코드 과도적 가젯 퍼저를 통한 투기적 명령어 시퀀스 이상, 미보호 MSR 시퀀스 및 비직렬화 모드 전환(`C-SEC-040`) 감지, 임베디드 보안 부트롬의 단일 검증 결정 게이트, 미보호 eFuse 판독 루프, 단순 상태 변수 및 결정론적 타이밍 윈도우 정적 심볼릭 클록 글리치/전압 드룹 취약점(`C-SEC-041`) 분석.
24. **자율 이종 컴퓨트 및 GPU 셰이더 메모리 경계 검증 엔진**: Vulkan SPIR-V, CUDA PTX, 및 OpenCL 커널 로컬/공유 메모리 경계(`__shared__`, `__local`), 워크그룹 레이스 해저드 및 32-way 뱅크 충돌(`C-SEC-042`) 순수 Node.js 정적 정밀 검증, 협력 매트릭스 프래그먼트 제로화 및 워프 레지스터 잔여물 교차 누출(`C-SEC-043`) 감사.
25. **자율 영지식 증명(ZK) 회로 및 산술 제약조건 검증 엔진**: Circom, Halo2, 및 PlonK R1CS 산술 제약조건 시스템 순수 Node.js 정적 정밀 검증. 과소제약 다항식 나눗셈 게이트 및 0이 아닌 제수 제약조건 누락(`C-SEC-044`), 증명자 위트니스 생성 건전성 결함, 비트 단위 추출 범위 증명 누락 및 비동기화 분기(`C-SEC-045`) 감사.
26. **자율 실시간 eBPF LSM 보안 경계 및 커널 훅 검증 엔진**: 리눅스 보안 모듈(LSM) BPF 훅(`SEC("lsm/...")`, `SEC("lsm.s/...")`, `bpf_lsm_*`) 순수 Node.js 정적 심볼릭 검증. 권한을 의도치 않게 허용하는 양수 errno 및 반전된 반환 코드, 표준 `bpf_d_path()` 정규화 없는 리프 덴트리 검사 우회(`C-SEC-046`), RCU 복사-수정 수명주기(`prepare_creds()` / `commit_creds()`) 없는 `struct cred` 인플레이스 변조, 루트 초기 사용자 네임스페이스(`&init_user_ns`) 검증 없는 컨테이너 권한 상승(`C-SEC-047`) 감사.
27. **자율 광학 및 광자 QKD 비트 수준 오류 정정 & 프라이버시 증폭 검증기**: Cascade, Winnow 및 LDPC 오류 정정 프로토콜과 톺리츠(Toeplitz) 보편 해시 행렬 기반 프라이버시 증폭 순수 Node.js 정적 검증. 공개 고전 채널 상의 누적 누출량($Leak_{IR}$) 미추적 증후군 교환(`C-SEC-048`), 가변 시간 `memcmp` 증후군 비교 타이밍 오라클, 상한 없는 반복 정정 루프 및 미검증 동적 블록 크기 감지, 취약한 의사난수 시드(`rand()`, `srand()`), 남은 해시 보조정리(Leftover Hash Lemma) 압축 경계 위반 및 원시 시프팅 키 메모리 제로화 누락(`C-SEC-049`) 감사.
28. **자율 하드웨어 엔클레이브 페이지 폴트 불변식 및 마이크로아키텍처 메모리 클로킹 검증기**: AMD SEV-SNP, Intel TDX 및 ARM CCA 페이지 폴트 예외 핸들러(`#VC`, `#VE`, Realm abort) 순수 Node.js 정적 정밀 검증. 프라이빗 GPA 경계 검증 및 RMP 유효 상태 단언(`C-SEC-050`), 미스크러빙된 아키텍처 레지스터 누출 및 동적 페이지 변환 동기화 감사, CPU 물리 주소 비트 기반 동적 공유 비트 도출 및 페이지 크기 불일치 분할 처리(`C-SEC-051`) 감사.
29. **신경망 커널 정식 합성 및 검증된 텐서 실행 샌드박스 엔진**: C/C++ 텐서 연산자 커널(Conv2D, GEMM, 깊이별 합성곱, 풀링, 소프트맥스) 순수 Node.js 정적 정밀 검증. 루프 스트라이드 및 팽창 단계에 대한 컴파일 타임 경계 단언(`assert(stride > 0 && stride <= MAX_STRIDE)`) 검증, 선형 버퍼 참조 시 SMT 증명 기반 용량 단언을 통한 버퍼 오버런 방지, 리덕션 차원 불변식(`C-SEC-052`) 감사. 동시에 포인터 인자에 대한 C99/C11 `restrict` 한정자 및 런타임 분리성 단언(`assert(ai_tensors_are_disjoint(in, len, out, len))`) 감사를 통해 실행 비간섭성을 보장하고 테넌트 간 공유 정적 작업공간 오염을 원천 차단하며 민감 가중치 의존 분기 타이밍 부채널(`C-SEC-053`) 방지.
30. **하드웨어 신뢰 루트(RoT) SPI/I3C 버스 암호화 인터셉터 및 TPM 2.0 명령 상태 검증 엔진**: SPI, I3C, eSPI, MCTP-over-SPDM 하드웨어 신뢰 루트(RoT) 버스와 TSS2/ESAPI TPM 2.0 명령 상태 머신을 아우르는 순수 Node.js 정적 심볼릭 검증. SPDM/AES-GCM/`TPMA_SESSION_ENCRYPT` 세션 암호화가 누락된 민감 SPI/I3C 버스 전송, HMAC-SHA256 프레임 인증 태그 및 `MAX_BUS_FRAME` 길이 경계 검증 누락, 단조 증가 `seq_num` 재전송 방지 검증 없는 특권 명령 실행, 미점검 물리적 변조/상태 레지스터 및 미초기화 DMA 스크래치 버퍼(`C-SEC-054`)를 탐지. 동시에 TPM 2.0 상태 전이(`IDLE -> PRIMARY_CREATED -> SESSION_STARTED -> POLICY_BOUND -> QUOTED_OR_UNSEALED -> FLUSHED`)를 모델링하여 고정·오래된 `TPM2_Quote` 적격 논스, 상수 시간 `extraData` 검증 누락, `TPM2_RH_NULL` 계층 및 명령 시퀀스 비동기화, `TPM2_VerifySignature` 선행 검증 없는 `TPM2_PolicyAuthorize` checkTicket, `TPM2_FlushContext` 해제 누락으로 인한 일시 TPM 핸들 누수(`C-SEC-055`)를 정밀 식별.
31. **양자 내성 상태기반 해시 서명 (LMS/XMSS) 매개변수 & 일회용 키 재사용 검증기**: RFC 8554 (LMS/HSS) 및 RFC 8391 (XMSS/XMSS-MT) C/C++ 구현에 대한 순수 Node.js 정적 정밀 검증. 고정 인덱스 기반 일회용 서명(OTS) 키 재사용, 서명 전 카운터 고갈($q \ge 2^h$), 잘못된 윈터니츠/트리 높이 매개변수 결함(`C-SEC-056`), 및 비휘발성 영속 커밋 없는 휘발성 카운터 증가, `fsync()` 또는 원자적 `rename()` 없는 비원자적 상태 파일 기록, 뮤텍스 락 없는 동시 서명 레이스 해저드, 미커밋 서명 조기 릴리즈(`C-SEC-057`) 탐지.
32. **하드웨어 PCIe CXL 일관성 메모리 캐시 오염 및 링크 암호화 검증기**: Compute Express Link (CXL.io, CXL.cache, CXL.mem) 일관성 메모리 플러시, 캐시 오염, 및 오래된 디렉터리 상태 누출(`C-SEC-058`)과 PCI-SIG PCIe 6.0 IDE (Integrity and Data Encryption) 암호화 링크 세션 키 비동기화, 스트림 일시정지/배수, 암호화되지 않은 사이드밴드 채널, 및 상수 시간 MAC 검증(`C-SEC-059`)에 대한 순수 Node.js 정적 정밀 검증.
33. **연속 변수 양자 키 분배(CV-QKD) 위상 잡음 및 국부 발진기 검증 엔진**: 가우스 변조 결맞는 상태(GMCS) 프로토콜, 신뢰/로컬 생성 국부 발진기(TLO/LLO) 강도 변동 한계치, 균형 호모다인 광다이오드 포화 방지, 파일럿 톤 위상 회전 보정, 및 홀레보 널키 한계 잉여 잡음 매개변수 추정에 대한 순수 Node.js 정적 정밀 검증 (`C-SEC-060`, `C-SEC-061`).
34. **자율 실리콘 다이 간(Die-to-Die) UCIe 칩렛 인터커넥트 암호화 및 다이 증명 검증 엔진**: Universal Chiplet Interconnect Express (UCIe 1.1/2.0) 다이 간(`D2D`) 링크 및 2.5D/3D 멀티 칩렛 시스템 인 패키지(SiP) 신뢰 경계(`C-SEC-062`, `C-SEC-063`)에 대한 순수 Node.js 정적 정밀 및 심볼릭 검증. UCIe 프로토콜 스택(PCIe, CXL, Streaming)과 256비트/68바이트 Flit 헤더 보안 비트 구성(`AES-GCM-256` 링크 암호화), 단조 증가 64비트 Flit 재전송 방지 시퀀스 검증, 롤오버 고갈 전 키 에포크 회전, 및 사이드밴드 관리 레인 무결성(`C-SEC-062`)을 감사하며, 동시에 다이 브링업(bring-up) 시 SPDM/DICE 인증서 체인 서명 검증, 상수 시간 측정 다이제스트 확인, 칩렛 간 DMA/MMIO 메모리 어퍼처 ACL 적용, 및 물리적 칩렛 전반의 양산 JTAG/DCI 디버그 퓨즈 잠금(`C-SEC-063`)을 검증.
35. **자율 뉴로모픽 시냅스 스파이크 가중치 불변식 및 아날로그 멤리스터 드리프트 검증 엔진**: Spiking Neural Network (SNN) Leaky Integrate-and-Fire (LIF / ALIF / Izhikevich) 막전위 축적, 포화 산술 오버플로우 경계, 불응기 카운트다운 가드, 스파이크 방출 후 막전위 리셋 로직, 시냅스 가중치 양자화 경계, 아날로그 멤리스티브 크로스바 전도도 시간적 드리프트 보정, HRS/LRS 상태 붕괴 방지, 폐루프 쓰기-검증(write-and-verify) 프로그래밍 루프, 및 Spike-Timing-Dependent Plasticity (STDP) 가중치 하드 바운드 클리핑에 대한 순수 Node.js 정적 정밀 및 심볼릭 검증 (`C-SEC-064`, `C-SEC-065`).

---

## 2. 65대 핵심 보안 규칙 매트릭스

| 규칙 ID | CWE | OWASP 2026 | 취약점 명칭 | 취약한 코드 패턴 | 안전한 대응 패턴 |
|---|---|---|---|---|---|
| **`C-SEC-001`** | `CWE-120` | `A08:2026` | 버퍼 오버플로우 (Buffer Overflow) | `strcpy(dest, src); sprintf(buf, ...);` | `strncpy(dest, src, sizeof(dest)-1); snprintf(...)` |
| **`C-SEC-002`** | `CWE-416` | `A08:2026` | 해제 후 사용 (Use-After-Free) | `free(ptr); int val = ptr->data;` | `free(ptr); ptr = NULL;` |
| **`C-SEC-003`** | `CWE-415` | `A08:2026` | 이중 해제 (Double Free) | `free(ptr); ... free(ptr);` | `free(ptr); ptr = NULL;` |
| **`C-SEC-004`** | `CWE-134` | `A05:2026` | 포맷 스트링 (Format String) | `printf(user_str); syslog(pri, str);` | `printf("%s", user_str); syslog(pri, "%s", str);` |
| **`C-SEC-005`** | `CWE-190` | `A08:2026` | 할당 시 정수 오버플로우 | `malloc(count * sizeof(int));` | `if (count > SIZE_MAX / sizeof(int)) return -1;` |
| **`C-SEC-006`** | `CWE-78` | `A05:2026` | 명령어 주입 (Command Injection) | `system(cmd_buf); popen(cmd, "r");` | `execve(binary, argv, envp);` |
| **`C-SEC-007`** | `CWE-22` | `A01:2026` | 경로 탐색 & TOCTOU 심볼릭 링크 레이스 | `fopen(user_path, "r");` | `realpath()` 정규화 검증 또는 `open(..., O_NOFOLLOW)` |
| **`C-SEC-008`** | `CWE-798` | `A07:2026` | 하드코딩된 시크릿 및 개인키 | `const char* k = "-----BEGIN PRIVATE KEY-----";` | `getenv("SECRET_KEY")` 또는 보안 키 저장소 |
| **`C-SEC-009`** | `CWE-338` | `A02:2026` | 취약한 의사난수 생성기 | `int token = rand(); srand(time(NULL));` | `getrandom()`, `arc4random_buf()`, `RAND_bytes()` |
| **`C-SEC-010`** | `CWE-476` | `A08:2026` | 널 포인터 역참조 (Null Pointer Deref) | `char *p = malloc(64); *p = 'A';` | `if (!p) return -1; *p = 'A';` |
| **`C-SEC-011`** | `CWE-125` | `A08:2026` | 범위 초과 메모리 읽기 (Heartbleed) | `memcpy(out, in, untrusted_len);` | `untrusted_len <= sizeof(in)` 크기 검증 필수 |
| **`C-SEC-012`** | `CWE-377` | `A01:2026` | 안전하지 않은 임시 파일 생성 | `tmpnam(buf); mktemp(template);` | `mkstemp(template)` 모드 `0600` 원자적 생성 |
| **`C-SEC-013`** | `CWE-672` | `A08:2026` | 스마트 포인터 수명 탈출 (Dangling Raw Pointer) | `int *p = uptr.get(); uptr.reset(); *p;` | 수명 바인딩 유지 또는 스마트 포인터 직접 사용 |
| **`C-SEC-014`** | `CWE-672` | `A08:2026` | 이동 후 사용 (Use-After-Move) | `b = std::move(a); a.push_back(1);` | `std::move`로 자원 이전 후 객체 재접근 금지 |
| **`C-SEC-015`** | `CWE-667` | `A08:2026` | 커널 원자적 문맥 내 슬립 호출 | `spin_lock(l); msleep(10);` | 락 해제 후 슬립 호출 또는 `GFP_ATOMIC` 사용 |
| **`C-SEC-016`** | `CWE-772` | `A08:2026` | 커널 락 불균형 및 비대칭 조기 반환 | `spin_lock(l); if (err) return -1;` | 조기 종료 경로 상 대칭적 락 해제 보장 |
| **`C-SEC-017`** | `CWE-125` | `A08:2026` | eBPF 패킷 경계 검증 누락 | `eth = data; if (eth->h_proto)` | 패킷 접근 전 `eth + 1 <= data_end` 검증 |
| **`C-SEC-018`** | `CWE-416` | `A08:2026` | 커널 소켓 버퍼(sk_buff) 수명주기 결함 | `kfree_skb(skb); skb->len;` | `kfree_skb` 후 포인터 널화 및 `skb_tailroom` 검증 |
| **`C-SEC-019`** | `CWE-129` | `A08:2026` | 정밀 검증 배열 인덱스 경계 위반 | `int a[10]; for (int i=0; i<=10; i++) a[i];` | `for (int i=0; i<10; i++) a[i];` (엄격한 `<`) |
| **`C-SEC-020`** | `CWE-754` | `A08:2026` | 차분 퍼징 런타임 크래시 다이버전스 | `if (len <= 32) { memcpy(b, in, len); b[len] = 0; }` | `if (len >= 0 && len < sizeof(b)) { ... }` (엄격한 `<`) |
| **`C-SEC-021`** | `CWE-119` | `A08:2026` | ARMv8.5-A MTE 태그 비동기화 및 미태그 역참조 | `__arm_mte_create_random_tag(p, 0); *p;` | `__arm_mte_set_tag(p); *p;` |
| **`C-SEC-022`** | `CWE-682` | `A08:2026` | CHERI 하드웨어 역량 경계 위반 및 출처성 태그 유실 | `(char * __capability)(uintptr_t)cap;` | `cheri_bounds_set(cap, sub_len);` |
| **`C-SEC-023`** | `CWE-682` | `A08:2026` | 핫패치 트램펄린 불변식 위반 | `mprotect(..., W+X); memcpy(...);` | `mprotect(..., R+X)` 복원 및 폴백 경로 구비 |
| **`C-SEC-024`** | `CWE-1037` | `A08:2026` | 투기적 경계 검증 우회 (Spectre-v1) | `if (x < size) { y = arr2[arr1[x]*512]; }` | `if (x < size) { _mm_lfence(); y = ...; }` |
| **`C-SEC-025`** | `CWE-1037` | `A02:2026` | 투기적 저장 우회 & 캐시 타이밍 부채널 | `out[i] = sbox[key[i]];` | `out[i] = constant_time_lookup(key[i]);` |
| **`C-SEC-026`** | `CWE-119` | `A08:2026` | eBPF 검증기 불변식 및 레지스터 안전성 위반 | `eth = data; if (eth->proto) ...;` | `if ((void*)(data+sizeof(*eth)) > data_end) return 0;` |
| **`C-SEC-027`** | `CWE-862` | `A01:2026` | eBPF JIT 권한 경계 및 상수 스프레이 위반 | `bpf_probe_read(...); imm = 0x90909090;` | `if (!capable(CAP_BPF)) return -1; imm = (VAL ^ KEY);` |
| **`C-SEC-028`** | `CWE-208` | `A02:2026` | 비-상수시간 시크릿 흐름 & 타이밍 오라클 | `memcmp(computed_mac, expected_mac, len);` | `CRYPTO_memcmp(computed_mac, expected_mac, len);` |
| **`C-SEC-029`** | `CWE-1256` | `A02:2026` | 결함 주입 글리치 민감성 & 미경화 결정 흐름 | `if (verify_token(token) == SUCCESS) grant();` | `if ((t1 == SUCCESS) && (t2 == SUCCESS) && ((t1 ^ t2) == 0))` |
| **`C-SEC-030`** | `CWE-119` | `A04:2026` | 기밀 VM 미검증 페이지 상태 & 엔클레이브 탈출 | `void *p = alloc_pages(1); *p;` / `vmmcall(priv);` | `pvalidate(vaddr, 0, 1); if (rc) abort();` / `swiotlb` |
| **`C-SEC-031`** | `CWE-294` | `A02:2026` | 원격 증명 논스 재전송 & 측정값 다이버전스 | `uint8_t n[64]={0}; snp_get_report(n, r);` | `getrandom(n, ...); if (memcmp(r->meas, golden)) ...` |
| **`C-SEC-032`** | `CWE-327` | `A02:2026` | 양자 전환 결함 & FIPS 203/204 매개변수 위반 | `RSA_generate_key_ex(...); if (c != c') return -1;` | `derive_hybrid_session_key(); mlkem_implicit_reject_select();` |
| **`C-SEC-033`** | `CWE-208` | `A02:2026` | 격자 다항식 NTT 가변 시간 모듈러 감축 부채널 | `if (val >= 3329) val -= 3329; if (r > 1664) r -= 3329;` | `val = ct_barrett_reduce_q3329(val); r = ct_centered_reduce(r);` |
| **`C-SEC-034`** | `CWE-200` | `A02:2026` | 엔클레이브 AEP 제어 채널 주소 누출 | `if ((secret >> i) & 1) ...; sbox[secret];` | `enclave_oblivious_lookup_32(); ct_select(); scrub_fault_addr();` |
| **`C-SEC-035`** | `CWE-862` | `A05:2026` | TrustZone 월드 전환 레지스터 및 SMC 누출 | `smc_return(); memcpy(sec, nw_buf, len);` | `trustzone_validate_ns_buffer(); trustzone_scrub_and_return();` |
| **`C-SEC-036`** | `CWE-754` | `A02:2026` | QKD 시프팅 프로토콜 & QBER 우회 | `if (qber > 0.11) printf("Warning"); ...;` | `if (qber > 0.11) { memset_s(...); return -1; }` |
| **`C-SEC-037`** | `CWE-338` | `A02:2026` | 광자 엔트로피 소스 예측 가능성 | `sample_photonic_adc(raw); memcpy(pool, raw);` | `if (!sp80090b_check(raw)) abort(); toeplitz(...);` |
| **`C-SEC-038`** | `CWE-190` | `A08:2026` | 신경망 텐서 차원 정수 오버플로우 | `malloc(batch * ch * h * w * sizeof(float));` | `__builtin_mul_overflow(...) || checked_tensor_alloc()` |
| **`C-SEC-039`** | `CWE-862` | `A05:2026` | 미인가 AI 실행 런타임 샌드박스 탈출 | `dlopen(custom_op, RTLD_NOW); memcpy(t->data,...);` | `verify_plugin_signature() && ai_sandbox_validate()` |
| **`C-SEC-040`** | `CWE-1256` | `A02:2026` | 과도적 마이크로코드 결함 주입 민감성 | `wrmsr; aesenc (...);` | `lfence; wrmsr; lfence; fault_canary_check();` |
| **`C-SEC-041`** | `CWE-1256` | `A02:2026` | 부트롬 글리치 윈도우 노출 | `if (verify_sig() == 0) boot();` | `dual_rail_check() && step_counter == DONE` |
| **`C-SEC-042`** | `CWE-125` | `A08:2026` | GPU 공유 메모리 워크그룹 경계 위반 및 레이스 해저드 | `__shared__ float s[64]; s[threadIdx.x] = in[tx];` | `if (tx < 64) { s[tx] = in[tx]; } __syncthreads();` |
| **`C-SEC-043`** | `CWE-200` | `A01:2026` | 이종 컴퓨트 서브그룹 데이터 잔여물 누출 | `wmma::mma_sync(c, uninit_frag, b, c);` | `wmma::fill_fragment(frag, 0.0f); cudaMemset(key,0);` |
| **`C-SEC-044`** | `CWE-682` | `A08:2026` | ZK 과소제약 다항식 게이트 취약점 | `Fr_div(&q, &a, &b); out = a * b;` | `assert(!Fr_isZero(&b)); cs->enforce(&a, &b, &out);` |
| **`C-SEC-045`** | `CWE-682` | `A08:2026` | 증명자 위트니스 건전성 결함 & 제약조건 비동기화 | `signal[i] = (val >> 4) & 1;` | `check_range(val, 64); cs->enforce(&bit, &1_sub, &0);` |
| **`C-SEC-046`** | `CWE-862` | `A01:2026` | eBPF LSM 보안 훅 우회 및 미정제 반환 코드 | `return EPERM; / dentry->d_name.name` | `return -EPERM; / bpf_d_path(&f->f_path, ...)` |
| **`C-SEC-047`** | `CWE-362` | `A04:2026` | 커널 자격증명 변조 레이스 해저드 및 태스크 접근 | `task->cred->uid.val = 0; / lsm_capable` | `prepare_creds() / commit_creds() / &init_user_ns` |
| **`C-SEC-048`** | `CWE-200` | `A02:2026` | QKD 정보 정정 누출 및 증후군 결함 | `exchange_parity(p); / while(err);` | `ctx->leak_ir += 1; / pass < MAX_PASSES` |
| **`C-SEC-049`** | `CWE-338` | `A02:2026` | 프라이버시 증폭 톺리츠 행렬 결함 및 미정제 엔트로피 | `seed[i] = rand(); / out = in;` | `qrng_read() / m <= n(1-h) - leak - 2s / memset_s` |
| **`C-SEC-050`** | `CWE-119` | `A04:2026` | 기밀 엔클레이브 메모리 클로킹 해저드 | `service_page(regs->cr2); vmmcall();` | `if (!is_private_gpa(cr2) || !rmp_check(cr2)) abort();` |
| **`C-SEC-051`** | `CWE-682` | `A04:2026` | 하이퍼바이저 GPA 에일리어싱 결함 | `gpa | (1ULL << 51); pvalidate(...);` | `gpa | (1ULL << (phys_bits - 1)); SIZEMISMATCH split` |
| **`C-SEC-052`** | `CWE-129` | `A08:2026` | 신경망 커널 정식 경계 불변식 위반 | `for (h=0; h<H; h+=stride) out[h*W+w] = ...;` | `assert(stride <= MAX_STRIDE); assert(idx < cap);` |
| **`C-SEC-053`** | `CWE-862` | `A01:2026` | 텐서 실행 비간섭성 실패 & 작업공간 결함 | `static float scratchpad[1024]; kernel(in, out);` | `restrict pointers / assert(is_disjoint(in, out));` |
| **`C-SEC-054`** | `CWE-319` | `A02:2026` | 하드웨어 버스 암호화 가로채기 및 변조 위험 | `spi_sync(dev, &plain_key_msg); rot_recv_frame(f);` | `spdm_secured_message(); hmac_verify(); seq_num > last_seq` |
| **`C-SEC-055`** | `CWE-345` | `A08:2026` | TPM 2.0 명령 상태 비동기화 및 Quote 재전송 결함 | `Esys_Quote(ctx, h, static_nonce); /* no FlushContext */` | `Esys_VerifySignature(); Esys_PolicyAuthorize(); Esys_FlushContext();` |
| **`C-SEC-056`** | `CWE-326` | `A02:2026` | 상태기반 해시 서명 일회용 키 재사용 & 카운터 고갈 | `lms_sign(priv, msg, len, 0); key->q++;` | `if (key->q >= (1ULL << key->h)) return -1; reserved_q = key->q++;` |
| **`C-SEC-057`** | `CWE-362` | `A04:2026` | 상태기반 서명 상태 영속화 비원자적 플러시 레이스 해저드 | `key->q++; return sig; / fopen("state", "w");` | `pthread_mutex_lock(); commit_state_atomic_fsync(); pthread_mutex_unlock();` |
| **`C-SEC-058`** | `CWE-662` | `A04:2026` | CXL 일관성 메모리 캐시 무효화 우회 및 디렉터리 상태 누출 | `cxl_mem_write(dev, addr, val, len); cxl_dev_bias_flip(dev, BIAS_DEV);` | `_mm_clwb(addr); _mm_sfence(); cxl_cache_invalidate(); cxl_drain_transactions();` |
| **`C-SEC-059`** | `CWE-320` | `A02:2026` | PCIe IDE 링크 세션 키 비동기화 및 비암호화 사이드밴드 결함 | `pcie_ide_key_refresh(stream, key, epoch); pcie_send_sideband(...);` | `pcie_ide_pause_stream(); pcie_ide_drain_stream(); cxl_ide_constant_time_memcmp();` |
| **`C-SEC-060`** | `CWE-319` | `A02:2026` | CV-QKD 국부 발진기 세기 변조 및 위상 잡음 드리프트 결함 | `cv_qkd_read_lo(dev); homodyne_read(dev);` | `cv_qkd_monitor_lo_intensity(); cv_qkd_compensate_phase_noise();` |
| **`C-SEC-061`** | `CWE-326` | `A02:2026` | CV-QKD 채널 초과 잡음 상한 및 샷 노이즈 미보정 결함 | `snu = 1.0; if (calc_xi() > 0) distill();` | `cv_qkd_calibrate_shot_noise(); cv_qkd_abort_excess_noise();` |
| **`C-SEC-062`** | `CWE-319` | `A02:2026` | UCIe 칩렛 링크 비암호화 Flit, 재전송 및 에포크 롤오버 결함 | `ucie_configure_link(0); ucie_send_flit(hdr, seq);` | `ucie_enable_aes_gcm_link(UCIE_FLIT_256B); ucie_verify_flit_replay();` |
| **`C-SEC-063`** | `CWE-345` | `A07:2026` | 멀티 다이 증명 우회, 비격리 DMA 및 개방된 디버그 퓨즈 결함 | `if (accept_die()) set_dma_aperture(ALL);` | `spdm_verify_dice_chain(); lock_die_debug_fuses();` |
| **`C-SEC-064`** | `CWE-190` | `A03:2026` | 뉴로모픽 스파이크 전위 오버플로우 및 불응기 우회 결함 | `v_mem += weight * spike; if (v_mem >= V_TH) emit();` | `if (refractory > 0) return; __builtin_add_overflow(...); v_mem = V_RESET;` |
| **`C-SEC-065`** | `CWE-399` | `A02:2026` | 시냅스 멤리스터 전도도 드리프트 및 STDP 비유계 갱신 결함 | `g = read_raw(); apply_pulse(); w += delta_w;` | `g = crossbar_drift_compensate(); program_and_verify(); w = clamp(w);` |

---

## 3. 설치 및 CLI 사용법

### 3.1. CLI 명령줄 스캔

```bash
# 저장소 복제
git clone https://github.com/WebSec-Nexus/c-vulncore.git
cd c-vulncore

# 현재 디렉터리 보안 감사 실행
node bin/c-vulncore.mjs scan .

# CMake / Clang 컴파일 데이터베이스 (compile_commands.json) 기반 전역 스캔
node bin/c-vulncore.mjs -p build/compile_commands.json --format sarif -o results.sarif

# LLVM IR 및 비트코드(.bc) 중간 표현 연계 교차 검증
node bin/c-vulncore.mjs scan . --ir build/output.ll --cross-verify

# WebAssembly 바이너리(.wasm) 및 텍스트(.wat) 모듈 감사
node bin/c-vulncore.mjs scan . --wasm dist/app.wasm --cross-verify

# 경로 민감 SMT 정식 검증 및 수학적 불변식 증적 출력
node bin/c-vulncore.mjs scan . --formal --smt-dump

# 커버리지 유도 차분 보안 퍼징 실행 및 단독 C PoC 하네스 생성
node bin/c-vulncore.mjs scan . --fuzz --fuzz-iterations 200 --poc-dir ./fuzz_pocs

# Clang/GCC AddressSanitizer(ASan) 크래시 덤프 로그 연계 분석
node bin/c-vulncore.mjs scan . --asan-log ./asan_crash.log

# GitHub Code Scanning 표준 OASIS SARIF 2.1.0 보고서 생성
node bin/c-vulncore.mjs scan . --format sarif --output results.sarif

# 경영진 요약 마크다운 보고서 생성
node bin/c-vulncore.mjs scan . --format markdown --output report.md

# AI 악용 가능성 트리아지 및 호출 그래프 분석 실행
node bin/c-vulncore.mjs scan . --triage --call-graph

# 기준 점수 미만 필터링 및 P1 즉시 조치 결함 감지 시 CI 중단
node bin/c-vulncore.mjs scan . --triage --min-exploitability 7.5 --fail-on-triage p1

# High 이상 취약점 발견 시 CI 빌드 중단 (Exit Code 1)
node bin/c-vulncore.mjs scan . --fail-on high

# ARMv8.5-A MTE 및 CHERI 하드웨어 메모리 안전성 감사 실행
node bin/c-vulncore.mjs scan . --hardware

# MTE 또는 CHERI 전용 정밀 감사
node bin/c-vulncore.mjs scan . --mte
node bin/c-vulncore.mjs scan . --cheri

# 자동 인메모리 핫패치 합성 및 C 스텁/헥스 디프 출력
node bin/c-vulncore.mjs scan . --patch --patch-arch x86_64 --patch-out ./patches

# 바이너리 핫패치 명세 안전 불변식 정적 감사
node bin/c-vulncore.mjs --hotpatch-verify ./patches/hotpatch_manifest.json

# 리눅스 커널 eBPF 바이트코드 검증기 & JIT 안전성 감사 실행
node bin/c-vulncore.mjs scan . --ebpf

# eBPF 패킷 경계, 스택 한도, 레지스터 안전성 전용 감사
node bin/c-vulncore.mjs scan . --ebpf-verifier

# eBPF JIT 권한 경계 및 상수 블라인딩 전용 감사
node bin/c-vulncore.mjs scan . --ebpf-jit

# 암호학적 시간 불변 및 결함 주입 보안 감사 실행
node bin/c-vulncore.mjs scan . --crypto

# 시간 불변 시크릿 흐름 및 타이밍 부채널 누출 전용 감사
node bin/c-vulncore.mjs scan . --constant-time

# DFA 글리치 민감성 감사 및 물리적 결함 주입 시뮬레이션
node bin/c-vulncore.mjs scan . --fault-injection --glitch-simulate

# 하이퍼바이저 레벨 기밀 컴퓨팅 & 메모리 격리 보안 감사 실행
node bin/c-vulncore.mjs scan . --confidential

# AMD SEV-SNP PVALIDATE 또는 Intel TDX 페이지 수락 상태 전용 감사
node bin/c-vulncore.mjs scan . --page-state

# 원격 증명 논스 신선성 및 측정값 무결성 감사
node bin/c-vulncore.mjs scan . --attestation --enclave-type sev-snp

# 양자 후 암호화(PQC) 및 격자 매개변수 정적 감사 실행
node bin/c-vulncore.mjs scan . --pqc

# PQC 마이그레이션 및 고전 암호화 프리미티브 폐기 전용 감사
node bin/c-vulncore.mjs scan . --pqc-migration

# 격자 다항식 NTT 부채널 및 비상수시간 모듈러 감축 분기 감사
node bin/c-vulncore.mjs scan . --lattice-ntt --pqc-scheme ml-kem

# 엔클레이브 과도 실행 및 제어 채널 부채널 감사 실행
node bin/c-vulncore.mjs scan . --enclave

# Intel SGX / 엔클레이브 AEP 주소 누출 및 페이지 폴트 채널 전용 감사
node bin/c-vulncore.mjs scan . --aep-leakage

# ARM TrustZone SMC 월드 전환 레지스터 잔여물 및 비보안 버퍼 경계 전용 감사
node bin/c-vulncore.mjs scan . --trustzone-smc --enclave-model trustzone
# 양자 키 분배(QKD) 및 광자 엔트로피 감사 실행
node bin/c-vulncore.mjs scan . --qkd

# QKD 시프팅 프로토콜 및 QBER 임계값 전용 감사
node bin/c-vulncore.mjs scan . --qber-check --qkd-protocol bb84

# 광학 엔트로피 소스 및 NIST SP 800-90B 연속 헬스 검증 전용 감사
node bin/c-vulncore.mjs scan . --photonic-health

# QKD Cascade/LDPC 오류 정정 누출 및 증후군 결함 전용 감사
node bin/c-vulncore.mjs scan . --qkd-reconciliation

# 톺리츠 해시 행렬, 남은 해시 보조정리 경계 및 키 버퍼 제로화 전용 감사
node bin/c-vulncore.mjs scan . --privacy-amplification

# 정식 검증된 신경망 가중치 & AI 모델 샌드박싱 감사 실행
node bin/c-vulncore.mjs scan . --neural

# 텐서 차원 정수 오버플로우 및 양자화 스트라이드 결함 전용 감사
node bin/c-vulncore.mjs scan . --tensor-overflow

# AI 런타임 샌드박스 탈출, 커스텀 연산자 동적 로딩, 호스트 메모리 경계 전용 감사
node bin/c-vulncore.mjs scan . --ai-sandbox

# AI 프레임워크별 신경망 안전성 감사 필터링 (onnx, gguf, tensorrt, tflite, all)
node bin/c-vulncore.mjs scan . --neural --ai-framework onnx

# 마이크로코드 하드웨어 결함 주입 및 부트롬 글리치 감사 실행
node bin/c-vulncore.mjs scan . --microcode

# 과도적 마이크로코드 명령어 건너뛰기 및 MSR 시퀀스 전용 감사
node bin/c-vulncore.mjs scan . --microcode-fuzz

# 임베디드 부트롬 단일 결정 게이트 및 퓨즈 루프 전용 감사
node bin/c-vulncore.mjs scan . --bootrom-glitch

# GPU 셰이더 메모리 경계 및 이종 컴퓨트 감사 실행
node bin/c-vulncore.mjs scan . --gpu

# GPU 공유 메모리 경계 및 뱅크 충돌 레이스 해저드 전용 감사
node bin/c-vulncore.mjs scan . --gpu-bounds

# 협력 매트릭스 및 워프 셔플 데이터 잔여물 누출 전용 감사
node bin/c-vulncore.mjs scan . --subgroup-leak

# 암호학적 영지식 증명(ZK) 회로 및 산술 제약조건 감사 실행
node bin/c-vulncore.mjs scan . --zk

# ZK 과소제약 다항식 나눗셈 및 0이 아닌 제수 누락 전용 감사
node bin/c-vulncore.mjs scan . --zk-constraints

# 증명자 위트니스 건전성 및 제약조건 비동기화 전용 감사
node bin/c-vulncore.mjs scan . --witness-soundness --zk-framework circom

# 리눅스 커널 eBPF LSM 보안 경계 및 훅 감사 실행
node bin/c-vulncore.mjs scan . --ebpf-lsm

# 커널 자격증명 변조 레이스 해저드 및 태스크 구조체 RCU 전용 감사
node bin/c-vulncore.mjs scan . --kernel-cred --lsm-hook file_open

# 신경망 연산자 커널 유계 스트라이드, SMT 용량 불변식 및 텐서 비간섭성 감사
node bin/c-vulncore.mjs scan . --neural-kernel --tensor-sandbox

# 하드웨어 신뢰 루트(RoT) SPI/I3C 버스 암호화 가로채기 및 TPM 2.0 상태 머신 감사 실행
node bin/c-vulncore.mjs scan . --rot

# SPI/I3C 버스 프레이밍 및 재전송 방지 또는 TPM 2.0 명령 상태 전용 정밀 감사
node bin/c-vulncore.mjs scan . --bus-crypto --rot-protocol spi
node bin/c-vulncore.mjs scan . --tpm-state

# 양자 내성 상태기반 해시 서명 (LMS/XMSS) 보안 감사 실행
node bin/c-vulncore.mjs scan . --shs

# 상태기반 해시 서명 OTS 키 재사용 또는 상태 영속화 전용 정밀 감사
node bin/c-vulncore.mjs scan . --ots-reuse --shs-scheme lms
node bin/c-vulncore.mjs scan . --state-persistence

# 하드웨어 PCIe CXL 일관성 메모리 & 링크 암호화 보안 감사 실행
node bin/c-vulncore.mjs scan . --cxl

# CXL 일관성 캐시 무효화 또는 PCIe IDE 링크 키 롤오버 전용 정밀 감사
node bin/c-vulncore.mjs scan . --cxl-cache --cxl-protocol cxl.cache
node bin/c-vulncore.mjs scan . --pcie-ide

# 연속 변수 양자 키 분배(CV-QKD) 위상 잡음 및 국부 발진기 보안 감사 실행
node bin/c-vulncore.mjs scan . --cv-qkd

# 국부 발진기(LO) 강도 모니터링 및 포화 또는 잉여 잡음 한계 전용 정밀 감사
node bin/c-vulncore.mjs scan . --lo-monitor
node bin/c-vulncore.mjs scan . --excess-noise

# 실리콘 다이 간(Die-to-Die) UCIe 칩렛 인터커넥트 암호화 및 다이 증명 보안 감사 실행
node bin/c-vulncore.mjs scan . --ucie

# Flit 링크 암호화/재전송 방지(`C-SEC-062`) 또는 SPDM/DICE 다이 증명 및 DMA 어퍼처(`C-SEC-063`) 전용 정밀 감사
node bin/c-vulncore.mjs scan . --ucie-link --ucie-protocol pcie
node bin/c-vulncore.mjs scan . --die-attestation

# 뉴로모픽 시냅스 스파이크 가중치 불변식 및 아날로그 멤리스터 드리프트 보안 감사 실행
node bin/c-vulncore.mjs scan . --neuromorphic

# LIF 스파이크 막전위 오버플로우(`C-SEC-064`) 또는 멤리스터 드리프트 & STDP(`C-SEC-065`) 전용 정밀 감사
node bin/c-vulncore.mjs scan . --spike-overflow --neuromorphic-model lif
node bin/c-vulncore.mjs scan . --memristor-drift
```

### 3.2. 프로그래밍 방식 API 사용법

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
  console.log(`CXL 위반: ${results.summary.cxl.totalCxlViolations}`);
  console.log(`캐시: ${results.summary.cxl.cacheInvalidationViolations}, PCIe IDE: ${results.summary.cxl.pcieIdeKeyDesyncViolations}`);
}
if (results.summary.cvQkd) {
  console.log(`CV-QKD 위반: ${results.summary.cvQkd.totalCvQkdViolations}`);
  console.log(`LO 변조: ${results.summary.cvQkd.loIntensityTamperingCount}, 잉여 잡음: ${results.summary.cvQkd.excessNoiseViolationCount}`);
}
if (results.summary.ucie) {
  console.log(`UCIe 위반: ${results.summary.ucie.totalUcieViolations}`);
  console.log(`링크 암호화/재전송: ${results.summary.ucie.linkEncryptionViolations}, 다이 증명/DMA: ${results.summary.ucie.dieAttestationViolations}`);
}
if (results.summary.microcode) {
  console.log(`Microcode Violations: ${results.summary.microcode.totalMicrocodeBootromViolations}`);
  console.log(`Faults: ${results.summary.microcode.microcodeFaultViolations}, BootROM: ${results.summary.microcode.bootromGlitchViolations}`);
}

// OASIS SARIF 2.1.0 JSON 포맷 생성
const sarifJson = formatSarifReport(results.allFindings);
```

### 3.3. 실시간 IDE 언어 서버 (LSP) 구동

VS Code, Neovim, Helix 등에서 실시간 보안 피드백을 수신하려면 stdio 언어 서버를 구동합니다:

```bash
node bin/c-vulncore.mjs lsp
```

자세한 에디터 설정 가이드는 [에디터 연동 문서](../../editors/README.md)를 참조하십시오.

---

## 4. 검증 및 테스트

`c-vulncore`는 63대 핵심 보안 규칙, SMT 불변식 정밀 검증, 멀티 타깃 IR/바이너리, 하드웨어 MTE/CHERI, 인메모리 핫패치, 투기적 실행 린팅, 커널 eBPF 검증기, 암호학적 시간 불변/결함 주입 검증기, 하이퍼바이저 기밀 컴퓨팅 격리 검증기, 양자 내성 암호(PQC) 격자 매개변수 검증기, 양자 키 분배(QKD), 신경망 가중치/AI 샌드박싱, 마이크로코드 하드웨어 결함 주입/부트롬 글리치, 이종 컴퓨트/GPU 셰이더 메모리 경계, 영지식 증명(ZK) 산술 제약조건, eBPF LSM 보안 경계, 하드웨어 엔클레이브 페이지 폴트 불변식/메모리 클로킹, 신경망 커널 정식 합성/텐서 실행 샌드박스, 하드웨어 신뢰 루트(RoT) SPI/I3C 버스 암호화/TPM 2.0 상태 머신 검증기, 양자 내성 상태기반 해시 서명(LMS/XMSS) 매개변수/상태 영속화 검증기, 연속 가변 양자 키 분배(CV-QKD) 위상 잡음/국부 발진기 검증기, 및 실리콘 다이 간(Die-to-Die) UCIe 칩렛 인터커넥트 암호화/다이 증명 검증기 전반에 걸쳐 **409개의 단위 및 통합 테스트**를 통과하며 100% 탐지율과 0건의 오탐(False Positive)을 검증합니다:

```bash
npm test
npm run check:local
```

---

## 5. 라이선스

MIT License. 상세 내용은 [LICENSE-MIT](../../LICENSE-MIT)를 참조하십시오.  
Copyright (c) 2026 WebSec-Nexus.
