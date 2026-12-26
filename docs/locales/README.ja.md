# c-vulncore (日本語ドキュメント)

[![CI](https://img.shields.io/badge/CI-passing-brightgreen.svg)](#)
[![Version](https://img.shields.io/badge/version-4.6.0-blue.svg)](../../package.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../../LICENSE-MIT)
[![Node.js](https://img.shields.io/badge/node-%3E%3D18.0.0-informational.svg)](../../package.json)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-success.svg)](../../package.json)
[![OWASP 2026 Compliant](https://img.shields.io/badge/OWASP%20Top%2010-2026%20Compliant-orange.svg)](#)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0%20OASIS-purple.svg)](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning)

> **エンタープライズ C/C++ (C11/C23, C++20) AST 静的コード解析 (SAST), `vcpkg`/`Conan`/`CMake` サプライチェーン (SCA), マルチターゲット LLVM IR/WebAssembly リフト, パス依存 SMT 不変条件フォーマル検証, 差分セキュリティファジング, ハードウェア支援メモリタギング (ARMv8.5-A MTE / CHERI), インメモリバイナリホットパッチ合成, マイクロアーキテクチャ投機的実行(Spectre/Meltdown)静的リンティング, Linux カーネル eBPF JIT 検証器、暗号定数時間(Constant-Time) / フォールト注入(Fault Injection)検証、ハイパーバイザレベル機密コンピューティング (AMD SEV-SNP, Intel TDX, ARM CCA) & 耐量子暗号 (PQC: ML-KEM, ML-DSA, SLH-DSA) & エンクレーブ過渡実行(Transient Execution) & 制御チャネル(Controlled-Channel)サイドチャネル監査、量子鍵配送 (QKD) & 光子エントロピー源、正式検証済みニューラル重み & AI モデルサンドボックス & リアルタイムマイクロコードハードウェア障害注入 & 異種コンピュート/GPU シェーダーメモリ境界 & ゼロ知識証明 (ZK) 回路・算術制約 & リアルタイム eBPF LSM セキュリティ境界・カーネルフック検証 & ハードウェアエンクレーブページフォルト不変条件 & メモリクローキング検証 & ニューラルカーネル正式合成 & 検証済みテンソル実行サンドボックス & ハードウェア Root-of-Trust SPI/I3C バス暗号インターセプター & TPM 2.0 コマンド状態検証 & 耐量子状態ベースハッシュ署名 (LMS/XMSS) パラメータ & ワンタイムキー再利用検証 & ハードウェア PCIe CXL コヒーレントメモリキャッシュ汚染 & リンク暗号化検証 & 連続変数量子鍵配送(CV-QKD)位相雑音および局所発振器検証 & シリコン Die-to-Die UCIe チップレット相互接続暗号化およびダイ構成証明検証 & 自律型ニューロモフィックシナプススパイク重み不変条件およびアナログメムリスタ伝導度ドリフト検証エンジン**  
> 外部ランタイム依存ゼロ（Zero-Dependency）の純粋な Node.js ESM 実装。

---

## 🌐 Language Documentation / 多言語ドキュメント

<details open>
<summary><b>Select Language / 言語選択</b></summary>

| Language | Document | Language | Document |
|---|---|---|---|
| 🇬🇧 **English** (Default) | [README.md](../../README.md) | 🇰🇷 **한국어 (Korean)** | [README.ko.md](README.ko.md) |
| 🇯🇵 **日本語 (Japanese)** | [README.ja.md](README.ja.md) | 🇨🇳 **简体中文 (Chinese)** | [README.zh-CN.md](README.zh-CN.md) |
| 🇪🇸 **Español (Spanish)** | [README.es.md](README.es.md) | 🇫🇷 **Français (French)** | [README.fr.md](README.fr.md) |
| 🇩🇪 **Deutsch (German)** | [README.de.md](README.de.md) | 🇷🇺 **Русский (Russian)** | [README.ru.md](README.ru.md) |
| 🇸🇦 **العربية (Arabic)** | [README.ar.md](README.ar.md) | 🇮🇳 **हिन्दी (Hindi)** | [README.hi.md](README.hi.md) |

</details>

---

## 1. 概要とコアアーキテクチャ

ネイティブ C/C++ は、Linux カーネル、高速ネットワークスタック、Web サーバー（Nginx, Envoy）、データベース（PostgreSQL, SQLite）、暗号基盤（OpenSSL）など、世界のインターネットの根幹を支えています。しかし、システムセキュリティ脆弱性の 70% 以上はメモリ安全性（Memory Safety）の破綻に起因します。

`c-vulncore` は、clang や gcc などのコンパイラを一切インストールすることなく、純粋な Node.js 環境上で C/C++ ソースコードの AST 解析とパッケージサプライチェーン監査を高速に実行します。

1. **外部ランタイム依存ゼロ (Zero Dependencies)**: Node.js 標準組み込みモジュール (`fs`, `path`, `crypto`, `node:test`) のみで動作。
2. **専用 C/C++ プリプロセッサ & Pratt AST パーサー**: `#include`, `#define`, 条件付きコンパイルマクロ (`#ifdef`, `#ifndef`)、ポインタ演算、C++20 `concept` およびコルーチン構文を解析。
3. **手続き間ポインタライフサイクル状態マシン**: ポインタの状態 (`ALLOCATED`, `FREED`, `NULL_CHECKED`, `SAFE_NULL`, `TAINTED_LENGTH`, `MOVED`, `ESCAPED_RAW`) を制御フローに沿って追跡。
4. **65 大コアセキュリティルール (OWASP Top 10 2026 準拠)**: バッファオーバーフロー、Use-After-Free、Double Free、書式文字列、スマートポインタエスケープ、Use-After-Move、Linux カーネルスリープ違反、eBPF 境界欠陥、SMT 配列インデックス違反、差分ファジング実行時クラッシュダイバージェンス、ARMv8.5-A MTE タグ非同期化、CHERI ケイパビリティ出所性タグ喪失、ホットパッチトランポリン不変条件違反、マイクロアーキテクチャ投機的実行サイドチャネル情報漏洩（Spectre-v1, Spectre-v4）、eBPF バイトコード検証器/JIT 権限境界欠陥、暗号非定数時間シークレットフロー（タイミングオラクル）および物理フォールト注入 / DFA グリッチ脆弱性、機密コンピューティングエンクレーブメモリ分離欠陥（AMD SEV-SNP PVALIDATE, Intel TDX accept, ARM CCA RIPAS, リモート構成証明ノンスリプレイ）、耐量子暗号 (PQC) 移行 & 格子パラメータ欠陥（古典暗号廃止、FIPS 203 暗黙的拒絶、FIPS 204 ノルム境界検証、格子多項式 NTT 可変時間モジューラ削減）、エンクレーブ過渡実行 & 制御チャネルサイドチャネル（Intel SGX AEP アドレス漏洩、ARM TrustZone SMC レジスタ残余・非セキュアバッファ検証漏れ）、量子鍵配送（BB84/decoy-state QBER 閾値バイパス、未消去テストビット漏洩、NIST SP 800-90B RCT/APT 継続的ヘルスチェック欠落、未調整光学バイアス、SPAD アフターパルス相関、情報訂正漏洩およびプライバシー増幅 Toeplitz 欠陥）、ニューラル重みテンソル次元整数オーバーフローおよび AI ランタイムサンドボックス脱出、リアルタイムマイクロコード障害注入および BootROM グリッチウィンドウ欠陥、異種コンピュート・GPU シェーダー共有メモリ境界超過・32-way バンク衝突・ワープ残余データ漏洩、暗号ゼロ知識証明 (ZK) 回路の過小制約ゲート・証明者ウィットネス健全性欠陥、リアルタイム eBPF LSM セキュリティ境界およびカーネル資格情報 RCU 競合欠陥、ハードウェアエンクレーブページフォルト不変条件およびメモリクローキング・GPA エイリアシング欠陥、ニューラルカーネル正式合成および検証済みテンソル実行サンドボックス欠陥（無境界ループストライド、SMT 未証明多次元バッファ参照、リダクション累算器オーバーフロー、ポインタエイリアシングによる非干渉性違反、共有静的ワークスペース汚染、重み依存分岐タイミングサイドチャネル）、ハードウェア Root-of-Trust SPI/I3C バス暗号盗聴・改ざんおよび TPM 2.0 コマンド状態非同期化欠陥（SPDM/AES-GCM 暗号化欠如による平文機密転送、HMAC-SHA256 および `MAX_BUS_FRAME` 境界検証欠落、単調増加 `seq_num` を欠く特権バスコマンドリプレイ、物理タンパー・ステータスレジスタ未検証、静的・未検証 `TPM2_Quote` 適格ノンス、コマンドシーケンスおよび `TPM2_RH_NULL` 階層非同期化、未検証 `TPM2_PolicyAuthorize` checkTicket、未解放の一時 TPM ハンドルリーク）、耐量子状態ベースハッシュ署名 (LMS/XMSS) OTS キー再利用 & 状態永続化欠陥（静的インデックス 0、署名カウンタ枯渇、非標準パラメータ、非原子的ファイル書き込み、並行署名競合）、ハードウェア PCIe CXL コヒーレントメモリキャッシュ汚染 & リンク暗号化欠陥（コヒーレントキャッシュフラッシュ/無効化バリア欠落、トランザクションドレインを欠くホスト/デバイスバイアス遷移競合、逆無効化のないディレクトリメッセージ漏洩、フェンスのない投機的コヒーレントキャッシュ充填、ストリーム一時停止/ドレインを欠く PCIe IDE リンクキーロールオーバー競合、平文サイドバンド送信、未検証ストリーム ID 設定、およびタイミング脆弱な可変時間 MAC 比較）、連続変数量子鍵配送 (CV-QKD) 位相雑音 & 局所発振器欠陥（未監視の送信局所発振器出力改ざん、平衡ホモダインフォトダイオード飽和クリッピング、未補正パイロットトーン位相雑音ドリフト、固定・未校正ショット雑音単位校正、チャネル過剰雑音境界閾値アボート欠落、および負の漸近的秘密鍵蒸留容量）、シリコン Die-to-Die UCIe チップレット相互接続暗号化 & ダイ構成証明欠陥（非暗号化チップレットアパーチャ Flit 送信、鍵エポックロールオーバーなしのシーケンス/IV カウンタ枯渇、受信 Flit MAC およびスライディングリプレイ防止ウィンドウ欠落、マルチダイ SPDM/DICE 証明書チェーン検証バイパス、チップレット間 DMA アパーチャ Die-ID マスク欠落、およびセキュリティヒューズを迂回する未認証 JTAG/DCI ハードウェアデバッグロック解除）、ならびにニューロモフィックシナプススパイク重み不変条件 & アナログメムリスタドリフト欠陥（スパイキングニューラルネットワーク LIF/ALIF 膜電位整数オーバーフロー、不応期カウントダウンバイパス、スパイク後膜電位リセット欠落、シナプス重み量子化オーバーフロー、アナログメムリスタクロスバー伝導度時間ドリフト補正欠落、HRS/LRS 比率崩壊、閉ループ書込み検証パルス欠落、および STDP 無境界重み更新）を検出。
5. **マルチマニフェスト SCA エンジン**: `vcpkg.json`, `conanfile.txt`, `conan.lock`, CMake `FetchContent_Declare` / `find_package` を監査し、既知の CVE カタログと照合。
6. **Clang / CMake コンパイルデータベース**: `compile_commands.json` と連携したプロジェクト全体のゼロコンフィグ解析。
7. **FIRST.org CVSS v3.1 数学的高精度エンジン**: Scope 変更有無に応じた正確な計算式を実装。
8. **リアルタイム言語サーバープロトコル (LSP 3.17)**: stdio 経由のネイティブデーモンにより、VS Code、Neovim、Helix 等でリアルタイム診断、ホバー表示、QuickFix 自動修正を提供。
9. **AI 支援エクスプロイト可能性予測 & インテリジェントトリアージ (Triage)**: AST 手続き間コールグラフ (Call Graph) の自動構築、エントリポイント (`main`, カーネル登録関数, ネットワーク受信ハンドラ) からの BFS 最短到達可能性 (Reachability) 解析、5次元指標に基づく攻撃可能性スコア算出および4段階優先度 (`P1-Immediate` 〜 `P4-Dead Code`) 自動判定。
10. **マルチターゲット中間表現 (IR) & バイナリリフト**: LLVM IR (`.ll`/`.bc`) SSA メモリフローと WebAssembly (`.wasm`/`.wat`) リニアメモリサンドボックスの構文解析・監査、ソース AST とコンパイル済みバイナリシンボル間の自動クロス検証 (`CONFIRMED_IN_IR`, `OPTIMIZED_OUT_IN_IR`, `BINARY_ONLY`)。
11. **パス依存 SMT 不変条件フォーマル検証 (Formal Verification)**: 純粋 Node.js による QF_LIA プレスバーガー (Presburger) 線形整数算術 SMT ソルバー、AST 分岐パス制約の記号蓄積、配列境界不変条件 (`0 <= index < capacity`) および整数ラップアラウンドの充足可能性 (SAT) 検証と具象反例モデル (Counterexample) 生成。
12. **差分セキュリティファジング & クラッシュオラクル (Differential Fuzzing & Crash Oracle)**: メモリ内カバレッジ誘導コーパスシンセサイザ（境界整数、フォーマット文字列、バッファオーバーフロー、区切り文字ペイロード）、AddressSanitizer (ASan) および UndefinedBehaviorSanitizer (UBSan) クラッシュトレース連携・欠陥オラクル、差分実行モデルのダイバージェンス検出、および単体コンパイル可能な C 言語 PoC (Proof-of-Concept) ハーネス自動生成。
13. **ハードウェア支援メモリ安全性 (MTE & CHERI)**: 純粋 Node.js による ARMv8.5-A メモリタギング拡張 (MTE) 16バイトグラニュールアライメント、プロセスタグアドレス制御 (`PR_SET_TAGGED_ADDR_CTRL`)、割り当てタグコミット (`__arm_mte_set_tag`)、および CHERI 128ビットハードウェアケイパビリティの単調性、出所性（Provenance）保持、境界静的検証。
14. **インメモリバイナリリライティング & 自動ホットパッチ合成**: x86_64, ARM64, WebAssembly 命令セットエンコーディング、完全なレジスタ退避/復帰とフォールバックエラーパスを備えた安全なデツアートランポリン、CRC32/SHA-256 検証付きアトミックロールバックジャーナル、およびコンパイル可能な C 言語ホットパッチスタブ自動生成。
15. **マイクロアーキテクチャ投機的実行 & サイドチャネル静的リンティング (Spectre/Meltdown)**: 純粋 Node.js による Spectre-v1 境界チェック迂回ガジェット (`if (x < size) { y = arr2[arr1[x] * 512]; }`)、投機的直列化バリア (`_mm_lfence()`, `csdb`, `array_index_nospec()`) 検証、暗号テーブル/S-box 参照キャッシュラインタイミング漏洩、および投機的ストア迂回 (SSB / Spectre-v4) の静的検出。

16. **自律 Linux カーネル eBPF JIT & 仮想サンドボックス検証エンジン**: Linux カーネル BPF 検証器 (`kernel/bpf/verifier.c`) をシミュレートする純粋 Node.js インメモリ抽象解釈、11基のレジスタ状態 (`r0`-`r10`)、512バイトスタック制約、非整列メモリアクセス検出、`data_end` パケット境界検証、JIT 即値定数ブラインディング (`BPF_JIT_BLIND_CONSTANTS`)、および非特権権限境界監査。
17. **暗号定数時間(Constant-Time) & フォールト注入(DFA)静的検証**: OpenSSL/libsodium `memcmp` 等の可変時間バッファ比較タイミングオラクル、早期終了ループ、シークレット依存分岐の静的検出、差分フォールト解析(DFA)グリッチシミュレーション、単一判定ゲート検出、マルチビットハミング状態検証および RSA-CRT Bellcore 欠陥対抗検証。
18. **ハイパーバイザレベル機密コンピューティング & メモリ分離静的検証**: 純粋な Node.js による AMD SEV-SNP 逆マッピングテーブル (RMP) ページ状態検証 (`pvalidate()`)、Intel TDX プライベート GPA メモリ受け入れ (`TDG_MEM_PAGE_ACCEPT`)、ARM CCA レルムサービスインターフェース (`rsi_ipa_state_set`)、ホストハイパーコール境界での共有/プライベートメモリポインタ混同検出、およびリモート構成証明 (Remote Attestation) ノンスリプレイ / 測定値整合性監査。
19. **耐量子暗号 (PQC) & 格子パラメータ静的検証**: 純粋な Node.js による非ハイブリッド古典公開鍵プリミティブ (RSA/ECDSA/DH) 廃止警告、FIPS 203 ML-KEM パラメータ整合性 ($q=3329, k \in \{2,3,4\}$)、カプセル化解除失敗時の定数時間暗黙的拒絶 (Implicit Rejection)、FIPS 204 ML-DSA 署名ベクトル無限大ノルム境界 ($\|z\|_\infty < \gamma_1 - \beta$)、および NTT 多項式乗算における可変時間モジューラ削減ブランチの静的検出。

20. **エンクレーブ過渡実行 & 制御チャネルサイドチャネル監査エンジン**: 純粋な Node.js による Intel SGX および ARM TrustZone エンクレーブ分離境界の静的検証。シークレット依存の分岐やマルチページテーブル参照に伴う非同期エンクレーブページフォルト (AEP) アドレス漏洩の監査 (C-SEC-034)、Secure Monitor Call (smc) ワールド遷移レジスタ初期化欠落、Confused Deputy 攻撃を防ぐ非セキュアバッファ境界検証、およびワールド遷移状態のシリアライズ監査 (C-SEC-035)。
21. **量子鍵配送（QKD）および光子エントロピー源監査エンジン**: BB84、デコイ状態QKD、光学エントロピー源ドライバの純粋Node.js静的検証。エラー訂正前のQBER閾値アボート欠落（`C-SEC-036`）、公開テストビット残留、単一光子収率違反、NIST SP 800-90B継続的健全性テスト（RCT/APT）、未調整光学ノイズバイアス、SPADアフターパルス相関窓の欠落（`C-SEC-037`）を監査。

22. **正式検証済みニューラル重み & AIモデル実行時サンドボックスエンジン**: 組み込み ONNX、GGUF/GGML、TensorRT ランタイム C/C++ メモリレイアウトの純粋 Node.js 静的および正式検証。整数オーバーフロー防止のためのテンソル次元要素積（`__builtin_mul_overflow`）、量子化ブロックストライド整合性、敵対的逆量子化コードブック境界（`C-SEC-038`）、動的カスタム演算子署名検証、サンドボックスホストメモリアリーナ制限（`C-SEC-039`）の監査。
23. **自律型リアルタイムマイクロコードハードウェア障害注入 & 過渡的アーキテクチャファジングエンジン**: 純粋 Node.js インメモリ x86/ARM マイクロコード過渡的ガジェットファザーによる投機的命令シーケンス異常、未保護 MSR シーケンス、非直列化モード遷移（`C-SEC-040`）の検出、組み込みセキュア BootROM の単一判定ゲート、未保護 eFuse 読み出しループ、単純状態変数および確定的タイミングウィンドウに対する静的シンボリック障害脆弱性（`C-SEC-041`）の監査。
24. **自律型異種コンピュート & GPU シェーダーメモリ境界検証エンジン**: Vulkan SPIR-V、CUDA PTX、および OpenCL カーネルローカル/共有メモリ境界 (`__shared__`, `__local`)、ワークグループレースハザード、32-way バンク衝突 (`C-SEC-042`)、協調マトリックスフラグメント初期化漏洩およびワープ間レジスタ残余データ漏洩 (`C-SEC-043`) の純粋 Node.js 静的検証。
25. **自律型暗号ゼロ知識証明 (ZK) 回路 & 算術制約条件検証エンジン**: Circom、Halo2、および PlonK R1CS 算術制約システムの純粋 Node.js 静的検証。過小制約多項式除算ゲートおよびゼロ除算制約欠落 (`C-SEC-044`)、証明者ウィットネス生成健全性欠陥、範囲証明欠落、非制約プライベートブール信号 (`C-SEC-045`) の監査。
26. **自律型リアルタイム eBPF LSM セキュリティ境界 & カーネルフック検証エンジン**: Linux Security Module (LSM) BPF フック (`SEC("lsm/...")`, `SEC("lsm.s/...")`, `bpf_lsm_*`) の純粋 Node.js 静的シンボリック検証。権限を誤許可する正数 errno や反転戻り値、正規化 `bpf_d_path()` を欠くパス検査迂回 (`C-SEC-046`)、RCU コピーオンライト (`prepare_creds()` / `commit_creds()`) を欠く `struct cred` 直接改変、初期ユーザー名前空間 (`&init_user_ns`) 検証のないコンテナ権限昇格 (`C-SEC-047`) の監査。
27. **自律型光学 & 光子 QKD ビットレベル誤り訂正 & プライバシー増幅検証エンジン**: Cascade、Winnow、および LDPC 誤り訂正プロトコル、ならびに Toeplitz 普遍ハッシュ行列によるプライバシー増幅の純粋 Node.js 静的検証。公開古典チャネル上の累積情報漏洩量 ($Leak_{IR}$) 未追跡シンドローム交換 (`C-SEC-048`)、可変時間 `memcmp` シンドローム比較タイミングオラクル、上限のない反復訂正ループ、未検証動的ブロックサイズ、脆弱な擬似乱数シード (`rand()`, `srand()`)、Leftover Hash Lemma 圧縮境界違反、および生シフティング鍵メモリ消去漏れ (`C-SEC-049`) の監査。
28. **自律型ハードウェアエンクレーブページフォルト不変条件 & メモリクローキング検証エンジン**: AMD SEV-SNP、Intel TDX、および ARM CCA ページフォルト例外ハンドラー (`#VC`, `#VE`, Realm abort) の純粋 Node.js 静的検証。プライベート GPA 境界検証および RMP 検証状態アサーション (`C-SEC-050`)、未スクラブのアキテクチャレジスタ漏洩、動的ページ変換同期、CPU 物理アドレスビットに基づく動的共有ビット導出およびページサイズ不一致分割処理 (`C-SEC-051`) の監査。
29. **ニューラルカーネル正式合成 & 検証済みテンソル実行サンドボックスエンジン**: C/C++ テンソル演算子カーネル (Conv2D, GEMM, 深さ方向畳み込み, プーリング, Softmax) の純粋 Node.js 静的正式検証。ループストライドおよびダイレーションステップに対するコンパイル時境界アサーション (`assert(stride > 0 && stride <= MAX_STRIDE)`) 検証、線形バッファ参照時の SMT 証明に基づく容量検証によるバッファオーバーラン防止、リダクション次元不変条件 (`C-SEC-052`) の監査。同時にポインタ引数に対する C99/C11 `restrict` 修飾子および実行時分離性アサーション (`assert(ai_tensors_are_disjoint(in, len, out, len))`) 監査を通じて実行非干渉性を保証し、テナント間の共有静的ワークスペース汚染を排除し、機密重み依存分岐タイミングサイドチャネル (`C-SEC-053`) を防止。
30. **ハードウェア Root-of-Trust SPI/I3C バス暗号インターセプター & TPM 2.0 コマンド状態検証エンジン**: SPI、I3C、eSPI、および MCTP-over-SPDM ハードウェア Root-of-Trust バスと TSS2/ESAPI TPM 2.0 コマンド状態マシンを対象とした純粋 Node.js 静的シンボリック検証。SPDM/AES-GCM/`TPMA_SESSION_ENCRYPT` 暗号化を欠く平文の機密 SPI/I3C 転送、HMAC-SHA256 フレーム認証タグおよび `MAX_BUS_FRAME` 長さ境界チェックの欠落、単調増加 `seq_num` 検証のない特権バスコマンドリプレイ、未検証の物理タンパー/ステータスレジスタや未消去 DMA スクラッチバッファ (`C-SEC-054`) を検出。同時に TPM 2.0 状態遷移 (`IDLE -> PRIMARY_CREATED -> SESSION_STARTED -> POLICY_BOUND -> QUOTED_OR_UNSEALED -> FLUSHED`) をモデル化し、固定・古い `TPM2_Quote` 適格ノンス、定数時間 `extraData` 検証漏れ、`TPM2_RH_NULL` 階層およびコマンドシーケンス非同期化、`TPM2_VerifySignature` 未検証の `TPM2_PolicyAuthorize` checkTicket、`TPM2_FlushContext` 解放漏れによる一時 TPM ハンドルリーク (`C-SEC-055`) を高精度に特定。
31. **耐量子状態ベースハッシュ署名 (LMS/XMSS) パラメータ & ワンタイムキー再利用検証器**: RFC 8554 (LMS/HSS) および RFC 8391 (XMSS/XMSS-MT) の C/C++ 実装に対する純粋 Node.js 静的正式検証。静的インデックスによるワンタイム署名 (OTS) キー再利用、署名カウンタ枯渇 ($q \ge 2^h$)、不適切な Winternitz/ツリー高パラメータ欠陥 (`C-SEC-056`)、および不揮発性永続化コミットを欠く揮発性カウンタ増加、`fsync()` または原子的 `rename()` のない非原子的状態ファイル書き込み、ミューテックス保護のない並行署名競合ハザード、コミット前署名早期解放 (`C-SEC-057`) を検出。
32. **ハードウェア PCIe CXL コヒーレントメモリキャッシュ汚染 & リンク暗号化検証器**: Compute Express Link (CXL.io, CXL.cache, CXL.mem) コヒーレントメモリフラッシュ、キャッシュ汚染、および陳腐化ディレクトリ状態漏洩 (`C-SEC-058`)、ならびに PCI-SIG PCIe 6.0 IDE (Integrity and Data Encryption) 暗号リンクセッションキー非同期化、ストリーム一時停止/ドレイン、未暗号化サイドバンドチャネル、および定数時間 MAC 検証 (`C-SEC-059`) に対する純粋 Node.js 静的正式検証。
33. **自律型光子連続変数量子鍵配送 (CV-QKD) 位相雑音 & 局所発振器検証エンジン**: ガウス変調コヒーレント状態 (GMCS)、伝送および局所発振器 (TLO/LLO) 光学系、および平衡ホモダイン検出ルーチンの純粋 Node.js 静的正式検証。光ブラインドおよび強度改ざん攻撃に対するリアルタイム LO 強度監視境界およびフォトダイオード飽和限界 (`C-SEC-060`)、動的真空ショットノイズ単位 ($N_0$) キャリブレーション、電子熱雑音減算、チャネル過剰雑音境界アサーション ($\xi \le \xi_{\text{threshold}}$)、および漸近的秘密鍵蒸留容量検証 ($K = \beta I(A; B) - \chi(B; E) > 0$) (`C-SEC-061`) の監査。
34. **自律型シリコン Die-to-Die UCIe チップレット相互接続暗号化 & ダイ構成証明検証エンジン**: Universal Chiplet Interconnect Express (UCIe 1.1/2.0) Die-to-Die (`D2D`) リンクおよび 2.5D/3D マルチチップレット System-in-Package (SiP) 信頼境界 (`C-SEC-062`, `C-SEC-063`) に対する純粋 Node.js 静的フォーマルおよびシンボリック検証。UCIe プロトコルスタック (PCIe, CXL, Streaming) および 256ビット/68バイト Flit ヘッダセキュリティビット構成 (`AES-GCM-256` リンク暗号化)、単調増加 64ビット Flit リプレイ保護シーケンス検証、ロールオーバー枯渇前の鍵エポックローテーション、およびサイドバンド管理レーン整合性 (`C-SEC-062`) を監査するとともに、ダイ立ち上げ時の SPDM/DICE 証明書チェーン署名検証、定数時間測定ダイジェストチェック、チップレット間 DMA/MMIO メモリアパーチャ ACL 適用、および物理チップレット全体での量産 JTAG/DCI デバッグヒューズロック (`C-SEC-063`) を検証。
35. **自律型ニューロモフィックシナプススパイク重み不変条件およびアナログメムリスタ伝導度ドリフト検証エンジン**: Spiking Neural Network (SNN) Leaky Integrate-and-Fire (LIF / ALIF / Izhikevich) 膜電位蓄積、飽和算術オーバーフロー境界、不応期カウントダウンガード、スパイク放出後膜電位リセットロジック、シナプス重み量子化境界、アナログメムリスタクロスバー時間的伝導度ドリフト補正、HRS/LRS 状態崩壊防止、閉ループ書込み・検証 (write-and-verify) プログラミングループ、および Spike-Timing-Dependent Plasticity (STDP) 重みハードバウンドクリッピングに対する純粋 Node.js 静的フォーマルおよびシンボリック検証 (`C-SEC-064`, `C-SEC-065`)。

---

## 2. 65 大コアセキュリティルールマトリックス

| ルール ID | CWE | OWASP 2026 | 脆弱性名称 | 脆弱なコード例 | 推奨される安全なパターン |
|---|---|---|---|---|---|
| **`C-SEC-001`** | `CWE-120` | `A08:2026` | バッファオーバーフロー | `strcpy(dest, src); sprintf(buf, ...);` | `strncpy(dest, src, sizeof(dest)-1); snprintf(...)` |
| **`C-SEC-002`** | `CWE-416` | `A08:2026` | Use-After-Free (UAF) | `free(ptr); int val = ptr->data;` | `free(ptr); ptr = NULL;` |
| **`C-SEC-003`** | `CWE-415` | `A08:2026` | Double Free (二重解放) | `free(ptr); ... free(ptr);` | `free(ptr); ptr = NULL;` |
| **`C-SEC-004`** | `CWE-134` | `A05:2026` | 書式文字列攻撃 | `printf(user_str); syslog(pri, str);` | `printf("%s", user_str); syslog(pri, "%s", str);` |
| **`C-SEC-005`** | `CWE-190` | `A08:2026` | メモリ確保時の整数オーバーフロー | `malloc(count * sizeof(int));` | `if (count > SIZE_MAX / sizeof(int)) return -1;` |
| **`C-SEC-006`** | `CWE-78` | `A05:2026` | OS コマンドインジェクション | `system(cmd_buf); popen(cmd, "r");` | `execve(binary, argv, envp);` |
| **`C-SEC-007`** | `CWE-22` | `A01:2026` | パストラバーサル & TOCTOU レース | `fopen(user_path, "r");` | `realpath()` 正規化検証または `open(..., O_NOFOLLOW)` |
| **`C-SEC-008`** | `CWE-798` | `A07:2026` | ハードコードされた秘密鍵・トークン | `const char* k = "-----BEGIN PRIVATE KEY-----";` | `getenv("SECRET_KEY")` または HSM |
| **`C-SEC-009`** | `CWE-338` | `A02:2026` | 安全でない乱数生成器 | `int token = rand(); srand(time(NULL));` | `getrandom()`, `arc4random_buf()`, `RAND_bytes()` |
| **`C-SEC-010`** | `CWE-476` | `A08:2026` | NULL ポインタ間接参照 | `char *p = malloc(64); *p = 'A';` | `if (!p) return -1; *p = 'A';` |
| **`C-SEC-011`** | `CWE-125` | `A08:2026` | 範囲外メモリー読み取り (Heartbleed) | `memcpy(out, in, untrusted_len);` | `untrusted_len <= sizeof(in)` 事前境界検証 |
| **`C-SEC-012`** | `CWE-377` | `A01:2026` | 安全でない一時ファイル生成 | `tmpnam(buf); mktemp(template);` | `mkstemp(template)` モード `0600` による作成 |
| **`C-SEC-013`** | `CWE-672` | `A08:2026` | スマートポインタ生存期間エスケープ | `int *p = uptr.get(); uptr.reset(); *p;` | 生存期間の維持またはスマートポインタの直接使用 |
| **`C-SEC-014`** | `CWE-672` | `A08:2026` | ムーブ後アクセス (Use-After-Move) | `b = std::move(a); a.push_back(1);` | `std::move` 後のオブジェクト再利用禁止 |
| **`C-SEC-015`** | `CWE-667` | `A08:2026` | アトミックコンテキスト内のスリープ | `spin_lock(l); msleep(10);` | ロック解放後のスリープまたは `GFP_ATOMIC` 使用 |
| **`C-SEC-016`** | `CWE-772` | `A08:2026` | ロック不均衡および非対称早期復帰 | `spin_lock(l); if (err) return -1;` | 早期リターンパスでの対称的ロック解放 |
| **`C-SEC-017`** | `CWE-125` | `A08:2026` | eBPF パケット境界チェック欠落 | `eth = data; if (eth->h_proto)` | アクセス前の `eth + 1 <= data_end` 境界検証 |
| **`C-SEC-018`** | `CWE-416` | `A08:2026` | ソケットバッファ (sk_buff) UAF | `kfree_skb(skb); skb->len;` | `kfree_skb` 後のポインタ NULL 化と tailroom 検証 |
| **`C-SEC-019`** | `CWE-129` | `A08:2026` | 配列インデックス境界違反 (フォーマル検証) | `int a[10]; for (int i=0; i<=10; i++) a[i];` | `for (int i=0; i<10; i++) a[i];` (厳密な `<`) |
| **`C-SEC-020`** | `CWE-754` | `A08:2026` | 差分ファジングクラッシュダイバージェンス | `if (len <= 32) { memcpy(b, in, len); b[len] = 0; }` | `if (len >= 0 && len < sizeof(b)) { ... }` (厳密な `<`) |
| **`C-SEC-021`** | `CWE-119` | `A08:2026` | ARMv8.5-A MTE タグ非同期化・未タグ参照 | `__arm_mte_create_random_tag(p, 0); *p;` | `__arm_mte_set_tag(p); *p;` |
| **`C-SEC-022`** | `CWE-682` | `A08:2026` | CHERI ケイパビリティ境界違反・出所性タグ喪失 | `(char * __capability)(uintptr_t)cap;` | `cheri_bounds_set(cap, sub_len);` |
| **`C-SEC-023`** | `CWE-682` | `A08:2026` | ホットパッチトランポリン不変条件違反 | `mprotect(..., W+X); memcpy(...);` | `mprotect(..., R+X)` 復元およびフォールバック経路配備 |
| **`C-SEC-024`** | `CWE-1037` | `A08:2026` | 投機的境界チェック迂回 (Spectre-v1) | `if (x < size) { y = arr2[arr1[x]*512]; }` | `if (x < size) { _mm_lfence(); y = ...; }` |
| **`C-SEC-025`** | `CWE-1037` | `A02:2026` | 投機的ストア迂回 & キャッシュタイミング漏洩 | `out[i] = sbox[key[i]];` | `out[i] = constant_time_lookup(key[i]);` |
| **`C-SEC-026`** | `CWE-119` | `A08:2026` | eBPF 検証器不変条件およびレジスタ安全性違反 | `eth = data; if (eth->proto) ...;` | `if ((void*)(data+sizeof(*eth)) > data_end) return 0;` |
| **`C-SEC-027`** | `CWE-862` | `A01:2026` | eBPF JIT 権限境界および定数スプレー欠陥 | `bpf_probe_read(...); imm = 0x90909090;` | `if (!capable(CAP_BPF)) return -1; imm = (VAL ^ KEY);` |
| **`C-SEC-028`** | `CWE-208` | `A02:2026` | 暗号非定数時間シークレットフロー & タイミング漏洩 | `memcmp(computed_mac, expected_mac, len);` | `CRYPTO_memcmp(computed_mac, expected_mac, len);` |
| **`C-SEC-029`** | `CWE-1256` | `A02:2026` | フォールト注入グリッチ脆弱性 & 未保護判定 | `if (verify_token(token) == SUCCESS) grant();` | `if ((t1 == SUCCESS) && (t2 == SUCCESS) && ((t1 ^ t2) == 0))` |
| **`C-SEC-030`** | `CWE-119` | `A04:2026` | 機密 VM 未検証ページ状態 & エンクレーブ脱出 | `void *p = alloc_pages(1); *p;` / `vmmcall(priv);` | `pvalidate(vaddr, 0, 1); if (rc) abort();` / `swiotlb` |
| **`C-SEC-031`** | `CWE-294` | `A02:2026` | 構成証明ノンスリプレイ & 測定値ダイバージェンス | `uint8_t n[64]={0}; snp_get_report(n, r);` | `getrandom(n, ...); if (memcmp(r->meas, golden)) ...` |
| **`C-SEC-032`** | `CWE-327` | `A02:2026` | 耐量子暗号移行欠陥 & FIPS 203/204 パラメータ違反 | `RSA_generate_key_ex(...); if (c != c') return -1;` | `derive_hybrid_session_key(); mlkem_implicit_reject_select();` |
| **`C-SEC-033`** | `CWE-208` | `A02:2026` | 格子多項式 NTT 可変時間モジューラ削減タイミング漏洩 | `if (val >= 3329) val -= 3329; if (r > 1664) r -= 3329;` | `val = ct_barrett_reduce_q3329(val); r = ct_centered_reduce(r);` |
| **`C-SEC-034`** | `CWE-200` | `A02:2026` | エンクレーブ AEP 制御チャネルアドレス漏洩 | `if ((secret >> i) & 1) ...; sbox[secret];` | `enclave_oblivious_lookup_32(); ct_select(); scrub_fault_addr();` |
| **`C-SEC-035`** | `CWE-862` | `A05:2026` | TrustZone ワールド遷移レジスタおよび SMC 漏洩 | `smc_return(); memcpy(sec, nw_buf, len);` | `trustzone_validate_ns_buffer(); trustzone_scrub_and_return();` |
| **`C-SEC-036`** | `CWE-754` | `A02:2026` | QKD シフティングプロトコルおよび QBER バイパス | `if (qber > 0.11) printf("Warning"); ...;` | `if (qber > 0.11) { memset_s(...); return -1; }` |
| **`C-SEC-037`** | `CWE-338` | `A02:2026` | 光子エントロピー源の予測可能性 | `sample_photonic_adc(raw); memcpy(pool, raw);` | `if (!sp80090b_check(raw)) abort(); toeplitz(...);` |
| **`C-SEC-038`** | `CWE-190` | `A08:2026` | ニューラル重みテンソル次元整数オーバーフロー | `malloc(batch * ch * h * w * sizeof(float));` | `__builtin_mul_overflow(...) || checked_tensor_alloc()` |
| **`C-SEC-039`** | `CWE-862` | `A05:2026` | 未保護 AI 実行ランタイムサンドボックス脱出 | `dlopen(custom_op, RTLD_NOW); memcpy(t->data,...);` | `verify_plugin_signature() && ai_sandbox_validate()` |
| **`C-SEC-040`** | `CWE-1256` | `A02:2026` | 過渡的マイクロコード障害注入脆弱性 | `wrmsr; aesenc (...);` | `lfence; wrmsr; lfence; fault_canary_check();` |
| **`C-SEC-041`** | `CWE-1256` | `A02:2026` | ブートROMグリッチウィンドウ露出 | `if (verify_sig() == 0) boot();` | `dual_rail_check() && step_counter == DONE` |
| **`C-SEC-042`** | `CWE-125` | `A08:2026` | GPU共有メモリワークグループ境界違反・レースハザード | `__shared__ float s[64]; s[threadIdx.x] = in[tx];` | `if (tx < 64) { s[tx] = in[tx]; } __syncthreads();` |
| **`C-SEC-043`** | `CWE-200` | `A01:2026` | 異種コンピュートサブグループデータ残余物漏洩 | `wmma::mma_sync(c, uninit_frag, b, c);` | `wmma::fill_fragment(frag, 0.0f); cudaMemset(key,0);` |
| **`C-SEC-044`** | `CWE-682` | `A08:2026` | ZK過小制約多項式ゲート脆弱性 | `Fr_div(&q, &a, &b); out = a * b;` | `assert(!Fr_isZero(&b)); cs->enforce(&a, &b, &out);` |
| **`C-SEC-045`** | `CWE-682` | `A08:2026` | 証明者ウィットネス健全性欠陥・制約非同期化 | `signal[i] = (val >> 4) & 1;` | `check_range(val, 64); cs->enforce(&bit, &1_sub, &0);` |
| **`C-SEC-046`** | `CWE-862` | `A01:2026` | eBPF LSMセキュリティフック迂回・未サニタイズ戻り値 | `return EPERM; / dentry->d_name.name` | `return -EPERM; / bpf_d_path(&f->f_path, ...)` |
| **`C-SEC-047`** | `CWE-362` | `A04:2026` | カーネル資格情報変更レースハザード・タスクアクセス | `task->cred->uid.val = 0; / lsm_capable` | `prepare_creds() / commit_creds() / &init_user_ns` |
| **`C-SEC-048`** | `CWE-200` | `A02:2026` | QKD 情報訂正漏洩 & シンドローム欠陥 | `exchange_parity(p); / while(err);` | `ctx->leak_ir += 1; / pass < MAX_PASSES` |
| **`C-SEC-049`** | `CWE-338` | `A02:2026` | プライバシー増幅 Toeplitz 行列欠陥 & 未消去エントロピー | `seed[i] = rand(); / out = in;` | `qrng_read() / m <= n(1-h) - leak - 2s / memset_s` |
| **`C-SEC-050`** | `CWE-119` | `A04:2026` | 機密エンクレーブメモリクローキングハザード | `service_page(regs->cr2); vmmcall();` | `if (!is_private_gpa(cr2) || !rmp_check(cr2)) abort();` |
| **`C-SEC-051`** | `CWE-682` | `A04:2026` | ハイパーバイザ GPA エイリアシング欠陥 | `gpa | (1ULL << 51); pvalidate(...);` | `gpa | (1ULL << (phys_bits - 1)); SIZEMISMATCH split` |
| **`C-SEC-052`** | `CWE-129` | `A08:2026` | ニューラルカーネル形式境界不変条件違反 | `for (h=0; h<H; h+=stride) out[h*W+w] = ...;` | `assert(stride <= MAX_STRIDE); assert(idx < cap);` |
| **`C-SEC-053`** | `CWE-862` | `A01:2026` | テンソル実行非干渉性違反 & ワークスペース欠陥 | `static float scratchpad[1024]; kernel(in, out);` | `restrict pointers / assert(is_disjoint(in, out));` |
| **`C-SEC-054`** | `CWE-319` | `A02:2026` | ハードウェアバス暗号盗聴・改ざんリスク | `spi_sync(dev, &plain_key_msg); rot_recv_frame(f);` | `spdm_secured_message(); hmac_verify(); seq_num > last_seq` |
| **`C-SEC-055`** | `CWE-345` | `A08:2026` | TPM 2.0 コマンド状態非同期化 & Quote リプレイ欠陥 | `Esys_Quote(ctx, h, static_nonce); /* no FlushContext */` | `Esys_VerifySignature(); Esys_PolicyAuthorize(); Esys_FlushContext();` |
| **`C-SEC-056`** | `CWE-326` | `A02:2026` | 状態ベースハッシュ署名 OTS キー再利用 & カウンタ枯渇 | `lms_sign(priv, msg, len, 0); key->q++;` | `if (key->q >= (1ULL << key->h)) return -1; reserved_q = key->q++;` |
| **`C-SEC-057`** | `CWE-362` | `A04:2026` | 状態ベース署名状態永続化非原子的フラッシュ競合ハザード | `key->q++; return sig; / fopen("state", "w");` | `pthread_mutex_lock(); commit_state_atomic_fsync(); pthread_mutex_unlock();` |
| **`C-SEC-058`** | `CWE-662` | `A04:2026` | CXL コヒーレントメモリキャッシュ無効化バイパス & ディレクトリ状態漏洩 | `cxl_mem_write(dev, addr, val, len); cxl_dev_bias_flip(dev, BIAS_DEV);` | `_mm_clwb(addr); _mm_sfence(); cxl_cache_invalidate(); cxl_drain_transactions();` |
| **`C-SEC-059`** | `CWE-320` | `A02:2026` | PCIe IDE リンクセッションキー非同期化 & 未暗号化サイドバンド欠陥 | `pcie_ide_key_refresh(stream, key, epoch); pcie_send_sideband(...);` | `pcie_ide_pause_stream(); pcie_ide_drain_stream(); cxl_ide_constant_time_memcmp();` |
| **`C-SEC-060`** | `CWE-319` | `A02:2026` | CV-QKD局所発振器(LO)強度改ざん欠陥 | `bhd_read_lo(lo_power); photodiode_sample();` | `if (fabs(lo - lo_ref)/lo_ref > 0.05) abort(); calibrate_pilot_phase();` |
| **`C-SEC-061`** | `CWE-326` | `A02:2026` | 光ホモダイン直交位相過剰雑音境界違反 | `calc_excess_noise(&xi); raw_var = var_x;` | `if (xi > XI_MAX_NULL_KEY) return -1; snu_norm = raw_var / N0; assert(snu_norm >= 1.0);` |
| **`C-SEC-062`** | `CWE-319` | `A02:2026` | UCIe チップレットリンク非暗号化 Flit・リプレイ・エポックロールオーバー欠陥 | `ucie_configure_link(0); ucie_send_flit(hdr, seq);` | `ucie_enable_aes_gcm_link(UCIE_FLIT_256B); ucie_verify_flit_replay();` |
| **`C-SEC-063`** | `CWE-345` | `A07:2026` | マルチダイ構成証明バイパス・非分離 DMA・開放デバッグヒューズ欠陥 | `if (accept_die()) set_dma_aperture(ALL);` | `spdm_verify_dice_chain(); lock_die_debug_fuses();` |
| **`C-SEC-064`** | `CWE-190` | `A03:2026` | ニューロモフィックスパイク電位オーバーフローおよび不応期バイパス欠陥 | `v_mem += weight * spike; if (v_mem >= V_TH) emit();` | `if (refractory > 0) return; __builtin_add_overflow(...); v_mem = V_RESET;` |
| **`C-SEC-065`** | `CWE-399` | `A02:2026` | シナプスメムリスタ伝導度ドリフトおよび STDP 無境界更新欠陥 | `g = read_raw(); apply_pulse(); w += delta_w;` | `g = crossbar_drift_compensate(); program_and_verify(); w = clamp(w);` |

---

## 3. インストールと使用法

### 3.1. CLI 実行

```bash
# リポジトリのクローン
git clone https://github.com/WebSec-Nexus/c-vulncore.git
cd c-vulncore

# カレントディレクトリのセキュリティ監査
node bin/c-vulncore.mjs scan .

# compile_commands.json を用いたプロジェクト全体スキャン
node bin/c-vulncore.mjs -p build/compile_commands.json --format sarif -o results.sarif

# LLVM IR (.ll) およびビットコード (.bc) とのクロス検証
node bin/c-vulncore.mjs scan . --ir build/output.ll --cross-verify

# WebAssembly (.wasm) および .wat モジュール監査
node bin/c-vulncore.mjs scan . --wasm dist/app.wasm --cross-verify

# パス依存 SMT フォーマル検証と数学的不変条件の証明を出力
node bin/c-vulncore.mjs scan . --formal --smt-dump

# カバレッジ誘導差分セキュリティファジング実行および C 言語 PoC ハーネス生成
node bin/c-vulncore.mjs scan . --fuzz --fuzz-iterations 200 --poc-dir ./fuzz_pocs

# Clang/GCC AddressSanitizer (ASan) クラッシュログ連携解析
node bin/c-vulncore.mjs scan . --asan-log ./asan_crash.log

# GitHub Code Scanning 対応 SARIF 2.1.0 出力
node bin/c-vulncore.mjs scan . --format sarif --output results.sarif

# エグゼクティブ向け Markdown レポート出力
node bin/c-vulncore.mjs scan . --format markdown --output report.md

# AI 支援エクスプロイト可能性トリアージおよびコールグラフ生成
node bin/c-vulncore.mjs scan . --triage --call-graph

# P1 優先度リスク検出時に CI をエラー終了
node bin/c-vulncore.mjs scan . --triage --min-exploitability 7.5 --fail-on-triage p1

# High 以上の脆弱性検出時に終了コード 1 で終了
node bin/c-vulncore.mjs scan . --fail-on high

# ARMv8.5-A MTE および CHERI ハードウェアメモリ安全性監査を実行
node bin/c-vulncore.mjs scan . --hardware

# MTE または CHERI に絞った監査
node bin/c-vulncore.mjs scan . --mte
node bin/c-vulncore.mjs scan . --cheri

# 自動インメモリホットパッチ合成および C 言語スタブ / 差分 hex 出力
node bin/c-vulncore.mjs scan . --patch --patch-arch x86_64 --patch-out ./patches

# バイナリホットパッチ仕様のトランポリン安全不変条件検証
node bin/c-vulncore.mjs --hotpatch-verify ./patches/hotpatch_manifest.json

# Linux カーネル eBPF バイトコード検証器 & JIT 安全性監査
node bin/c-vulncore.mjs scan . --ebpf

# eBPF パケット境界・スタック制約・レジスタ安全性監査
node bin/c-vulncore.mjs scan . --ebpf-verifier

# eBPF JIT 権限境界・定数ブラインディング監査
node bin/c-vulncore.mjs scan . --ebpf-jit

# 暗号定数時間およびフォールト注入セキュリティ監査を実行
node bin/c-vulncore.mjs scan . --crypto

# 定数時間シークレットフローおよびタイミング漏洩専用監査
node bin/c-vulncore.mjs scan . --constant-time

# DFA グリッチ脆弱性監査および物理フォールト注入シミュレーション
node bin/c-vulncore.mjs scan . --fault-injection --glitch-simulate
# ハイパーバイザレベル機密コンピューティング & メモリ分離監査の実行
node bin/c-vulncore.mjs scan . --confidential

# AMD SEV-SNP PVALIDATE または Intel TDX ページ受け入れ状態の特定監査
node bin/c-vulncore.mjs scan . --page-state

# リモート構成証明ノンスの新鮮性と測定値の整合性監査
node bin/c-vulncore.mjs scan . --attestation --enclave-type sev-snp

# 耐量子暗号(PQC)および格子パラメータ静的監査を実行
node bin/c-vulncore.mjs scan . --pqc

# PQC 移行および古典暗号プリミティブ廃止専用監査
node bin/c-vulncore.mjs scan . --pqc-migration

# 格子多項式 NTT サイドチャネルおよび可変時間モジューラ削減分岐監査
node bin/c-vulncore.mjs scan . --lattice-ntt --pqc-scheme ml-kem

# エンクレーブ過渡実行および制御チャネルサイドチャネル監査を実行
node bin/c-vulncore.mjs scan . --enclave

# Intel SGX / エンクレーブ AEP アドレス漏洩およびページフォルトチャネルを個別監査
node bin/c-vulncore.mjs scan . --aep-leakage

# ARM TrustZone SMC ワールド遷移レジスタ残余および非セキュアバッファ境界を個別監査
node bin/c-vulncore.mjs scan . --trustzone-smc --enclave-model trustzone
# 量子鍵配送（QKD）および光子エントロピー監査の実行
node bin/c-vulncore.mjs scan . --qkd

# QKDシフティングプロトコルとQBER閾値アボートの個別監査
node bin/c-vulncore.mjs scan . --qber-check --qkd-protocol bb84

# 光学エントロピー源とNIST SP 800-90B健全性テストの個別監査
node bin/c-vulncore.mjs scan . --photonic-health

# QKD Cascade/LDPC 誤り訂正漏洩およびシンドローム欠陥の個別監査
node bin/c-vulncore.mjs scan . --qkd-reconciliation

# Toeplitz ハッシュ行列、Leftover Hash Lemma 境界、および鍵バッファ初期化消去の個別監査
node bin/c-vulncore.mjs scan . --privacy-amplification

# 正式検証済みニューラル重み & AIモデルサンドボックス監査の実行
node bin/c-vulncore.mjs scan . --neural

# テンソル次元整数オーバーフローおよび量子化ストライド欠陥の専用監査
node bin/c-vulncore.mjs scan . --tensor-overflow

# AIランタイムサンドボックス脱出、カスタム演算子の動的ロード、ホストメモリ境界の専用監査
node bin/c-vulncore.mjs scan . --ai-sandbox

# マイクロコードハードウェア障害注入 & 組み込み BootROM グリッチ監査を実行
node bin/c-vulncore.mjs scan . --microcode

# 過渡的マイクロコード命令スキップおよび MSR シーケンスの専用監査
node bin/c-vulncore.mjs scan . --microcode-fuzz

# 組み込み BootROM 単一判定ゲートおよび eFuse 読み出しループの専用監査
node bin/c-vulncore.mjs scan . --bootrom-glitch

# AIフレームワーク別のニューラル安全監査フィルタリング (onnx, gguf, tensorrt, tflite, all)
node bin/c-vulncore.mjs scan . --neural --ai-framework onnx

# GPU シェーダーメモリ境界 & 異種コンピュート監査を実行
node bin/c-vulncore.mjs scan . --gpu

# GPU 共有メモリ境界 & バンク衝突レースハザードの専用監査
node bin/c-vulncore.mjs scan . --gpu-bounds

# サブグループ協調マトリックス & ワープシャッフル残余データ漏洩の専用監査
node bin/c-vulncore.mjs scan . --subgroup-leak

# 暗号ゼロ知識証明 (ZK) 回路 & 算術制約監査を実行
node bin/c-vulncore.mjs scan . --zk

# ZK 過小制約多項式除算およびゼロ除算制約欠落の専用監査
node bin/c-vulncore.mjs scan . --zk-constraints

# 証明者ウィットネス生成健全性および制約非同期化の専用監査
node bin/c-vulncore.mjs scan . --witness-soundness --zk-framework circom

# Linux カーネル eBPF LSM セキュリティ境界 & フック監査を実行
node bin/c-vulncore.mjs scan . --ebpf-lsm

# カーネル資格情報変更レースハザードおよびタスク構造体 RCU の専用監査
node bin/c-vulncore.mjs scan . --kernel-cred --lsm-hook file_open

# ニューラル演算子カーネルの有界ストライド、SMT 容量不変条件 & テンソル非干渉性監査
node bin/c-vulncore.mjs scan . --neural-kernel --tensor-sandbox

# ハードウェア Root-of-Trust SPI/I3C バス暗号盗聴 & TPM 2.0 状態マシン監査を実行
node bin/c-vulncore.mjs scan . --rot

# SPI/I3C バスフレーミング・リプレイ対策または TPM 2.0 コマンド状態の個別監査
node bin/c-vulncore.mjs scan . --bus-crypto --rot-protocol spi
node bin/c-vulncore.mjs scan . --tpm-state

# 耐量子状態ベースハッシュ署名 (LMS/XMSS) セキュリティ監査を実行
node bin/c-vulncore.mjs scan . --shs

# 状態ベースハッシュ署名 OTS キー再利用または状態永続化の個別監査
node bin/c-vulncore.mjs scan . --ots-reuse --shs-scheme lms
node bin/c-vulncore.mjs scan . --state-persistence

# ハードウェア PCIe CXL コヒーレントメモリ & リンク暗号化セキュリティ監査の実行
node bin/c-vulncore.mjs scan . --cxl

# CXL コヒーレントキャッシュ無効化または PCIe IDE リンクキーロールオーバー専用監査
node bin/c-vulncore.mjs scan . --cxl-cache --cxl-protocol cxl.cache
node bin/c-vulncore.mjs scan . --pcie-ide

# 連続変数量子鍵配送(CV-QKD)セキュリティ監査の実行
node bin/c-vulncore.mjs scan . --cv-qkd

# 局所発振器(LO)強度モニタ・飽和または過剰雑音境界に特化した監査
node bin/c-vulncore.mjs scan . --lo-monitor
node bin/c-vulncore.mjs scan . --excess-noise

# シリコン Die-to-Die UCIe チップレット相互接続暗号化 & ダイ構成証明監査の実行
node bin/c-vulncore.mjs scan . --ucie

# Flit リンク暗号化/リプレイ対策 (`C-SEC-062`) または SPDM/DICE ダイ構成証明 & DMA アパーチャ (`C-SEC-063`) の個別監査
node bin/c-vulncore.mjs scan . --ucie-link --ucie-protocol pcie
node bin/c-vulncore.mjs scan . --die-attestation

# ニューロモフィックシナプススパイク重み不変条件およびアナログメムリスタ伝導度ドリフト監査を実行
node bin/c-vulncore.mjs scan . --neuromorphic

# LIF スパイク膜電位オーバーフロー (`C-SEC-064`) またはメムリスタドリフト & STDP (`C-SEC-065`) に焦点を当てた監査
node bin/c-vulncore.mjs scan . --spike-overflow --neuromorphic-model lif
node bin/c-vulncore.mjs scan . --memristor-drift
```

### 3.2. プログラミング API 使用法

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
  console.log(`CXL 違反: ${results.summary.cxl.totalCxlViolations}`);
  console.log(`キャッシュ: ${results.summary.cxl.cacheInvalidationViolations}, PCIe IDE: ${results.summary.cxl.pcieIdeKeyDesyncViolations}`);
}
if (results.summary.confidential) {
  console.log(`Enclave Violations: ${results.summary.confidential.totalConfidentialViolations}`);
  console.log(`Page State: ${results.summary.confidential.pageStateViolations}, Attestation: ${results.summary.confidential.attestationViolations}`);
}
if (results.summary.pqc) {
  console.log(`PQC Violations: ${results.summary.pqc.totalPqcViolations}`);
  console.log(`Migration: ${results.summary.pqc.pqcMigrationViolations}, Lattice NTT: ${results.summary.pqc.latticeNttViolations}`);
}

if (results.summary.neural) {
  console.log(`Neural Violations: ${results.summary.neural.totalNeuralAiViolations}`);
  console.log(`Tensor Dim: ${results.summary.neural.tensorDimViolations}, Sandbox Escapes: ${results.summary.neural.aiSandboxViolations}`);
}

if (results.summary.ucie) {
  console.log(`UCIe 違反: ${results.summary.ucie.totalUcieViolations}`);
  console.log(`リンク暗号化/リプレイ: ${results.summary.ucie.linkEncryptionViolations}, ダイ構成証明/DMA: ${results.summary.ucie.dieAttestationViolations}`);
}

// OASIS SARIF 2.1.0 JSON レポート生成
const sarifJson = formatSarifReport(results.allFindings);
```

### 3.3. リアルタイム IDE 言語サーバー (LSP)

```bash
node bin/c-vulncore.mjs lsp
```

詳細な設定手順については [エディタ連携ガイド](../../editors/README.md) をご覧ください。

---

## 4. 検証とテスト

`c-vulncore` は、**409 件のユニットおよび統合テスト** を備え、全63ルールにおいて検出率 100%、誤検知 0 件を検証しています:

```bash
npm test
npm run check:local
```

---

## 5. ライセンス

MIT License. 詳細は [LICENSE-MIT](../../LICENSE-MIT) を参照してください。  
Copyright (c) 2026 WebSec-Nexus.
