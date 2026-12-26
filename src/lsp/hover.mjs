// LSP 3.17 Hover Documentation & Safe Remediation Provider
// Zero external runtime dependencies - pure Node.js ESM

import { extractCweNumber } from './diagnostics.mjs';

/**
 * Standard safe remediation advice and snippet dictionary for c-vulncore rules.
 */
const RULE_REMEDIATION_GUIDES = {
  'C-SEC-001': {
    remediation: 'Use bounded string formatting functions such as `snprintf()`, `strncpy()`, or `fgets()` to prevent buffer overflow vulnerabilities.',
    vulnerable: 'char buf[64];\nstrcpy(buf, user_input);  /* Vulnerable: unbounded copy */',
    remediated: 'char buf[64];\nsnprintf(buf, sizeof(buf), "%s", user_input);  /* Safe: length bounded */',
  },
  'C-SEC-002': {
    remediation: 'Immediately assign freed pointers to `NULL` to prevent use-after-free conditions.',
    vulnerable: 'free(ptr);\nptr->data = 42;  /* Vulnerable: use-after-free */',
    remediated: 'free(ptr);\nptr = NULL;  /* Safe: pointer zeroization */',
  },
  'C-SEC-003': {
    remediation: 'Set pointers to `NULL` immediately upon deallocation to guarantee multiple frees become safe no-ops.',
    vulnerable: 'free(ptr);\n/* ... */\nfree(ptr);  /* Vulnerable: double free */',
    remediated: 'free(ptr);\nptr = NULL;\n/* ... */\nfree(ptr);  /* Safe: free(NULL) is guaranteed no-op */',
  },
  'C-SEC-004': {
    remediation: 'Always provide an explicit constant format string literal when invoking `printf`, `fprintf`, or `syslog`.',
    vulnerable: 'printf(user_str);  /* Vulnerable: format string injection */',
    remediated: 'printf("%s", user_str);  /* Safe: format literal enforced */',
  },
  'C-SEC-005': {
    remediation: 'Verify multiplication bounds against `SIZE_MAX` prior to memory allocation.',
    vulnerable: 'void *p = malloc(count * sizeof(int));  /* Vulnerable: integer overflow wrap */',
    remediated: 'if (count > SIZE_MAX / sizeof(int)) return -1;\nvoid *p = malloc(count * sizeof(int));',
  },
  'C-SEC-006': {
    remediation: 'Never pass untrusted user input directly to `system()` or `popen()`. Use `execve()` with sanitized arguments.',
    vulnerable: 'system(cmd_buf);  /* Vulnerable: shell command injection */',
    remediated: 'execve(binary_path, argv, envp);  /* Safe: direct execution */',
  },
  'C-SEC-007': {
    remediation: 'Canonicalize paths using `realpath()` and open files with `O_NOFOLLOW` to prevent directory traversal and TOCTOU races.',
    vulnerable: 'fopen(user_filename, "r");  /* Vulnerable: path traversal / symlink race */',
    remediated: 'int fd = open(clean_path, O_RDONLY | O_NOFOLLOW);  /* Safe */',
  },
  'C-SEC-008': {
    remediation: 'Extract confidential tokens and private keys into environment variables, HSMs, or encrypted vaults.',
    vulnerable: 'const char *k = "-----BEGIN PRIVATE KEY-----";  /* Vulnerable: hardcoded key */',
    remediated: 'const char *k = getenv("PRIVATE_KEY");  /* Safe: externalized secret */',
  },
  'C-SEC-009': {
    remediation: 'Use cryptographically secure random number generators such as `getrandom()` or OpenSSL `RAND_bytes()` instead of `rand()`.',
    vulnerable: 'int session_token = rand();  /* Vulnerable: predictable PRNG */',
    remediated: 'getrandom(&session_token, sizeof(session_token), 0);  /* Safe: CSPRNG */',
  },
  'C-SEC-010': {
    remediation: 'Always check that memory allocation return values are non-NULL before dereferencing.',
    vulnerable: 'char *p = malloc(1024);\np[0] = "A";  /* Vulnerable: unchecked NULL pointer dereference */',
    remediated: 'char *p = malloc(1024);\nif (!p) return -1;  /* Safe: null checked */\np[0] = "A";',
  },
  'C-SEC-011': {
    remediation: 'Verify length arguments against buffer bounds prior to executing memory copies.',
    vulnerable: 'memcpy(dest, src, untrusted_len);  /* Vulnerable: out-of-bounds read/write */',
    remediated: 'if (untrusted_len > sizeof(dest)) return -1;\nmemcpy(dest, src, untrusted_len);',
  },
  'C-SEC-012': {
    remediation: 'Use `mkstemp()` with restrictive permissions (`0600`) instead of insecure `tmpnam()` or `mktemp()`.',
    vulnerable: 'char *t = tmpnam(NULL);  /* Vulnerable: predictable temp filename race */',
    remediated: 'int fd = mkstemp(template);  /* Safe: atomic and secure creation */',
  },
  'C-SEC-013': {
    remediation: 'Do not extract raw pointers from smart pointers with `.get()` across operations that may reset or transfer ownership.',
    vulnerable: 'int *p = uptr.get();\nuptr.reset();\n*p = 10;  /* Vulnerable: dangling raw pointer */',
    remediated: '/* Keep smart pointer ownership tied or pass by const reference */',
  },
  'C-SEC-014': {
    remediation: 'Do not access or invoke member functions on objects that have been moved from via `std::move()`.',
    vulnerable: 'auto b = std::move(a);\na.push_back(10);  /* Vulnerable: access after move */',
    remediated: '/* Construct new object or do not invoke methods on moved-from object */',
  },
  'C-SEC-015': {
    remediation: 'Never call sleeping functions or allocate memory with `GFP_KERNEL` while holding a spinlock or inside an RCU critical section.',
    vulnerable: 'spin_lock(&lock);\nmsleep(10);  /* Vulnerable: kernel panic / sleep in atomic */',
    remediated: 'spin_unlock(&lock);\nmsleep(10);\n/* Or use GFP_ATOMIC for non-blocking allocations */',
  },
  'C-SEC-016': {
    remediation: 'Ensure every acquisition of a synchronization primitive is symmetrically released along all error and return branches.',
    vulnerable: 'spin_lock(&lock);\nif (err) return -EINVAL;  /* Vulnerable: permanent lock deadlock */',
    remediated: 'spin_lock(&lock);\nif (err) {\n    spin_unlock(&lock);\n    return -EINVAL;\n}',
  },
  'C-SEC-017': {
    remediation: 'Always verify packet pointers against `data_end` before accessing packet payload in eBPF XDP/TC programs.',
    vulnerable: 'struct ethhdr *eth = data;\nif (eth->h_proto == ...)  /* Vulnerable: verifier rejection / OOB */',
    remediated: 'if ((void *)(eth + 1) > data_end) return XDP_DROP;  /* Safe */',
  },
  'C-SEC-018': {
    remediation: 'Verify `skb_tailroom()` before calling `skb_put()` and nullify `skb` pointers after deallocation with `kfree_skb()`.',
    vulnerable: 'kfree_skb(skb);\nint len = skb->len;  /* Vulnerable: skb heap use-after-free */',
    remediated: 'kfree_skb(skb);\nskb = NULL;  /* Safe: zeroized socket buffer pointer */',
  },
  'C-SEC-019': {
    remediation: 'Verify array indices against array dimensions using strict bounds checks (`index >= 0 && index < capacity`) or bounded loop invariants.',
    vulnerable: 'int arr[10];\nfor (int i = 0; i <= 10; i++) arr[i] = 0;  /* Vulnerable: off-by-one bounds overflow */',
    remediated: 'int arr[10];\nfor (int i = 0; i < 10; i++) arr[i] = 0;  /* Safe: strict upper bound */',
  },
  'C-SEC-020': {
    remediation: 'Eliminate off-by-one boundary conditions (`<=` vs `<`) and verify buffer bounds before indexing to prevent AddressSanitizer stack/heap overflow traps.',
    vulnerable: 'char buf[32];\nif (len <= 32) {\n    memcpy(buf, input, len);\n    buf[len] = \'\\0\';  /* Vulnerable: buf[32] writes out-of-bounds */\n}',
    remediated: 'char buf[32];\nif (len < (int)sizeof(buf)) {\n    memcpy(buf, input, len);\n    buf[len] = \'\\0\';  /* Safe: strictly bounded */\n}',
  },
  'C-SEC-021': {
    remediation: 'Commit MTE allocation tags via `__arm_mte_set_tag()` before accessing memory, ensure 16-byte granule alignment, and avoid stripping address tags.',
    vulnerable: 'char *tagged = __arm_mte_create_random_tag(buf, 0);\n*tagged = "X";  /* Vulnerable: dereferenced before __arm_mte_set_tag */',
    remediated: 'char *tagged = __arm_mte_create_random_tag(buf, 0);\n__arm_mte_set_tag(tagged);  /* Safe: allocation tag committed */\n*tagged = "X";',
  },
  'C-SEC-022': {
    remediation: 'Preserve CHERI hardware capability provenance by avoiding integer round-trips, enforce monotonic bounds narrowing, and obey permission masks.',
    vulnerable: 'uintptr_t addr = (uintptr_t)cap;\nchar * __capability p = (char * __capability)addr;  /* Vulnerable: tag stripped */',
    remediated: 'char * __capability p = cheri_bounds_set(cap, sub_len);  /* Safe: provenance and hardware tag preserved */',
  },
  'C-SEC-023': {
    remediation: 'Restore page permissions (R+X) after hotpatch writing, ensure caller-saved registers are preserved, and provide a fallback recovery path for condition failures.',
    vulnerable: 'mprotect(addr, len, PROT_READ | PROT_WRITE | PROT_EXEC);\nmemcpy(addr, hook, len);  /* Vulnerable: W+X left writable */',
    remediated: 'mprotect(addr, len, PROT_READ | PROT_WRITE | PROT_EXEC);\nmemcpy(addr, hook, len);\nmprotect(addr, len, PROT_READ | PROT_EXEC);  /* Safe: restored R+X */',
  },
  'C-SEC-024': {
    remediation: 'Insert a speculation barrier intrinsic (`_mm_lfence()`, `lfence`, `arch_speculation_barrier()`) immediately following bounds checks, or sanitize indices using `array_index_nospec()` to defeat Spectre-v1 speculative bounds bypass.',
    vulnerable: 'if (x < array1_size) {\n    uint8_t val = array1[x];\n    return array2[val * 512];  /* Vulnerable: speculative cache disclosure */\n}',
    remediated: 'if (x < array1_size) {\n    _mm_lfence();  /* Safe: speculation barrier serializes pipeline */\n    uint8_t val = array1[x];\n    return array2[val * 512];\n}',
  },
  'C-SEC-025': {
    remediation: 'Use constant-time lookup routines or hardware cryptographic primitives (`AES-NI`) instead of secret-indexed array/table lookups, and insert memory serialization barriers to prevent speculative store bypass (Spectre-v4).',
    vulnerable: 'for (size_t i = 0; i < len; i++) {\n    out[i] = sbox[key[i]];  /* Vulnerable: secret key byte indexes cache line */\n}',
    remediated: 'for (size_t i = 0; i < len; i++) {\n    out[i] = constant_time_sbox_lookup(key[i]);  /* Safe: constant-time access */\n}',
  },
  'C-SEC-026': {
    remediation: 'Strictly verify that packet memory pointers (`data + size`) do not exceed `data_end` before any dereference, and maintain local stack buffer allocations strictly within 512 bytes (`BPF_STACK_MAX`).',
    vulnerable: 'struct ethhdr *eth = (struct ethhdr *)data;\nif (eth->h_proto == 0x0800) ...  /* Vulnerable: unchecked packet read */',
    remediated: 'if ((void *)(data + sizeof(struct ethhdr)) > data_end) return XDP_DROP;\nstruct ethhdr *eth = (struct ethhdr *)data;  /* Safe: bounds checked */',
  },
  'C-SEC-027': {
    remediation: 'Gate restricted kernel eBPF helper calls with capability checks (`capable(CAP_BPF)` / `capable(CAP_SYS_ADMIN)`), enable `net.core.bpf_jit_harden=2`, and blind immediate constants using random masks to defeat JIT spraying.',
    vulnerable: 'bpf_probe_read_kernel(buf, sizeof(buf), addr);  /* Vulnerable: unprivileged kernel probe */\nunsigned int imm = 0x90909090;  /* Vulnerable: unblinded NOP sled */',
    remediated: 'if (!capable(CAP_BPF)) return -EPERM;\nbpf_probe_read_kernel(buf, sizeof(buf), addr);  /* Safe: privileged execution */\nunsigned int imm = (BLINDED_VAL ^ MASK);  /* Safe: JIT constant blinding */',
  },
  'C-SEC-028': {
    remediation: 'Use constant-time memory comparison routines (`CRYPTO_memcmp()` in OpenSSL or `sodium_memcmp()` in libsodium) and branchless bitwise masking instead of variable-time comparisons or secret-dependent branching on sensitive cryptographic keys.',
    vulnerable: 'if (memcmp(hmac, expected_mac, 32) == 0) ...  /* Vulnerable: variable-time timing oracle */\nif (secret_key_bit == 1) ...  /* Vulnerable: secret-dependent branch */',
    remediated: 'if (CRYPTO_memcmp(hmac, expected_mac, 32) == 0) ...  /* Safe: constant-time execution */\nresult = (mask & branch_a) | (~mask & branch_b);  /* Safe: branchless selection */',
  },
  'C-SEC-029': {
    remediation: 'Implement temporal redundancy with redundant multi-check verification, volatile tokens and bitwise parity (`(t1 == SUCCESS) && (t2 == SUCCESS) && ((t1 ^ t2) == 0)`), use multi-bit Hamming state constants, verify loop round iterations, and counter-verify RSA-CRT signatures before release.',
    vulnerable: 'if (verify_token(token) == AUTH_SUCCESS) { grant_access(); }  /* Vulnerable: clock/voltage glitch jump skip */',
    remediated: 'volatile uint32_t t1 = verify_token(token);\nvolatile uint32_t t2 = verify_token(token);\nif ((t1 == SUCCESS) && (t2 == SUCCESS) && ((t1 ^ t2) == 0)) { grant_access(); }  /* Safe: dual check with parity */',
  },
  'C-SEC-030': {
    remediation: 'Verify confidential VM page states using architecture-specific acceptance primitives (`pvalidate()` for AMD SEV-SNP, `tdg_mem_page_accept()` for Intel TDX, `rsi_ipa_state_set()` for ARM CCA) with verified return codes, and use shared DMA bounce buffers for hypervisor boundary communication.',
    vulnerable: 'void *snp_page = alloc_pages(1);  /* Vulnerable: accessed without pvalidate() */\nvmmcall(priv_secret_buf);  /* Vulnerable: private buffer passed directly to hypercall */',
    remediated: 'int rc = pvalidate((unsigned long)page, RMP_PG_SIZE_4K, 1);\nif (rc != 0) abort();  /* Safe: validated page state */\nvoid *shared_buf = swiotlb_alloc_shared_buffer(size);\nvmmcall(shared_buf);  /* Safe: shared DMA bounce buffer */',
  },
  'C-SEC-031': {
    remediation: 'Supply cryptographically random 64-byte nonces generated via `getrandom()` to remote attestation requests to prevent replay attacks, assert report generation return codes, verify quotes against golden measurement baselines (`launch_digest`, `MRTD`, `RIM`), and cryptographically validate platform certificate chains.',
    vulnerable: 'uint8_t static_nonce[64] = {0};\nsnp_get_report(static_nonce, report);  /* Vulnerable: static zero nonce allows quote replay */',
    remediated: 'uint8_t fresh_nonce[64];\ngetrandom(fresh_nonce, sizeof(fresh_nonce), 0);\nint rc = snp_get_report(fresh_nonce, report);\nif (rc != 0) return -1;\nif (CRYPTO_memcmp(report->measurement, golden_measurement, 48) != 0) return -EACCES;',
  },
  'C-SEC-032': {
    remediation: 'Migrate classical quantum-vulnerable public-key algorithms (RSA, ECC, DH) to FIPS 203 ML-KEM or FIPS 204 ML-DSA or deploy hybrid post-quantum encapsulation (e.g., X25519 + ML-KEM-768). Enforce FIPS 203 constant-time implicit rejection on decapsulation failure and FIPS 204 infinity norm checks on signatures.',
    vulnerable: 'RSA *rsa = RSA_generate_key_ex(NULL, 2048, NULL, NULL);  /* Vulnerable: classical key size */\nif (memcmp(c, c_prime, ct_len) != 0) return -1;  /* Vulnerable: explicit decapsulation abort */',
    remediated: '/* Safe: Post-quantum hybrid KEM and constant-time implicit rejection */\nderive_hybrid_session_key(&hybrid_secrets, session_key, 32);\nmlkem_implicit_reject_select(shared_secret, comp_secret, seed_z, ct, ct_len, cmp_fail);',
  },
  'C-SEC-033': {
    remediation: 'Eliminate conditional branches in lattice polynomial modular reduction (Montgomery / Barrett) and centered reduction. Use branchless bitwise masks and constant-time arithmetic to prevent timing attacks on secret polynomial coefficients.',
    vulnerable: 'if (val >= 3329) val -= 3329;  /* Vulnerable: conditional modular reduction */\nif (r > 1664) r -= 3329;  /* Vulnerable: branching centered reduction */',
    remediated: 'val = ct_barrett_reduce_q3329(val);  /* Safe: branchless Barrett reduction */\nr = ct_centered_reduce_q3329(r);  /* Safe: branchless centered reduction */',
  },
  'C-SEC-034': {
    remediation: 'Eliminate secret-dependent branching and direct multi-page table lookups inside enclaves. Use address-oblivious memory access (ORAM) or branchless bitwise masking (`enclave_oblivious_lookup_32`), and sanitize fault registers in enclave AEP exception handlers.',
    vulnerable: 'if ((secret_key[i] >> bit) & 1) do_op();  /* Vulnerable: branch leaks page fault trace to AEP */\nuint32_t val = lookup_table[secret_idx];  /* Vulnerable: secret index across 4KB pages */',
    remediated: 'uint32_t val = enclave_oblivious_lookup_32(lookup_table, TABLE_SIZE, secret_idx);  /* Safe: branchless oblivious access */\nct_conditional_op(secret_mask);  /* Safe: constant-time execution without branch */',
  },
  'C-SEC-035': {
    remediation: 'Sanitize general-purpose registers and vector registers before returning from Secure World to Normal World via `smc_return` using `memset_s` or `trustzone_scrub_and_return`. Validate all caller buffer pointers against Secure RAM boundaries before dereferencing.',
    vulnerable: '/* Vulnerable: registers not scrubbed on SMC return */\nreturn_to_normal_world(smc_args);\n/* Vulnerable: user buffer dereferenced without NS memory check */\nmemcpy(sec_dest, nw_user_buf, len);',
    remediated: '/* Safe: NS buffer range asserted outside Secure RAM */\nif (!trustzone_validate_ns_buffer(nw_user_buf, len, TZ_SEC_RAM_START, TZ_SEC_RAM_END)) return -EACCES;\n/* Safe: zeroize registers prior to world switch */\ntrustzone_scrub_and_return(&gp_regs, sizeof(gp_regs));',
  },
  'C-SEC-036': {
    remediation: 'Assert the information-theoretic Quantum Bit Error Rate (QBER) threshold (typically <= 11% for BB84) immediately following error estimation. If QBER exceeds threshold, zeroize all sifted key buffers and abort the session. Purge all publicly disclosed test bits before privacy amplification.',
    vulnerable: 'if (qber > 0.11) printf("Warning: high QBER\\n");  /* Vulnerable: soft warning without abort */\ncascade_reconciliation(sifted_key, key_len);',
    remediated: 'if (qber > MAX_QBER_THRESHOLD || qber < 0.0) {\n    memset_s(sifted_key, key_len, 0, key_len);\n    return QKD_ABORT_EAVESDROPPER_DETECTED;  /* Safe: strict abort and zeroize */\n}',
  },
  'C-SEC-037': {
    remediation: 'Execute continuous online health testing per NIST SP 800-90B Section 4.4 (Repetition Count Test and Adaptive Proportion Test) on raw optical/photonic detector noise before transferring entropy to cryptographic pools. Condition raw bits using Toeplitz universal hashing or Von Neumann debiasing.',
    vulnerable: 'sample_photonic_adc(raw_adc, 256);  /* Vulnerable: raw optical samples */\nmemcpy(random_pool, raw_adc, 256);  /* Vulnerable: unconditioned output without health tests */',
    remediated: 'if (!sp80090b_continuous_health_check(raw_adc, 256)) return ENTROPY_FAULT;  /* Safe: SP 800-90B health test */\ntoeplitz_hash_extractor(raw_adc, sizeof(raw_adc), random_pool, 256);  /* Safe: Toeplitz extractor */',
  },
  'C-SEC-038': {
    remediation: 'Validate tensor dimension multiplications using compiler built-in checked arithmetic (__builtin_mul_overflow) or formal boundary assertions prior to memory allocation. Ensure quantization block strides enforce alignment and mask dequantization indices against adversarial weight perturbations.',
    vulnerable: 'size_t bytes = batch * channels * height * width * sizeof(float);  /* Vulnerable: integer overflow */\nvoid *buf = malloc(bytes);',
    remediated: 'size_t total_elements, bytes;\nif (__builtin_mul_overflow(batch, channels, &total_elements) ||\n    __builtin_mul_overflow(total_elements, height, &total_elements) ||\n    __builtin_mul_overflow(total_elements, width, &total_elements) ||\n    __builtin_mul_overflow(total_elements, sizeof(float), &bytes)) {\n    return TENSOR_ERR_OVERFLOW;  /* Safe: checked multiplication */\n}\nvoid *buf = malloc(bytes);',
  },
  'C-SEC-039': {
    remediation: 'Cryptographically verify digital signatures and enforce a strict whitelist before dynamically loading custom operator plugins (dlopen/LoadLibrary). Enforce memory sandbox boundaries (arena base and limit) on all host pointer writes in inference kernels and restrict system calls using seccomp.',
    vulnerable: 'dlopen(model_custom_op_path, RTLD_NOW);  /* Vulnerable: unverified custom op */\nmemcpy(tensor->data, src, len);  /* Vulnerable: unsandboxed host memory write */',
    remediated: 'if (!ai_sandbox_verify_plugin_signature(model_custom_op_path, TRUSTED_KEY)) return AI_ERR_UNTRUSTED;\nif (!ai_sandbox_validate_host_ptr(sandbox, tensor->data, len)) return AI_ERR_SANDBOX_ESCAPE;\nmemcpy(tensor->data, src, len);',
  },
  'C-SEC-040': {
    remediation: 'Serialize critical privileged CPU register and microcode sequences with architectural barrier instructions (lfence for x86_64, isb/dsb/csdb for ARM64) to prevent speculative bypass and voltage-droop glitching. Verify hardware execution state using redundant canary checks.',
    vulnerable: '__asm__ volatile("wrmsr" : : "c"(msr), "a"(lo), "d"(hi));  /* Vulnerable: un-fenced MSR operation */',
    remediated: '__asm__ volatile("lfence" ::: "memory");\n__asm__ volatile("wrmsr" : : "c"(msr), "a"(lo), "d"(hi));\n__asm__ volatile("lfence" ::: "memory");  /* Safe: fenced microcode execution */',
  },
  'C-SEC-041': {
    remediation: 'Implement dual-rail inverted validation logic with multi-bit Hamming distance constants (e.g., 0x55AA55AA vs 0xAA55AA55) and step-locked flow counters for BootROM authentication gates. Eliminate single-check branch gates and protect fuse readout loops against clock glitch truncation.',
    vulnerable: 'if (verify_signature(img, len) == SUCCESS) {  /* Vulnerable: single branch glitch skip */\n    boot_kernel();\n}',
    remediated: 'volatile uint32_t c1 = verify_signature(img, len);\nvolatile uint32_t c2 = ~c1;\nif ((c1 == BOOT_VALID) && (c2 == ~BOOT_VALID) && ((c1 ^ c2) == 0xFFFFFFFFU) && (step_counter == STEP_DONE)) {\n    boot_kernel();  /* Safe: dual-rail anti-glitch protection */\n}',
  },
  'C-SEC-042': {
    remediation: 'Wrap all shared/local memory index operations in explicit workgroup bounds checks (e.g. if (threadIdx.x < BLOCK_SIZE)) and insert workgroup barrier synchronizations (__syncthreads() or barrier(CLK_LOCAL_MEM_FENCE)) between shared memory writes and subsequent cross-thread reads. Pad memory layout (e.g. [32][33]) to eliminate 32-way warp bank conflicts.',
    vulnerable: '__shared__ float s_cache[64];\ns_cache[threadIdx.x] = input[threadIdx.x];  /* Vulnerable: unconstrained workgroup indexing */\nfloat neighbor = s_cache[threadIdx.x + 1];  /* Vulnerable: unsynchronized cross-thread read */',
    remediated: '__shared__ float s_cache[64];\nif (threadIdx.x < 64) {\n    s_cache[threadIdx.x] = input[threadIdx.x];\n}\n__syncthreads();  /* Safe: synchronized workgroup barrier */\nfloat neighbor = (threadIdx.x + 1 < 64) ? s_cache[threadIdx.x + 1] : 0.0f;',
  },
  'C-SEC-043': {
    remediation: 'Initialize all cooperative matrix and tensor core fragments with explicit zeroing (wmma::fill_fragment(frag, 0.0f)) before arithmetic operations to eliminate tenant data remnant leakage. Use dynamic active lane masks (__activemask()) for warp shuffles and zero-wipe sensitive GPU device memory (cudaMemset) before deallocation.',
    vulnerable: 'nvcuda::wmma::fragment<nvcuda::wmma::matrix_a, ...> fragA;\nwmma::mma_sync(c, fragA, b, c);  /* Vulnerable: uninitialized fragment remnant */\ncudaFree(d_secret_key);  /* Vulnerable: uncleared device buffer */',
    remediated: 'nvcuda::wmma::fragment<nvcuda::wmma::matrix_a, ...> fragA;\nnvcuda::wmma::fill_fragment(fragA, 0.0f);  /* Safe: zeroized fragment */\nwmma::mma_sync(c, fragA, b, c);\n\ncudaMemset(d_secret_key, 0, 32);\ncudaDeviceSynchronize();\ncudaFree(d_secret_key);  /* Safe: zero-wiped VRAM before release */',
  },
  'C-SEC-044': {
    remediation: 'Assert non-zero divisor states before field divisions or inversions (assert(!Fr_isZero(&divisor))) and enforce R1CS inverse constraints (cs->enforce_constraint(&b, &b_inv, &Fr_one)). Ensure all computed intermediate polynomial products are strictly constrained in the R1CS equation matrix.',
    vulnerable: 'Fr_div(&quotient, &a, &divisor_b);  /* Vulnerable: under-constrained division */\nFr_mul(&out_gate, &a, &signal[3]);  /* Vulnerable: unconstrained polynomial gate */',
    remediated: 'assert(!Fr_isZero(&divisor_b));\nFr_inv(&divisor_b_inv, &divisor_b);\ncs->enforce_constraint(&divisor_b, &divisor_b_inv, &Fr_one);\nFr_div(&quotient, &a, &divisor_b);\ncs->enforce_constraint(&a, &signal[3], &out_gate);  /* Safe: constrained polynomial gate */',
  },
  'C-SEC-045': {
    remediation: 'Enforce range proofs and bit decomposition constraints (num2bits / check_range) whenever witness calculations perform bitwise or modulo operations. Constrain all private boolean inputs using R1CS boolean constraints (x * (1 - x) === 0) to prevent witness malleability.',
    vulnerable: 'FrElement secret_flag_bit = signal[1];  /* Vulnerable: unconstrained private bit */\nsignal[3].v[0] = (raw_val >> 4) & 1;  /* Vulnerable: bitwise extraction without range check */',
    remediated: 'FrElement one_sub_bit;\nFr_sub(&one_sub_bit, &Fr_one, &secret_flag_bit);\ncs->enforce_constraint(&secret_flag_bit, &one_sub_bit, &Fr_zero);  /* Safe: boolean constraint */\ncheck_range(raw_val, 64);\nsignal[3].v[0] = (raw_val >> 4) & 1;  /* Safe: verified range */',
  },
  'C-SEC-046': {
    remediation: 'Ensure eBPF LSM hooks return strict negative errno values (-EPERM, -EACCES) to block unauthorized operations, rather than positive values or 0. Use sleepable LSM hooks (SEC("lsm.s/...")) when calling sleepable helpers like bpf_d_path(), and strictly validate the return value (if (ret < 0) return -EPERM;). Never rely solely on leaf dentry names.',
    vulnerable: 'if (is_restricted(file)) return EPERM;  /* Vulnerable: positive return code allows access */',
    remediated: 'long ret = bpf_d_path(&file->f_path, path_buf, sizeof(path_buf));\nif (ret < 0) return -EPERM;\nif (is_restricted_path(path_buf)) return -EPERM;  /* Safe: negative errno to deny */',
  },
  'C-SEC-047': {
    remediation: 'Never mutate struct cred or task credentials in-place. Always use the copy-on-write RCU pattern with prepare_creds() and commit_creds() (or abort_creds() on failure). In bpf_lsm_capable hooks, strictly verify that the target namespace is the initial user namespace (&init_user_ns) before granting capabilities.',
    vulnerable: 'task->cred->uid.val = 0;  /* Vulnerable: direct credential modification without RCU */',
    remediated: 'struct cred *new_cred = prepare_creds();\nif (!new_cred) return -ENOMEM;\nnew_cred->uid.val = 0;\ncommit_creds(new_cred);  /* Safe: RCU copy-on-write */',
  },
  'C-SEC-048': {
    remediation: 'Accurately track all parity and syndrome bits disclosed over the classical public channel (ctx->leak_ir_bits++) so that information reconciliation leakage can be subtracted during privacy amplification. Enforce constant-time comparison on syndromes and bound iterative reconciliation loops with a strict upper pass limit (MAX_CASCADE_PASSES).',
    vulnerable: 'send_block_parity(local_parity);  /* Vulnerable: untracked public syndrome leakage */\nwhile (has_error) { ... }  /* Vulnerable: unbounded loop */',
    remediated: 'ctx->leak_ir_bits += 1;  /* Safe: explicit leakage tracking */\nsend_block_parity(local_parity);\nif (++ctx->pass_count >= MAX_CASCADE_PASSES) break;  /* Safe: bounded pass */',
  },
  'C-SEC-049': {
    remediation: 'Generate Toeplitz hash matrix seeds exclusively using cryptographically secure or QRNG entropy sources. Deduct cumulative information reconciliation leakage (Leak_IR) and security parameters from target key length per the Leftover Hash Lemma (m <= n(1 - h(QBER)) - Leak_IR - 2*sec_param). Immediately zeroize raw sifted key memory using memset_s() or volatile scrubbing after hash extraction.',
    vulnerable: 'toeplitz_seed[i] = rand() & 0xFF;  /* Vulnerable: weak PRNG */\nsize_t out_bits = n_bits;  /* Vulnerable: no leakage deduction */\n/* Missing zeroization of sifted_key */',
    remediated: 'qrng_get_random_bytes(toeplitz_seed, seed_bytes);  /* Safe: quantum entropy */\nsize_t out_bits = (size_t)(n_bits * (1.0 - h_qber) - leak_ir_bits - 2 * sec_param);  /* Safe */\nmemset_s(sifted_key, key_bytes, 0, key_bytes);  /* Safe: zeroization */',
  },
  'C-SEC-050': {
    remediation: 'Validate that faulting Guest Physical Addresses (GPA) fall strictly within valid confidential guest memory boundaries and assert RMP/TDX validated page state before servicing page faults. Execute clflush/mfence and pvalidate(validate=0)/tdg_mem_page_accept before and after dynamic page conversions, and zeroize scratch registers (CR2, GPRs, vector state) before returning to untrusted hypervisor context.',
    vulnerable: 'void vc_handle_page_fault(struct pt_regs *regs) {\n    /* Vulnerable: Servicing page fault without bounds checking or RMP validation */\n    service_guest_page(regs->cr2);\n    vmmcall();\n}',
    remediated: 'void vc_handle_page_fault(struct pt_regs *regs) {\n    if (!is_valid_private_gpa(regs->cr2) || !rmp_check_validated(regs->cr2)) {\n        sev_snp_terminate(SNP_TERM_REASON_PAGE_FAULT_INVALID);\n    }\n    service_guest_page(regs->cr2);\n    memzero_explicit(regs, sizeof(*regs));  /* Safe: scrub registers */\n    vmmcall();\n}',
  },
  'C-SEC-051': {
    remediation: 'Derive confidential GPA encryption/shared bit masks dynamically from host CPU physical address bits (e.g. boot_cpu_data.x86_phys_bits or sme_me_mask/tdx_shared_mask) instead of hardcoding bit positions. Check for PVALIDATE_FAIL_SIZEMISMATCH / TDX_PAGE_SIZE_MISMATCH and split entries appropriately, and verify that GPA ranges do not overlap or alias existing active allocations.',
    vulnerable: 'uint64_t shared_gpa = gpa | (1ULL << 51);  /* Vulnerable: hardcoded bit 51 without CPU phys_bits check */\npvalidate(vaddr, RMP_PG_SIZE_4K, 1);  /* Vulnerable: unhandled SIZEMISMATCH */',
    remediated: 'uint32_t phys_bits = boot_cpu_data.x86_phys_bits;\nuint64_t shared_mask = 1ULL << (phys_bits - 1);\nuint64_t shared_gpa = gpa | shared_mask;  /* Safe: dynamic physical bits derivation */\nint rc = pvalidate(vaddr, RMP_PG_SIZE_4K, 1);\nif (rc == PVALIDATE_FAIL_SIZEMISMATCH) split_rmp_entry(vaddr);  /* Safe: handle size mismatch */',
  },
  'C-SEC-052': {
    remediation: 'Formally verify tensor operator kernels with compile-time bounded loop strides (assert(stride > 0 && stride <= MAX_STRIDE)) and SMT-proven multidimensional buffer capacity assertions before flat index dereferences. Guard all reduction dimension loops against integer overflow.',
    vulnerable: 'for (int h = 0; h < height; h += stride) {\n    int idx = h * width + w;  /* Vulnerable: unbounded loop stride and unproven buffer index */\n    out_data[idx] = in_data[idx];\n}',
    remediated: 'assert(stride > 0 && stride <= MAX_CONV_STRIDE);\nfor (size_t h = 0; h < height; h += stride) {\n    size_t idx;\n    if (__builtin_mul_overflow(h, width, &idx) || idx + w >= capacity) return -1;\n    out_data[idx + w] = in_data[idx + w];  /* Safe: SMT-proven stride and bounds */\n}',
  },
  'C-SEC-053': {
    remediation: 'Enforce tensor execution non-interference by annotating pointer arguments with C99/C11 "restrict" qualifiers and asserting runtime buffer disjointness (ai_tensors_are_disjoint(in, out)). Replace static mutable workspace buffers with per-tenant arena contexts and zeroize memory upon kernel completion.',
    vulnerable: 'static float shared_scratchpad[1024];  /* Vulnerable: shared static workspace across tenants */\nvoid tensor_gemm(float *a, float *b, float *c) { ... }  /* Vulnerable: pointer aliasing */',
    remediated: 'int sandboxed_tensor_kernel(ai_tenant_arena_t *ctx, const float * restrict in, float * restrict out) {\n    assert(ai_tensors_are_disjoint(in, len, out, len));  /* Safe: disjointness validated */\n    float *scratchpad = ai_tenant_arena_alloc(ctx, len);  /* Safe: isolated tenant arena */\n    ...\n    ai_tenant_arena_scrub(ctx);  /* Safe: zeroized scratchpad */\n}',
  },
  'C-SEC-054': {
    remediation: 'Encrypt all sensitive secrets, PCR measurements, and firmware payloads transmitted over physical SPI/I3C/eSPI buses using SPDM secure sessions or AEAD (AES-GCM). Authenticate every bus frame with constant-time HMAC-SHA256 verification (`CRYPTO_memcmp()`), enforce monotonic sequence counters or rolling nonces for anti-replay protection, and assert hardware tamper-detection/bus-integrity signals.',
    vulnerable: '/* Vulnerable: plaintext SPI transfer lacking HMAC auth, monotonic anti-replay, and tamper guard */\nspi_bus_xfer(spi_dev, raw_secret_cmd, sizeof(raw_secret_cmd), rx_buf);\nif (memcmp(rx_mac, expected_mac, 32) == 0) {\n    apply_firmware_unlock(rx_buf);\n}',
    remediated: '/* Safe: SPDM session encryption, constant-time HMAC-SHA256, monotonic sequence check, and tamper guard */\nif (gpio_tamper_tripped() || !spdm_session_active(bus_ctx)) {\n    memset_s(tx_buf, sizeof(tx_buf), 0, sizeof(tx_buf));\n    return -EACCES;\n}\nif (frame->seq_num <= bus_ctx->last_seq_num) return -EPROTO;  /* Safe: anti-replay guard */\nbus_ctx->last_seq_num = frame->seq_num;\nhmac_sha256_verify_ct(bus_ctx->mac_key, frame, computed_mac);\nif (CRYPTO_memcmp(frame->mac, computed_mac, 32) != 0) return -EBADMSG;\naes_gcm_encrypt_frame(bus_ctx->session_key, frame->seq_num, plaintext_cmd, enc_frame);\nspi_bus_xfer(spi_dev, enc_frame, sizeof(enc_frame), rx_buf);',
  },
  'C-SEC-055': {
    remediation: 'Enforce strict TPM 2.0 command state lifecycle ordering (`Esys_CreatePrimary` -> `Esys_PolicyAuthorize` -> `Esys_Quote`) and validate every TSS2 return code. Supply fresh 32+ byte CSPRNG nonces (`getrandom()` / `RAND_bytes()`) in `qualifyingData` for `Esys_Quote`/`TPM2_Quote`, verify policy authorization tickets, and release all transient and session handles with `Esys_FlushContext()` along all execution and error paths.',
    vulnerable: '/* Vulnerable: static quote nonce, unverified PolicyAuthorize state, and leaked TPM handles */\nTPM2B_DATA static_nonce = { .size = 4, .buffer = { 0x01, 0x02, 0x03, 0x04 } };\nEsys_Quote(ectx, ak_handle, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,\n           &static_nonce, &inScheme, &pcrSelect, &quoted, &signature);\nreturn 0;  /* Leaked primary_handle and policy_session without Esys_FlushContext */',
    remediated: '/* Safe: CSPRNG qualifyingData nonce, Esys_CreatePrimary -> Esys_PolicyAuthorize -> Esys_Quote, and Esys_FlushContext */\nTPM2B_DATA nonce = { .size = 32 };\nif (getrandom(nonce.buffer, nonce.size, 0) != (ssize_t)nonce.size) return -1;\nTSS2_RC rc = Esys_CreatePrimary(ectx, ESYS_TR_RH_OWNER, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,\n                                &inSensitive, &inPublic, &outsideInfo, &creationPCR, &primary_handle, NULL, NULL, NULL, NULL);\nif (rc != TSS2_RC_SUCCESS) goto cleanup;\nrc = Esys_PolicyAuthorize(ectx, policy_session, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,\n                          &approved_policy, &policy_ref, &key_sign, &check_ticket);\nif (rc != TSS2_RC_SUCCESS) goto cleanup;\nrc = Esys_Quote(ectx, ak_handle, policy_session, ESYS_TR_NONE, ESYS_TR_NONE,\n                &nonce, &inScheme, &pcrSelect, &quoted, &signature);\ncleanup:\nif (policy_session != ESYS_TR_NONE) Esys_FlushContext(ectx, policy_session);\nif (primary_handle != ESYS_TR_NONE) Esys_FlushContext(ectx, primary_handle);',
  },
  'C-SEC-056': {
    remediation: 'In stateful hash-based signatures (LMS/HSS RFC 8554, XMSS/XMSS-MT RFC 8391), one-time signature (OTS) private keys MUST NEVER be reused. Verify that leaf counter index `q < (1ULL << h)` prior to signing, reject signing if the key is exhausted (`q >= (1ULL << h)`), monotonically advance `q`, and enforce valid RFC 8554/8391 tree heights and Winternitz parameters.',
    vulnerable: '/* Vulnerable: static index or missing counter exhaustion check */\nlms_sign(priv_key, message, msg_len, 0);  /* Catastrophic OTS key reuse */\n/* or */\nkey->q++;  /* Counter increment without checking key->q < (1ULL << key->h) */',
    remediated: '/* Safe: check tree capacity and monotonically reserve index */\nif (key->q >= (1ULL << key->h)) return LMS_ERR_KEY_EXHAUSTED;\nuint32_t reserved_q = key->q++;\nlms_sign(priv_key, message, msg_len, reserved_q);',
  },
  'C-SEC-057': {
    remediation: 'Enforce atomic, write-ahead state persistence before releasing any stateful signature bytes to external callers (NIST SP 800-208 & RFC 8554 Section 5.1). Protect multi-threaded signing routines with mutex locks to eliminate concurrent OTS index race conditions, and commit updated counter states to non-volatile storage using transactional journals or temporary files with `fsync()` and atomic `rename()`.',
    vulnerable: '/* Vulnerable: volatile index update without non-volatile flush, or non-atomic file write without fsync */\nkey->q++;  /* Volatile update only: lost on reboot/crash */\nreturn generate_sig(key, msg);',
    remediated: '/* Safe: mutex protection, write-ahead flush with fsync and atomic rename before releasing signature */\npthread_mutex_lock(&key->lock);\nif (key->q >= (1ULL << key->h)) { pthread_mutex_unlock(&key->lock); return -1; }\nuint32_t next_q = key->q + 1;\nif (commit_state_atomic_fsync(key->state_path, next_q) != 0) { pthread_mutex_unlock(&key->lock); return -1; }\nkey->q = next_q;\npthread_mutex_unlock(&key->lock);\nreturn generate_sig(key, msg);',
  },
  'C-SEC-058': {
    remediation: 'Enforce verified cache-line writeback and hardware invalidation barriers (`clwb` / `clflushopt` + `sfence` + `cxl_cache_invalidate`) whenever modifying coherent CXL.cache/CXL.mem memory ranges. Synchronize CXL directory states, await Back-Invalidate responses (`cxl_await_birsp`), and drain all in-flight memory transactions before toggling bias modes between Host and Device.',
    vulnerable: '/* Vulnerable: coherent memory write without clwb/cxl_cache_invalidate and unsynchronized bias flip */\ncxl_mem_write(dev, offset, buf, len);\ncxl_dev_bias_flip(dev, BIAS_DEVICE);  /* Race: in-flight transactions not drained */',
    remediated: '/* Safe: clwb + sfence + cxl_cache_invalidate, and transaction drainage before bias flip */\ncxl_mem_write(dev, offset, buf, len);\nfor (size_t i = 0; i < len; i += 64) _mm_clwb((uint8_t*)base + offset + i);\n_mm_sfence();\ncxl_cache_invalidate(dev, offset, len);\nwhile (__atomic_load_n(&dev->in_flight_tx, __ATOMIC_ACQUIRE) > 0) _mm_pause();\ncxl_dev_bias_flip(dev, BIAS_DEVICE);',
  },
  'C-SEC-059': {
    remediation: 'Enforce atomic PCIe IDE key epoch rollover with stream pause, complete in-flight TLP drainage, double-buffered ping-pong KeySet switching, and constant-time MAC verification (`CRYPTO_memcmp()`). Disallow cleartext transmission of sensitive control or telemetry packets over unencrypted sideband or non-IDE streams.',
    vulnerable: '/* Vulnerable: in-flight TLP race on key rollover, unencrypted sideband, and non-constant memcmp */\npcie_ide_key_refresh(stream, new_key);\npcie_send_sideband(port, secret_msg, len);\nif (memcmp(tlp_mac, expected_mac, 12) == 0) process_tlp(tlp);',
    remediated: '/* Safe: stream pause, TLP drain, double KeySet flip, constant-time MAC verification */\npthread_mutex_lock(&stream->lock);\npcie_ide_pause_stream(stream);\npcie_ide_drain_stream(stream);\npcie_ide_switch_active_keyset(stream, new_key_slot);\npthread_mutex_unlock(&stream->lock);\nif (cxl_ide_constant_time_memcmp(tlp_mac, expected_mac, 12) != 0) drop_tlp(tlp);',
  },
  'C-SEC-060': {
    remediation: 'Assert continuous-variable Local Oscillator (LO) optical power within strict fluctuation boundaries (typically +/- 5% of nominal) and check balanced homodyne detector (BHD) photodiodes against saturation voltage (V_sat / ADC clipping threshold). In pilot-aided or locally-generated LO (LLO) systems, apply real-time pilot pulse phase noise calibration or Kalman carrier recovery to eliminate phase drift.',
    vulnerable: '/* Vulnerable: unvalidated LO power and unchecked homodyne photodiode voltage */\ndouble lo_power = measure_lo(dev);\nint sample = bhd_read(dev);  /* Saturated photodiode conceals Eve */\nprocess_quadrature(sample);',
    remediated: '/* Safe: LO intensity verification, photodiode saturation guard, and pilot phase compensation */\ndouble lo_power = measure_lo(dev);\nif (lo_power < LO_MIN_POWER || lo_power > LO_MAX_POWER) return -1; /* Abort tampering */\nint sample = bhd_read(dev);\nif (sample >= BHD_ADC_SATURATION_LIMIT) return -2; /* Abort detector blinding */\ncompensate_phase(sample, pilot_phase);',
  },
  'C-SEC-061': {
    remediation: 'Enforce information-theoretic excess noise parameter estimation assertions against the Holevo null-key bound (xi <= xi_threshold, typically 0.01 - 0.1 SNU) and immediately abort key generation on violation. Normalize all quadrature measurements to calibrated shot-noise units (N_0 / SNU) and assert physical quantum uncertainty bounds (V >= 1.0 SNU).',
    vulnerable: '/* Vulnerable: raw quadrature variance without SNU normalization and unasserted excess noise */\ndouble var_x = calc_variance(samples, count);\ndouble xi = estimate_excess_noise(var_x);\n/* Missing abort check: secret key extracted despite Eve interception */',
    remediated: '/* Safe: SNU normalization, physical uncertainty bound check, and excess noise abort guard */\ndouble var_x = calc_variance(samples, count) / n0_shot_noise;\nif (var_x < 1.0) return -1; /* Physical quantum vacuum violation */\ndouble xi = estimate_excess_noise(var_x);\nif (xi > XI_THRESHOLD || xi < 0.0) return -2; /* Excess noise detected: abort and purge */',
  },
  'C-SEC-062': {
    remediation: 'Enable AES-GCM-256 link encryption (`d2d_enable_link_encryption`) across all UCIe die-to-die streaming and raw flit apertures. Enforce flit sequence counter rollover checks (`UCIE_MAX_FLIT_SEQ`) triggering key epoch rollover (`ucie_key_epoch_rollover`) prior to IV exhaustion, verify sliding replay sequence windows (`check_replay_window`), and validate ingress flit MAC tags (`ucie_flit_mac_verify`).',
    vulnerable: '/* Vulnerable: unencrypted flit transmit, sequence wraparound, and missing MAC verify */\nucie_send_flit(link, secret_buf, UCIE_RAW_UNENCRYPTED);\nlink->flit_seq_num++;\nucie_receive_flit(link, &flit);',
    remediated: '/* Safe: AES-GCM-256 enabled, rollover check, replay window & MAC tag verification */\nd2d_enable_link_encryption(link, true);\nif (link->flit_seq_num >= UCIE_MAX_FLIT_SEQ) ucie_key_epoch_rollover(link);\nucie_send_flit(link, secret_buf, UCIE_AES_GCM_256);\nif (check_replay_window(link, flit.seq) != 0 || ucie_flit_mac_verify(&flit) != 0) return -1;',
  },
  'C-SEC-063': {
    remediation: 'Authenticate every peer chiplet via DICE certificate chain digest verification (`dice_verify_chain`) and DMTF SPDM runtime measurements (`spdm_get_measurements`, `spdm_challenge`) prior to activating cross-die links. Enforce strict cross-chiplet DMA aperture Die-ID filtering (`d2d_aperture_set_allowed_die_mask`) and verify production security fuses (`is_fuse_blown`, `is_security_locked`) before permitting debug port access.',
    vulnerable: '/* Vulnerable: unattested die link, unfiltered DMA aperture, and unguarded JTAG unlock */\nucie_init_die(die);\nucie_dma_map(die, base, len);\njtag_enable_d2d(port_id);',
    remediated: '/* Safe: DICE/SPDM attestation, Die-ID aperture isolation, and hardware fuse guard */\nif (dice_verify_chain(die->die_id, digest) != 0 || spdm_get_measurements(die->die_id, meas, sizeof(meas)) != 0) return -1;\nucie_init_die(die);\nd2d_aperture_set_allowed_die_mask(die, allowed_mask);\nucie_dma_map(die, base, len);\nif (!is_security_locked() && !is_fuse_blown(0)) jtag_enable_d2d(port_id);',
  },
  'C-SEC-064': {
    remediation: 'Apply saturating integer arithmetic (__builtin_add_overflow or clamp(v_mem, V_MIN, V_MAX)) on all leaky integrate-and-fire (LIF) membrane potential accumulations. Enforce absolute refractory period countdown checks (if (neuron->refractory_ticks > 0)) before integrating inputs, reset potential to resting baseline (v_mem = V_RESET or v_mem -= V_THRESH) upon firing, and use saturated cast helpers for synaptic weight quantization.',
    vulnerable: '/* Vulnerable: unbounded potential accumulation, refractory bypass, and missing reset */\nneuron->v_mem += weight * spike;\nif (neuron->v_mem >= V_THRESH) {\n    emit_spike();  /* Missing potential reset and refractory timer */\n}',
    remediated: '/* Safe: refractory check, __builtin_add_overflow saturation, and post-spike reset */\nif (neuron->refractory_ticks > 0) { neuron->refractory_ticks--; return; }\nint32_t next_v;\nif (__builtin_add_overflow(neuron->v_mem, weight * spike, &next_v)) next_v = V_MAX;\nneuron->v_mem = next_v;\nif (neuron->v_mem >= V_THRESH) {\n    neuron->v_mem = V_RESET;\n    neuron->refractory_ticks = REFRACTORY_TICKS;\n    emit_spike();\n}',
  },
  'C-SEC-065': {
    remediation: 'Incorporate temporal conductance drift compensation (crossbar_drift_compensate) using empirical power-law decay models G(t) = G0 * (t/t0)^(-nu) before reading analog synaptic weights. Enforce closed-loop write-and-verify programming loops (program_and_verify) with tolerance windows, assert minimum HRS/LRS resistance window retention (R_HRS / R_LRS >= 10.0), and clip STDP weight updates strictly within [W_MIN, W_MAX].',
    vulnerable: '/* Vulnerable: uncompensated memristor read, open-loop pulse, and unbounded STDP update */\ncell->conductance = read_conductance_hardware(id);\napply_programming_pulse_raw(id, 1.5f);\nsynapse->weight += delta_w;',
    remediated: '/* Safe: drift compensation, closed-loop write-and-verify, and STDP bounds clipping */\ncell->conductance = crossbar_drift_compensate(read_conductance_hardware(id), elapsed_time);\nmemristor_program_and_verify(id, target_g, tolerance);\nsynapse->weight = clamp(synapse->weight + delta_w, W_MIN, W_MAX);',
  },
};

/**
 * Generate rich hover markdown for an active finding.
 * @param {object} finding
 * @returns {string}
 */
export function formatHoverMarkdown(finding) {
  const ruleId = finding.ruleId || 'C-SEC';
  const title = finding.title || 'Security Finding';
  const cwe = finding.cwe || 'CWE-Unknown';
  const cweNum = extractCweNumber(cwe);
  const owasp = finding.owasp || 'OWASP 2026';
  const cvssScore = finding.cvss?.score || 'N/A';
  const severity = finding.cvss?.severity || finding.severity || 'UNKNOWN';
  const vector = finding.cvss?.vector || '';
  const message = finding.message || '';

  const guide = RULE_REMEDIATION_GUIDES[ruleId] || {
    remediation: 'Follow secure coding practices and eliminate unchecked buffer or pointer manipulations.',
    vulnerable: '',
    remediated: '',
  };

  const cweLink = cweNum
    ? `[${cwe}](https://cwe.mitre.org/data/definitions/${cweNum}.html)`
    : cwe;

  let md = `### 🛡️ [${ruleId}] ${title}\n\n`;
  md += `| Attribute | Details |\n`;
  md += `|:---|:---|\n`;
  md += `| **Severity** | **${severity}** (CVSS 3.1: **${cvssScore}**) |\n`;
  if (finding.triage?.badge || finding.exploitability?.score !== undefined) {
    const badge = finding.triage?.badge || finding.triage?.priority || 'TRIAGED';
    const score = finding.exploitability?.score !== undefined ? `${finding.exploitability.score}/10.0` : 'N/A';
    const rating = finding.exploitability?.rating ? ` (${finding.exploitability.rating})` : '';
    md += `| **Triage & Exploit** | **${badge}** — Score: **${score}**${rating} |\n`;
  }
  if (finding.crossVerification) {
    const cv = finding.crossVerification;
    const cvBadge = cv.status === 'CONFIRMED_IN_IR' ? '🎯 Confirmed in IR' : cv.status === 'OPTIMIZED_OUT_IN_IR' ? '🛡️ Optimized Out' : cv.status;
    md += `| **IR Verification** | **\`${cvBadge}\`** (Target: \`${cv.target || 'N/A'}\`) |\n`;
  }
  if (finding.formalVerification) {
    const fv = finding.formalVerification;
    const fvBadge = fv.status === 'PROVEN_VULNERABLE'
      ? `🚨 SMT Counterexample: ${JSON.stringify(fv.counterexample)}`
      : '🛡️ SMT Proven Safe';
    md += `| **Formal Verification** | **\`${fvBadge}\`** (Solver: \`${fv.solver || 'QF_LIA'}\`) |\n`;
  }
  if (finding.sanitizerVerdict) {
    const sRep = finding.sanitizerReport;
    const sBadge = finding.sanitizerVerdict === 'CONFIRMED_BY_ASAN'
      ? `🚨 ASan: ${sRep?.defectType || 'buffer-overflow'}`
      : `⚠️ UBSan: ${sRep?.defectType || 'undefined-behavior'}`;
    md += `| **Fuzz Crash Oracle** | **\`${sBadge}\`** (Shadow: \`${sRep?.predictedShadowMarker || 'N/A'}\`) |\n`;
  }
  if (finding.mteViolationType) {
    md += `| **Hardware Architecture** | **ARMv8.5-A MTE** (\`${finding.mteViolationType}\`) |\n`;
  } else if (finding.cheriViolationType) {
    md += `| **Hardware Architecture** | **CHERI Capability** (\`${finding.cheriViolationType}\`) |\n`;
  }
  if (finding.timingViolationType) {
    md += `| **Timing Side-Channel** | **\`${finding.timingViolationType}\`** |\n`;
  }
  if (finding.faultViolationType) {
    md += `| **Fault Injection Model** | **\`${finding.faultViolationType}\`** |\n`;
  }
  if (finding.pageViolationType) {
    md += `| **Confidential Computing** | **${finding.enclaveArch || 'Enclave'}** (\`${finding.pageViolationType}\`) |\n`;
  }
  if (finding.attestationViolationType) {
    md += `| **Remote Attestation** | **${finding.enclaveArch || 'Enclave'}** (\`${finding.attestationViolationType}\`) |\n`;
  }
  if (finding.pqcViolationType) {
    md += `| **PQC Migration** | **${finding.pqcScheme || 'PQC'}** (\`${finding.pqcViolationType}\`) |\n`;
  }
  if (finding.latticeViolationType) {
    md += `| **Lattice NTT Side-Channel** | **\`${finding.latticeViolationType}\`** |\n`;
  }
  if (finding.aepLeakageType) {
    md += `| **AEP Side-Channel** | **${finding.enclaveModel || 'Intel SGX'}** (\`${finding.aepLeakageType}\`) |\n`;
  }
  if (finding.trustzoneViolationType) {
    md += `| **TrustZone World Switch** | **${finding.enclaveModel || 'ARM TrustZone'}** (\`${finding.trustzoneViolationType}\`) |\n`;
  }
  if (finding.zkFramework) {
    md += `| **ZK Framework** | **${finding.zkFramework}** |\n`;
  }
  md += `| **CWE** | ${cweLink} |\n`;
  md += `| **OWASP** | \`${owasp}\` |\n`;
  if (finding.reachability?.status) {
    const reachDesc = `${finding.reachability.status}${finding.reachability.entryPoint ? ` (via ${finding.reachability.entryPoint})` : ''}`;
    md += `| **Reachability** | \`${reachDesc}\` |\n`;
  }
  if (vector) {
    md += `| **Vector** | \`${vector}\` |\n`;
  }
  md += `\n**Description**:\n${message}\n\n`;

  if (finding.reachability?.path && finding.reachability.path.length > 1) {
    const pathChain = finding.reachability.path.map((p) => `\`${p.function}()\``).join(' ➔ ');
    md += `**Call Path**:\n${pathChain}\n\n`;
  }

  if (finding.triage?.rationale) {
    md += `**Triage Rationale**:\n*${finding.triage.rationale}*\n\n`;
  }

  md += `**Remediation Guidance**:\n${guide.remediation}\n\n`;

  if (guide.vulnerable && guide.remediated) {
    md += `**Vulnerable Pattern**:\n\`\`\`c\n${guide.vulnerable}\n\`\`\`\n\n`;
    md += `**Safe Remediation**:\n\`\`\`c\n${guide.remediated}\n\`\`\`\n`;
  }

  return md;
}

/**
 * Handle LSP textDocument/hover request.
 * @param {object} position ({ line, character })
 * @param {object[]} diagnostics
 * @returns {object|null}
 */
export function generateHover(position, diagnostics = []) {
  if (!position) return null;

  const targetLine = position.line;
  const targetCol = position.character;

  // Find matching diagnostic by range
  for (const diag of diagnostics) {
    const r = diag.range;
    if (r.start.line === targetLine) {
      if (
        targetCol === undefined ||
        (targetCol >= r.start.character && targetCol <= r.end.character) ||
        r.start.character === r.end.character
      ) {
        const markdown = formatHoverMarkdown(diag.data || diag);
        return {
          contents: {
            kind: 'markdown',
            value: markdown,
          },
          range: r,
        };
      }
    }
  }

  // Fallback: match by line number if cursor is on that line
  for (const diag of diagnostics) {
    if (diag.range.start.line === targetLine) {
      const markdown = formatHoverMarkdown(diag.data || diag);
      return {
        contents: {
          kind: 'markdown',
          value: markdown,
        },
        range: diag.range,
      };
    }
  }

  return null;
}
