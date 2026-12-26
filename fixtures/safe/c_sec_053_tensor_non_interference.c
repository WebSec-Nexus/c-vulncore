// Test Fixture: Safe against C-SEC-053 (Restrict Pointers, Disjointness Asserts & Isolated Workspace)
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <assert.h>

typedef struct {
    uint8_t *arena_memory;
    size_t arena_size;
} ai_tenant_arena_t;

static inline bool is_disjoint(const void *p1, size_t s1, const void *p2, size_t s2) {
    uintptr_t a1 = (uintptr_t)p1;
    uintptr_t b1 = a1 + s1;
    uintptr_t a2 = (uintptr_t)p2;
    uintptr_t b2 = a2 + s2;
    return (b1 <= a2) || (b2 <= a1);
}

// 1. Safe Tensor Kernel with Restrict Pointers and Runtime Disjointness Verification
void tensor_operator_kernel_safe(
    ai_tenant_arena_t *tenant_ctx,
    const float * restrict in,
    const float * restrict weights,
    float * restrict out,
    size_t len
) {
    // Safe: Asserting tensor pointers are strictly disjoint in address space
    assert(is_disjoint(in, len * sizeof(float), out, len * sizeof(float)));
    assert(is_disjoint(weights, len * sizeof(float), out, len * sizeof(float)));

    float *scratchpad = (float*)tenant_ctx->arena_memory;
    for (size_t i = 0; i < len; i++) {
        scratchpad[i] = in[i] * weights[i];
        out[i] = scratchpad[i] + 0.5f;
    }
    // Safe: Scrubbing intermediate scratchpad memory
    zeroize_arena(tenant_ctx);
}

// 2. Safe Sensitive Activation Kernel with Branchless Execution
void tensor_sensitive_activation_kernel_safe(
    const float * restrict in,
    const float * restrict secret_weights,
    float * restrict out,
    size_t len
) {
    assert(is_disjoint(in, len * sizeof(float), out, len * sizeof(float)));

    for (size_t i = 0; i < len; i++) {
        // Safe: Branchless selection eliminating timing side-channels
        float sign_mask = (secret_weights[i] > 0.0f) ? 1.0f : 0.0f;
        float factor = sign_mask * 1.5f + (1.0f - sign_mask) * 0.5f;
        out[i] = in[i] * factor;
    }
}
