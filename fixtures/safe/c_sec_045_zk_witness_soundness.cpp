// Test Fixture: Safe Witness Generation & Soundness Defect (C-SEC-045)
// Remediated: Range proof verifies bit width (C-SEC-045)
// Remediated: Boolean constraint enforces x*(1-x)=0 on private bit (C-SEC-045)

#include <cstdint>
#include <cstdio>

typedef struct {
    uint64_t v[4];
} FrElement;

extern FrElement Fr_one;
extern FrElement Fr_zero;
extern void Fr_sub(FrElement* res, const FrElement* a, const FrElement* b);
extern void check_range(uint64_t val, int bits);

struct ConstraintSystem {
    void (*enforce_constraint)(const FrElement* a, const FrElement* b, const FrElement* c);
};

void generate_witness_safe(FrElement* signal, ConstraintSystem* cs) {
    FrElement secret_flag_bit = signal[1];

    // Safe: Enforce R1CS boolean constraint x * (1 - x) === 0
    FrElement one_sub_secret_flag_bit;
    Fr_sub(&one_sub_secret_flag_bit, &Fr_one, &secret_flag_bit);
    cs->enforce_constraint(&secret_flag_bit, &one_sub_secret_flag_bit, &Fr_zero);

    uint64_t raw_val = signal[2].v[0];
    
    // Safe: Explicit range check / bit decomposition verification
    check_range(raw_val, 64);
    signal[3].v[0] = (raw_val >> 4) & 1;

    signal[4] = secret_flag_bit;
}
