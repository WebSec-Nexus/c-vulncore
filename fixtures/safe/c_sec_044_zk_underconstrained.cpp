// Test Fixture: Safe Zero-Knowledge Circuit Prover (Circom / R1CS)
// Remediated: Divisor checked for non-zero with inverse constraint (C-SEC-044)
// Remediated: Output polynomial gate constrained in R1CS (C-SEC-044)

#include <cstdint>
#include <cstdio>
#include <cassert>

typedef struct {
    uint64_t v[4];
} FrElement;

extern FrElement Fr_one;
extern FrElement Fr_zero;
extern bool Fr_isZero(const FrElement* a);
extern void Fr_inv(FrElement* res, const FrElement* a);
extern void Fr_div(FrElement* res, const FrElement* a, const FrElement* b);
extern void Fr_mul(FrElement* res, const FrElement* a, const FrElement* b);

struct ConstraintSystem {
    void (*enforce_constraint)(const FrElement* a, const FrElement* b, const FrElement* c);
};

void calcWitness_safe(FrElement* signal, ConstraintSystem* cs) {
    FrElement a = signal[1];
    FrElement divisor_b = signal[2];
    FrElement quotient;

    // Safe: Assert non-zero divisor and enforce inverse in R1CS
    assert(!Fr_isZero(&divisor_b));
    FrElement divisor_b_inv;
    Fr_inv(&divisor_b_inv, &divisor_b);
    cs->enforce_constraint(&divisor_b, &divisor_b_inv, &Fr_one);

    Fr_div(&quotient, &a, &divisor_b);
    signal[3] = quotient;

    // Safe: Constrain polynomial product in R1CS
    FrElement out_gate;
    Fr_mul(&out_gate, &a, &signal[3]);
    signal[4] = out_gate;
    cs->enforce_constraint(&a, &signal[3], &out_gate);
}
