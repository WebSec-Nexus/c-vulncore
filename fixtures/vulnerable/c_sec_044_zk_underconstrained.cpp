// Test Fixture: Vulnerable Zero-Knowledge Circuit Prover (Circom / R1CS)
// Vulnerability 1: Fr_div on divisor_b without non-zero check (C-SEC-044)
// Vulnerability 2: Intermediate polynomial product signal[out_gate] assigned without R1CS constraint (C-SEC-044)

#include <cstdint>
#include <cstdio>

typedef struct {
    uint64_t v[4];
} FrElement;

extern void Fr_div(FrElement* res, const FrElement* a, const FrElement* b);
extern void Fr_mul(FrElement* res, const FrElement* a, const FrElement* b);
extern void Fr_sub(FrElement* res, const FrElement* a, const FrElement* b);
extern void Fr_add(FrElement* res, const FrElement* a, const FrElement* b);

struct ConstraintSystem {
    void (*enforce_constraint)(const FrElement* a, const FrElement* b, const FrElement* c);
};

void calcWitness_vulnerable(FrElement* signal, ConstraintSystem* cs) {
    FrElement a = signal[1];
    FrElement divisor_b = signal[2];
    FrElement quotient;

    // Vulnerable: Under-constrained division without checking if divisor_b is zero
    Fr_div(&quotient, &a, &divisor_b);
    signal[3] = quotient;

    // Vulnerable: Output polynomial gate calculated by assignment but never constrained in R1CS
    FrElement out_gate;
    Fr_mul(&out_gate, &a, &signal[3]);
    signal[4] = out_gate;
}
