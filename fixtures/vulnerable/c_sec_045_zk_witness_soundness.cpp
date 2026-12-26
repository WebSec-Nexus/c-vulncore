// Test Fixture: Vulnerable Witness Generation & Soundness Defect (C-SEC-045)
// Vulnerability 1: Bitwise extraction in witness calculation without range check (C-SEC-045)
// Vulnerability 2: Private bit signal without R1CS boolean constraint (C-SEC-045)

#include <cstdint>
#include <cstdio>

typedef struct {
    uint64_t v[4];
} FrElement;

struct ConstraintSystem {
    void (*enforce_constraint)(const FrElement* a, const FrElement* b, const FrElement* c);
};

void generate_witness_vulnerable(FrElement* signal, ConstraintSystem* cs) {
    // Vulnerable: Private boolean signal without R1CS boolean constraint x*(1-x)=0
    FrElement secret_flag_bit = signal[1];

    uint64_t raw_val = signal[2].v[0];
    
    // Vulnerable: Bitwise extraction in witness assignment without RangeProof or num2bits
    signal[3].v[0] = (raw_val >> 4) & 1;

    // Signal used directly in calculation
    signal[4] = secret_flag_bit;
}
