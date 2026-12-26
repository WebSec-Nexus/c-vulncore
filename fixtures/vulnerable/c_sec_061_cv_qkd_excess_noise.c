// Test Fixture: Vulnerable to C-SEC-061 (Photonic Homodyne Quadrature Excess Noise Bound Violation & Uncalibrated SNU)
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

struct cv_qkd_channel {
    double excess_noise;
    double var_x;
    double var_p;
};

extern double calculate_raw_variance(const double *quadratures, size_t count);
extern double evaluate_channel_noise(double raw_var);

// 1. Excess noise parameter estimation without Holevo null-key threshold abort
int vulnerable_cv_qkd_excess_noise_abort(struct cv_qkd_channel *chan, double raw_var) {
    // Vulnerable: computes excess noise without asserting against null-key threshold
    double computed_xi = evaluate_channel_noise(raw_var);
    chan->excess_noise = computed_xi;
    return 0; // Secret key extraction proceeds despite potential eavesdropping
}

// 2. Quadrature variance calculation without shot-noise unit (SNU) normalization
double vulnerable_cv_qkd_snu_calibration(const double *quadratures, size_t count) {
    // Vulnerable: raw variance used directly without dividing by N0 / SNU
    double var_x = calculate_raw_variance(quadratures, count);
    return var_x;
}

// 3. Acceptance of unphysical sub-shot-noise or negative quadrature variance
int vulnerable_cv_qkd_unphysical_variance(struct cv_qkd_channel *chan, const double *quadratures, size_t count) {
    // Vulnerable: variance accepted without verifying V >= 1.0 SNU quantum uncertainty limit
    double var_x = calculate_raw_variance(quadratures, count);
    chan->var_x = var_x;
    return 0;
}
