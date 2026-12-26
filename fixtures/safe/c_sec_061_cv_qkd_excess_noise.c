// Test Fixture: Safe against C-SEC-061 (Excess Noise Null-Key Abort, SNU Calibration & Heisenberg Bound)
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define CV_QKD_MAX_EXCESS_NOISE_SNU 0.05
#define CV_QKD_MIN_VARIANCE_SNU 1.0
#define CV_QKD_MAX_EXCESS_NOISE CV_QKD_MAX_EXCESS_NOISE_SNU
#define MAX_EXCESS_NOISE CV_QKD_MAX_EXCESS_NOISE_SNU

struct cv_qkd_channel {
    double excess_noise;
    double var_x;
    double var_p;
};

extern double calculate_raw_variance(const double *quadratures, size_t count);
extern double evaluate_channel_noise(double raw_var);
static inline int cv_qkd_calibrate_shot_noise(void *detector) { return (detector != (void *)0) ? 0 : -1; }

// 1. Safe excess noise parameter estimation with Holevo null-key threshold abort
int safe_cv_qkd_excess_noise_abort(struct cv_qkd_channel *chan, double raw_var) {
    if (!chan) return -1;
    double computed_xi = evaluate_channel_noise(raw_var);
    // Safe: abort key generation immediately if excess noise exceeds null-key threshold
    if (computed_xi > CV_QKD_MAX_EXCESS_NOISE_SNU || computed_xi < 0.0) {
        return -2; // Abort: Eve information exceeds mutual information limit
    }
    chan->excess_noise = computed_xi;
    return 0;
}

// 2. Safe quadrature variance calculation with calibrated shot-noise unit (SNU) normalization
double safe_cv_qkd_snu_calibration(const double *quadratures, size_t count, double n0_shot_noise) {
    if (!quadratures || n0_shot_noise <= 0.0) return -1.0;
    // Safe: normalize raw quadrature variance to calibrated shot-noise unit (N0 / SNU)
    double var_x = calculate_raw_variance(quadratures, count) / n0_shot_noise;
    if (var_x < CV_QKD_MIN_VARIANCE_SNU) {
        return 1.0;
    }
    return var_x;
}

// 3. Safe variance acceptance with Heisenberg vacuum uncertainty assertion (V >= 1.0 SNU)
int safe_cv_qkd_unphysical_variance(struct cv_qkd_channel *chan, const double *quadratures, size_t count, double n0_snu) {
    if (!chan || !quadratures || n0_snu <= 0.0) return -1;
    double var_x = calculate_raw_variance(quadratures, count) / n0_snu;
    // Safe: enforce physical quantum boundary V >= 1.0 SNU
    if (var_x < CV_QKD_MIN_VARIANCE_SNU) {
        return -1; // Abort: unphysical or sub-shot-noise state detected
    }
    chan->var_x = var_x;
    return 0;
}
