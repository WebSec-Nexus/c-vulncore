// Test Fixture: Vulnerable to C-SEC-060 (CV-QKD Local Oscillator Intensity Tampering, Homodyne Saturation & Phase Drift)
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

struct cv_qkd_dev {
    double lo_power;
    double photodiode_voltage;
    uint32_t adc_code;
    double pilot_phase;
};

extern double read_lo(struct cv_qkd_dev *dev);
extern int bhd_read(struct cv_qkd_dev *dev);
extern void process_quadrature(int sample);

// 1. Local Oscillator (LO) intensity measurement without fluctuation bounds validation
int vulnerable_cv_qkd_lo_intensity(struct cv_qkd_dev *dev) {
    // Vulnerable: measures LO optical power without asserting +/- 5% fluctuation bounds
    double lo_power = read_lo(dev);
    dev->lo_power = lo_power;
    return (lo_power > 0.0) ? 0 : -1;
}

// 2. Balanced homodyne photodiode readout without saturation / clipping check
int vulnerable_cv_qkd_homodyne_saturation(struct cv_qkd_dev *dev) {
    // Vulnerable: acquires homodyne sample without asserting photodiode linear regime / V_sat
    int sample = bhd_read(dev);
    process_quadrature(sample);
    return sample;
}

// 3. Pilot-aided continuous-variable coherent state tracking without phase compensation
int vulnerable_cv_qkd_phase_drift(struct cv_qkd_dev *dev, double pilot_phase) {
    // Vulnerable: processes raw quadrature states across drift window without phase noise calibration
    double phase_drift = pilot_phase * 0.1;
    dev->pilot_phase = phase_drift;
    return 0;
}
