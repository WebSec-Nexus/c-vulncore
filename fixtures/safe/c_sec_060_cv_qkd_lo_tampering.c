// Test Fixture: Safe against C-SEC-060 (CV-QKD Local Oscillator Intensity Limits, Saturation Guard & Phase Calibration)
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define CV_QKD_LO_MIN_POWER 0.95
#define CV_QKD_LO_MAX_POWER 1.05
#define CV_QKD_HOMODYNE_V_SAT 1.8
#define CV_QKD_ADC_SAT_CODE 65530U

#define LO_MIN_POWER CV_QKD_LO_MIN_POWER
#define LO_MAX_POWER CV_QKD_LO_MAX_POWER
#define HOMODYNE_SATURATION_VOLTAGE CV_QKD_HOMODYNE_V_SAT

struct cv_qkd_dev {
    double lo_power;
    double photodiode_voltage;
    uint32_t adc_code;
    double pilot_phase;
};

extern double read_lo(struct cv_qkd_dev *dev);
extern int bhd_read(struct cv_qkd_dev *dev);
extern void compensate_phase(int sample, double phase);
static inline void cv_qkd_compensate_phase_noise(int sample, double phase) { compensate_phase(sample, phase); }
extern void process_quadrature(int sample);

// 1. Safe LO intensity measurement with +/- 5% fluctuation limits assertion
int safe_cv_qkd_lo_intensity(struct cv_qkd_dev *dev) {
    if (!dev) return -1;
    double lo_power = read_lo(dev);
    // Safe: assert LO intensity within expected physical bounds
    if (lo_power < CV_QKD_LO_MIN_POWER || lo_power > CV_QKD_LO_MAX_POWER) {
        return -1; // Abort: active LO attenuation/tampering detected
    }
    dev->lo_power = lo_power;
    return 0;
}

// 2. Safe balanced homodyne readout with photodiode saturation guard
int safe_cv_qkd_homodyne_saturation(struct cv_qkd_dev *dev) {
    if (!dev) return -1;
    int sample = bhd_read(dev);
    // Safe: verify photodiode is not saturated or clipped
    if (dev->photodiode_voltage >= CV_QKD_HOMODYNE_V_SAT || dev->adc_code >= CV_QKD_ADC_SAT_CODE) {
        return -2; // Abort: detector blinding or optical overdrive detected
    }
    process_quadrature(sample);
    return sample;
}

// 3. Safe coherent state tracking with active pilot pulse phase noise calibration
int safe_cv_qkd_phase_drift(struct cv_qkd_dev *dev, double pilot_phase) {
    if (!dev) return -1;
    int sample = bhd_read(dev);
    if (dev->photodiode_voltage >= CV_QKD_HOMODYNE_V_SAT) return -2;
    // Safe: apply real-time pilot phase calibration and carrier recovery
    compensate_phase(sample, pilot_phase);
    dev->pilot_phase = pilot_phase;
    return 0;
}
