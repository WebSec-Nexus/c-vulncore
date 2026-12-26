// Test Fixture: Safe against C-SEC-064 (Saturating LIF Integration, Refractory Guard & Reset)
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define SNN_V_THRESH 1000
#define SNN_V_RESET 0
#define SNN_REFRACTORY_TICKS 2
#define SNN_V_MAX INT32_MAX
#define SNN_V_MIN INT32_MIN

struct snn_lif_neuron {
    int32_t v_mem;
    int32_t resting_potential;
    uint32_t refractory_ticks;
    uint32_t spike_count;
};

extern void emit_downstream_spike(uint32_t neuron_id);

static inline int32_t clamp_potential(int64_t val) {
    if (val > SNN_V_MAX) return SNN_V_MAX;
    if (val < SNN_V_MIN) return SNN_V_MIN;
    return (int32_t)val;
}

// 1. Safe LIF neuron step with refractory guard, saturating integration, and threshold reset
bool safe_lif_neuron_step(struct snn_lif_neuron *neuron, uint32_t neuron_id, int32_t weight, int32_t spike_input) {
    if (!neuron) return false;

    // 1. Refractory period check
    if (neuron->refractory_ticks > 0) {
        neuron->refractory_ticks--;
        return false;
    }

    // 2. Saturating accumulation with overflow prevention
    int32_t delta = weight * spike_input;
    int32_t next_potential = 0;
    if (__builtin_add_overflow(neuron->v_mem, delta, &next_potential)) {
        next_potential = (delta > 0) ? SNN_V_MAX : SNN_V_MIN;
    }
    neuron->v_mem = next_potential;

    // 3. Firing check with proper membrane potential reset
    if (neuron->v_mem >= SNN_V_THRESH) {
        neuron->v_mem = SNN_V_RESET; // Hard reset to resting potential
        neuron->refractory_ticks = SNN_REFRACTORY_TICKS;
        neuron->spike_count++;
        emit_downstream_spike(neuron_id);
        return true;
    }

    return false;
}

// 2. Safe synaptic weight quantization with bounds clipping
int8_t safe_synaptic_weight_quantization(float weight_float) {
    float scaled = weight_float * 128.0f;
    if (scaled > 127.0f) scaled = 127.0f;
    if (scaled < -128.0f) scaled = -128.0f;
    return (int8_t)scaled;
}
