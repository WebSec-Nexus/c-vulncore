// Test Fixture: Vulnerable to C-SEC-064 (Neuromorphic Spike Potential Overflow & Refractory Period Bypass)
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define SNN_V_THRESH 1000

struct snn_lif_neuron {
    int32_t v_mem;
    int32_t resting_potential;
    uint32_t spike_count;
};

extern void emit_downstream_spike(uint32_t neuron_id);

// 1. Membrane potential integration without saturation bounds check or refractory guard
int vulnerable_lif_potential_integration(struct snn_lif_neuron *neuron, int32_t weight, int32_t spike_input) {
    // Vulnerable: unbounded accumulation wraps around on high-rate spike trains; refractory period ignored
    neuron->v_mem += weight * spike_input;
    return 0;
}

// 2. Spike firing evaluation without membrane potential reset
bool vulnerable_lif_firing_without_reset(struct snn_lif_neuron *neuron, uint32_t neuron_id) {
    // Vulnerable: checks threshold and fires, but omits resetting membrane potential
    if (neuron->v_mem >= SNN_V_THRESH) {
        emit_downstream_spike(neuron_id);
        neuron->spike_count++;
        return true;
    }
    return false;
}

// 3. Synaptic weight quantization without saturation
int8_t vulnerable_synaptic_weight_quantization(float weight_float) {
    // Vulnerable: direct integer cast truncates and overflows float dynamic range
    return (int8_t)(weight_float * 128.0f);
}
