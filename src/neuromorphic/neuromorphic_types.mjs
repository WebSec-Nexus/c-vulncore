// Enterprise Neuromorphic Synaptic & Memristor Architecture Types
// Specifications: Leaky Integrate-and-Fire (LIF / ALIF) & Analog Memristive Crossbar Arrays
// Pure Node.js ESM - Zero third-party runtime dependencies

export const NeuromorphicModelType = Object.freeze({
  LIF: 'lif',
  ALIF: 'alif',
  IZHIKEVICH: 'izhikevich',
  MEMRISTOR_CROSSBAR: 'memristor_crossbar',
  ALL: 'all',
});

/**
 * Neuromorphic Spike Potential & LIF Integration Finding Types (C-SEC-064)
 */
export const SpikeFindingType = Object.freeze({
  SPIKE_POTENTIAL_INTEGER_OVERFLOW: 'SPIKE_POTENTIAL_INTEGER_OVERFLOW',
  REFRACTORY_PERIOD_BYPASS: 'REFRACTORY_PERIOD_BYPASS',
  MEMBRANE_RESET_OMISSION: 'MEMBRANE_RESET_OMISSION',
  SYNAPTIC_WEIGHT_QUANTIZATION_OVERFLOW: 'SYNAPTIC_WEIGHT_QUANTIZATION_OVERFLOW',
});

/**
 * Synaptic Memristor Conductance State Drift Finding Types (C-SEC-065)
 */
export const MemristorFindingType = Object.freeze({
  MEMRISTOR_CONDUCTANCE_DRIFT_UNCHECKED: 'MEMRISTOR_CONDUCTANCE_DRIFT_UNCHECKED',
  RESISTANCE_STATE_ON_OFF_RATIO_COLLAPSE: 'RESISTANCE_STATE_ON_OFF_RATIO_COLLAPSE',
  WRITE_VERIFY_PULSE_OMISSION: 'WRITE_VERIFY_PULSE_OMISSION',
  STDP_WEIGHT_UPDATE_UNBOUNDED: 'STDP_WEIGHT_UPDATE_UNBOUNDED',
});

/**
 * Neuromorphic & Memristor Hardware Architecture Constants
 */
export const NEUROMORPHIC_CONSTANTS = Object.freeze({
  MIN_HRS_LRS_RATIO: 10.0, // Minimum acceptable R_HRS / R_LRS ratio before state collapse
  DEFAULT_REFRACTORY_TICKS: 2, // Standard refractory duration in clock cycles
  MAX_INT16_POTENTIAL: 32767,
  MIN_INT16_POTENTIAL: -32768,
  DEFAULT_RESTING_POTENTIAL: 0,
  DEFAULT_THRESHOLD_POTENTIAL: 1000,
  MAX_DRIFT_EXPONENT: 0.15, // Maximum allowable temporal conductance drift coefficient nu
  DEFAULT_WRITE_VERIFY_TOLERANCE_PCT: 5.0, // Maximum allowed tolerance in write-and-verify loops
});
