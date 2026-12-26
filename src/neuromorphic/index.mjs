// Public Neuromorphic Synaptic & Memristor Safety Module Exports
// Specifications: Leaky Integrate-and-Fire (LIF / ALIF) & Analog Memristive Crossbar Arrays
// Rules: C-SEC-064 & C-SEC-065
// Pure Node.js ESM - Zero third-party runtime dependencies

export {
  NeuromorphicModelType,
  SpikeFindingType,
  MemristorFindingType,
  NEUROMORPHIC_CONSTANTS,
} from './neuromorphic_types.mjs';

export { SpikePotentialAuditor } from './spike_potential_auditor.mjs';
export { MemristorDriftAuditor } from './memristor_drift_auditor.mjs';
export {
  NeuromorphicSafetyEngine,
  runNeuromorphicSafetyAudit,
} from './neuromorphic_engine.mjs';
