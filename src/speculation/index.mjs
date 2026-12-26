// Microarchitectural Speculation & Side-Channel Static Linting Subsystem
// Zero external runtime dependencies - pure Node.js ESM

export {
  SpectreV1Auditor,
  SPECULATION_BARRIERS,
} from './spectre_v1_auditor.mjs';

export {
  CacheTimingAuditor,
} from './cache_timing_auditor.mjs';

export {
  SpeculationEngine,
  SpeculationFindingType,
  runSpeculationAudit,
} from './speculation_engine.mjs';
