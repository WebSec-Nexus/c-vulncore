// Public Silicon Die-to-Die UCIe Chiplet Interconnect Subsystem Exports
// Specifications: Universal Chiplet Interconnect Express (UCIe 1.0 / 1.1 / 2.0) & DMTF SPDM 1.2 / 1.3
// Pure Node.js ESM - Zero third-party runtime dependencies

export {
  UcieProtocolType,
  UcieFlitFormat,
  UcieDieRole,
  UcieLinkFindingType,
  DieAttestationFindingType,
  UCIE_HARDWARE_CONSTANTS,
} from './ucie_types.mjs';

export {
  UcieLinkEncryptionAuditor,
} from './ucie_link_encryption_auditor.mjs';

export {
  DieAttestationAuditor,
} from './die_attestation_auditor.mjs';

export {
  UcieSafetyEngine,
  runUcieSafetyAudit,
} from './ucie_engine.mjs';
