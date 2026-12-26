// Public Enclave Transient Execution & Controlled-Channel Subsystem Exports
// Intel SGX, Open Enclave, and ARM TrustZone Memory Isolation & World Switch Subsystem
// Pure Node.js ESM - Zero third-party runtime dependencies

export {
  EnclaveAepFindingType,
  EnclaveModelType,
  AepControlledChannelAuditor,
} from './aep_controlled_channel_auditor.mjs';

export {
  TrustzoneFindingType,
  TrustzoneTransitionAuditor,
} from './trustzone_transition_auditor.mjs';

export {
  EnclaveSafetyEngine,
  runEnclaveSafetyAudit,
} from './enclave_engine.mjs';
