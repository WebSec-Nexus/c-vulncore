// Public PCIe CXL Coherent Memory & Link Encryption Subsystem Exports
// Specifications: Compute Express Link (CXL 2.0 / 3.0 / 3.1) & PCI-SIG PCIe 6.0 IDE
// Pure Node.js ESM - Zero third-party runtime dependencies

export {
  CxlProtocolType,
  CxlBiasMode,
  CxlCacheState,
  CxlCacheFindingType,
  PcieIdeFindingType,
  CXL_HARDWARE_CONSTANTS,
} from './cxl_types.mjs';

export {
  CxlCoherentCacheAuditor,
} from './cxl_coherent_cache_auditor.mjs';

export {
  PcieIdeCryptoAuditor,
} from './pcie_ide_crypto_auditor.mjs';

export {
  CxlSafetyEngine,
  runCxlSafetyAudit,
} from './cxl_engine.mjs';
