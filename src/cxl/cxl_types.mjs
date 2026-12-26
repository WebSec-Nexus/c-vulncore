// Enterprise Hardware PCIe CXL Coherent Memory & Link Encryption Types
// Specifications: Compute Express Link (CXL 2.0 / 3.0 / 3.1) & PCI-SIG PCIe 6.0 IDE
// Pure Node.js ESM - Zero third-party runtime dependencies

export const CxlProtocolType = Object.freeze({
  CXL_IO: 'cxl.io',
  CXL_CACHE: 'cxl.cache',
  CXL_MEM: 'cxl.mem',
  PCIE_IDE: 'pcie.ide',
  ALL: 'all',
});

export const CxlBiasMode = Object.freeze({
  HOST_BIAS: 'HOST_BIAS',
  DEVICE_BIAS: 'DEVICE_BIAS',
});

export const CxlCacheState = Object.freeze({
  INVALID: 'INVALID',
  SHARED: 'SHARED',
  EXCLUSIVE: 'EXCLUSIVE',
  MODIFIED: 'MODIFIED',
  DIRTY_EVICTION: 'DIRTY_EVICTION',
});

/**
 * CXL Coherent Memory & Cache Pollution Finding Types (C-SEC-058)
 */
export const CxlCacheFindingType = Object.freeze({
  CACHE_INVALIDATION_OMISSION: 'CACHE_INVALIDATION_OMISSION',
  STALE_DIRECTORY_STATE_LEAK: 'STALE_DIRECTORY_STATE_LEAK',
  COHERENT_BIAS_FLIP_RACE: 'COHERENT_BIAS_FLIP_RACE',
  CACHE_POLLUTION_SPECULATIVE_FILL: 'CACHE_POLLUTION_SPECULATIVE_FILL',
});

/**
 * PCIe IDE Link Encryption & Key Renegotiation Finding Types (C-SEC-059)
 */
export const PcieIdeFindingType = Object.freeze({
  KEY_RENEGOTIATION_RACE: 'KEY_RENEGOTIATION_RACE',
  UNENCRYPTED_SIDEBAND_TRANSACTION: 'UNENCRYPTED_SIDEBAND_TRANSACTION',
  IDE_STREAM_ID_DESYNC: 'IDE_STREAM_ID_DESYNC',
  MAC_VERIFICATION_BYPASS: 'MAC_VERIFICATION_BYPASS',
});

/**
 * CXL and PCIe IDE Hardware Architecture Constants
 */
export const CXL_HARDWARE_CONSTANTS = Object.freeze({
  CACHE_LINE_BYTES: 64,
  DEFAULT_MAC_BITS: 96,
  AES_GCM_KEY_BYTES: 32, // 256-bit AES-GCM
  MAX_KEY_EPOCH_BLOCKS: 0x10000000, // 2^28 blocks rollover limit
  DIRECTORY_SNOOP_TIMEOUT_US: 100,
});
