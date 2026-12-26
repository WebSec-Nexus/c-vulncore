// Enterprise Silicon Die-to-Die UCIe Chiplet Interconnect Types
// Specifications: Universal Chiplet Interconnect Express (UCIe 1.0 / 1.1 / 2.0) & DMTF SPDM 1.2 / 1.3
// Pure Node.js ESM - Zero third-party runtime dependencies

export const UcieProtocolType = Object.freeze({
  RAW: 'raw',
  STREAMING: 'streaming',
  PCIE: 'pcie',
  CXL: 'cxl',
  ALL: 'all',
});

export const UcieFlitFormat = Object.freeze({
  FLIT_68B: 'FLIT_68B',
  FLIT_256B: 'FLIT_256B',
  RAW_FLIT: 'RAW_FLIT',
});

export const UcieDieRole = Object.freeze({
  BASE_DIE: 'BASE_DIE',
  COMPUTE_DIE: 'COMPUTE_DIE',
  IO_DIE: 'IO_DIE',
  ACCELERATOR_DIE: 'ACCELERATOR_DIE',
});

/**
 * UCIe Chiplet Link Encryption Finding Types (C-SEC-062)
 */
export const UcieLinkFindingType = Object.freeze({
  UNENCRYPTED_APERTURE_TRANSMIT: 'UNENCRYPTED_APERTURE_TRANSMIT',
  KEY_EPOCH_ROLLOVER_EXHAUSTION: 'KEY_EPOCH_ROLLOVER_EXHAUSTION',
  REPLAY_COUNTER_CHECK_OMISSION: 'REPLAY_COUNTER_CHECK_OMISSION',
  FLIT_MAC_VERIFICATION_BYPASS: 'FLIT_MAC_VERIFICATION_BYPASS',
});

/**
 * Multi-Die DICE/SPDM Attestation & Debug Port Finding Types (C-SEC-063)
 */
export const DieAttestationFindingType = Object.freeze({
  SPDM_ATTESTATION_CHAIN_BYPASS: 'SPDM_ATTESTATION_CHAIN_BYPASS',
  DMA_APERTURE_ISOLATION_OMISSION: 'DMA_APERTURE_ISOLATION_OMISSION',
  DEBUG_PORT_UNLOCK_EXPOSURE: 'DEBUG_PORT_UNLOCK_EXPOSURE',
  DIE_IDENTITY_MISMATCH: 'DIE_IDENTITY_MISMATCH',
});

/**
 * UCIe Chiplet Hardware Architecture Constants
 */
export const UCIE_HARDWARE_CONSTANTS = Object.freeze({
  FLIT_68B_BYTES: 68,
  FLIT_256B_BYTES: 256,
  AES_GCM_KEY_BYTES: 32, // 256-bit AES-GCM
  GCM_TAG_BYTES: 16,
  MAX_FLIT_SEQ_BEFORE_ROLLOVER: 0xffffff00, // Rollover guard threshold before 32-bit exhaustion
  MAX_CHIPLET_DIES: 16,
  DEFAULT_APERTURE_ALIGNMENT: 4096, // 4KB page alignment for cross-chiplet windows
});
