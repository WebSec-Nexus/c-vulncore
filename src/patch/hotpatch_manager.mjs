// Enterprise Hotpatch Manager & In-Memory Binary Rewriting Engine
// Pure Node.js ESM - Zero third-party runtime dependencies

import crypto from 'node:crypto';
import { PatchType, PatchTargetArch } from './patch_synthesizer.mjs';

export const PatchStatus = Object.freeze({
  SYNTHESIZED: 'SYNTHESIZED',
  STAGED: 'STAGED',
  APPLIED: 'APPLIED',
  REVERTED: 'REVERTED',
  FAILED: 'FAILED',
});

export class HotpatchManager {
  constructor(options = {}) {
    this.options = options;
    this.patches = new Map();
    this.journal = new Map(); // patchId -> { originalHookBytes, originalCaveBytes, appliedChecksum }
  }

  /**
   * Register a synthesized hotpatch into the manager.
   */
  registerPatch(patch) {
    if (!patch || !patch.id) {
      throw new Error('Invalid patch object: missing unique id');
    }
    patch.status = PatchStatus.SYNTHESIZED;
    patch.registeredAt = new Date().toISOString();
    this.patches.set(patch.id, patch);
    return patch;
  }

  /**
   * Get all registered patches.
   */
  getPatches() {
    return Array.from(this.patches.values());
  }

  /**
   * Get a specific patch by ID.
   */
  getPatch(patchId) {
    return this.patches.get(patchId) || null;
  }

  /**
   * Check for spatial collision and overlap between registered patches.
   */
  detectCollisions() {
    const list = this.getPatches();
    const collisions = [];

    for (let i = 0; i < list.length; i++) {
      for (let j = i + 1; j < list.length; j++) {
        const p1 = list[i];
        const p2 = list[j];

        const p1Start = p1.hookOffset;
        const p1End = p1.hookOffset + (p1.hookSize || p1.hookBytes?.length || 0);
        const p2Start = p2.hookOffset;
        const p2End = p2.hookOffset + (p2.hookSize || p2.hookBytes?.length || 0);

        // Check if [p1Start, p1End) overlaps with [p2Start, p2End)
        if (Math.max(p1Start, p2Start) < Math.min(p1End, p2End)) {
          collisions.push({
            patchA: p1.id,
            patchB: p2.id,
            overlapRange: [Math.max(p1Start, p2Start), Math.min(p1End, p2End)],
          });
        }
      }
    }

    return collisions;
  }

  /**
   * Apply a specific patch to an in-memory binary buffer transactionally.
   */
  applyPatch(patchId, targetBuffer) {
    const patch = this.patches.get(patchId);
    if (!patch) {
      throw new Error(`Cannot apply non-existent patch: ${patchId}`);
    }
    if (!Buffer.isBuffer(targetBuffer)) {
      throw new Error('Target buffer must be a valid Node.js Buffer');
    }

    const hookOffset = patch.hookOffset;
    const hookBytes = patch.hookBytes;
    const hookSize = patch.hookSize || hookBytes.length;

    // 1. Boundary & Safety Checks
    if (hookOffset < 0 || hookOffset + hookSize > targetBuffer.length) {
      patch.status = PatchStatus.FAILED;
      patch.error = `Hook offset 0x${hookOffset.toString(16)} (size ${hookSize}) exceeds binary buffer size (${targetBuffer.length})`;
      throw new Error(patch.error);
    }

    // 2. Backup original bytes for instant atomic rollback
    const originalHookBytes = Buffer.alloc(hookSize);
    targetBuffer.copy(originalHookBytes, 0, hookOffset, hookOffset + hookSize);

    let originalCaveBytes = null;
    const caveOffset = patch.caveOffset;
    const trampolineBytes = patch.trampolineBytes;
    if (caveOffset && trampolineBytes && caveOffset + trampolineBytes.length <= targetBuffer.length) {
      originalCaveBytes = Buffer.alloc(trampolineBytes.length);
      targetBuffer.copy(originalCaveBytes, 0, caveOffset, caveOffset + trampolineBytes.length);
    }

    const checksumBefore = crypto.createHash('sha256').update(targetBuffer).digest('hex');

    // 3. Write Trampoline into Cave (if present and within buffer)
    if (caveOffset && trampolineBytes && caveOffset + trampolineBytes.length <= targetBuffer.length) {
      trampolineBytes.copy(targetBuffer, caveOffset);
    }

    // 4. Write Hook at Original Offset
    hookBytes.copy(targetBuffer, hookOffset);

    const checksumAfter = crypto.createHash('sha256').update(targetBuffer).digest('hex');

    // 5. Store in journal and transition state
    this.journal.set(patchId, {
      originalHookBytes,
      originalCaveBytes,
      checksumBefore,
      checksumAfter,
      appliedAt: new Date().toISOString(),
    });

    patch.status = PatchStatus.APPLIED;
    patch.appliedChecksum = checksumAfter;
    return {
      patchId,
      status: PatchStatus.APPLIED,
      checksumBefore,
      checksumAfter,
    };
  }

  /**
   * Revert a previously applied patch atomically.
   */
  revertPatch(patchId, targetBuffer) {
    const patch = this.patches.get(patchId);
    if (!patch) {
      throw new Error(`Cannot revert non-existent patch: ${patchId}`);
    }
    const journalEntry = this.journal.get(patchId);
    if (!journalEntry) {
      throw new Error(`Cannot revert patch ${patchId}: no rollback journal recorded`);
    }

    const hookOffset = patch.hookOffset;
    const originalHookBytes = journalEntry.originalHookBytes;
    originalHookBytes.copy(targetBuffer, hookOffset);

    if (journalEntry.originalCaveBytes && patch.caveOffset) {
      journalEntry.originalCaveBytes.copy(targetBuffer, patch.caveOffset);
    }

    const checksumReverted = crypto.createHash('sha256').update(targetBuffer).digest('hex');

    patch.status = PatchStatus.REVERTED;
    patch.revertedChecksum = checksumReverted;
    this.journal.delete(patchId);

    return {
      patchId,
      status: PatchStatus.REVERTED,
      restoredChecksum: checksumReverted,
      matchesOriginal: checksumReverted === journalEntry.checksumBefore,
    };
  }

  /**
   * Apply all registered patches sequentially with collision verification.
   */
  applyAll(targetBuffer) {
    const collisions = this.detectCollisions();
    if (collisions.length > 0) {
      throw new Error(
        `Cannot apply patches due to ${collisions.length} spatial collisions: ${JSON.stringify(collisions)}`
      );
    }

    const results = [];
    for (const patch of this.patches.values()) {
      results.push(this.applyPatch(patch.id, targetBuffer));
    }
    return results;
  }

  /**
   * Revert all applied patches in reverse order.
   */
  revertAll(targetBuffer) {
    const appliedIds = Array.from(this.journal.keys()).reverse();
    const results = [];
    for (const id of appliedIds) {
      results.push(this.revertPatch(id, targetBuffer));
    }
    return results;
  }

  /**
   * Export all hotpatch records as a structured manifest.
   */
  generateManifest() {
    return {
      schemaVersion: '2.5.0',
      generatedAt: new Date().toISOString(),
      patchCount: this.patches.size,
      patches: Array.from(this.patches.values()).map((p) => ({
        id: p.id,
        type: p.type,
        arch: p.arch,
        status: p.status,
        hookOffset: `0x${p.hookOffset.toString(16)}`,
        hookSize: p.hookSize,
        caveOffset: p.caveOffset ? `0x${p.caveOffset.toString(16)}` : null,
        returnOffset: p.returnOffset ? `0x${p.returnOffset.toString(16)}` : null,
        hash: p.hash,
        hasFallback: Boolean(p.hasFallback),
      })),
    };
  }

  /**
   * Generate compilable C stub for runtime userspace / kernel hotpatch injection.
   */
  generateCStub(patchId) {
    const patch = this.patches.get(patchId);
    if (!patch) throw new Error(`Patch ${patchId} not found`);

    const hookHex = Array.from(patch.hookBytes || [])
      .map((b) => `0x${b.toString(16).padStart(2, '0')}`)
      .join(', ');
    const origHex = Array.from(patch.displacedBytes || [])
      .map((b) => `0x${b.toString(16).padStart(2, '0')}`)
      .join(', ');

    return `/* Automated Hotpatch Stub Generated by c-vulncore v2.5.0 */
/* Patch ID: ${patch.id} | Arch: ${patch.arch} | Type: ${patch.type} */

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static const uintptr_t HOOK_TARGET_ADDR = 0x${patch.hookOffset.toString(16)}UL;
static const size_t HOOK_SIZE = ${patch.hookSize || (patch.hookBytes ? patch.hookBytes.length : 5)};

static const uint8_t ORIGINAL_INSTRUCTIONS[] = { ${origHex} };
static const uint8_t HOTPATCH_HOOK_BYTES[] = { ${hookHex} };

int apply_c_vulncore_hotpatch_${patch.id.replace(/[^a-zA-Z0-9_]/g, '_')}(void) {
    long page_size = sysconf(_SC_PAGESIZE);
    void *page_start = (void *)(HOOK_TARGET_ADDR & ~(page_size - 1));

    /* 1. Make page writable */
    if (mprotect(page_start, page_size, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        perror("mprotect W+X failed");
        return -1;
    }

    /* 2. Atomic write hook */
    memcpy((void *)HOOK_TARGET_ADDR, HOTPATCH_HOOK_BYTES, HOOK_SIZE);

    /* 3. Restore page protection (R+X) */
    mprotect(page_start, page_size, PROT_READ | PROT_EXEC);
    return 0;
}
`;
  }

  /**
   * Generate unified hex diff representation for inspection.
   */
  generateHexDiff() {
    const lines = [];
    lines.push('--- a/binary.bin (Original Executable)');
    lines.push('+++ b/binary.bin (Hotpatched Executable)');

    for (const patch of this.patches.values()) {
      const offsetHex = `0x${patch.hookOffset.toString(16).padStart(8, '0')}`;
      lines.push(`@@ -${offsetHex},${patch.hookSize} +${offsetHex},${patch.hookSize} @@`);
      if (patch.displacedBytes) {
        const origHex = Array.from(patch.displacedBytes).map((b) => b.toString(16).padStart(2, '0')).join(' ');
        lines.push(`- ${offsetHex}: ${origHex}`);
      }
      if (patch.hookBytes) {
        const newHex = Array.from(patch.hookBytes).map((b) => b.toString(16).padStart(2, '0')).join(' ');
        lines.push(`+ ${offsetHex}: ${newHex}`);
      }
    }

    return lines.join('\n');
  }
}
