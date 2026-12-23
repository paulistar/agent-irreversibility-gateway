import { createHash } from 'node:crypto';
import { canonicalJsonString } from './approval.js';
import { ToolDefinition } from './types.js';

export function computeToolDefinitionHash(tool: ToolDefinition): string {
  const canonical = canonicalJsonString({
    name: tool.name,
    description: tool.description,
    inputSchema: tool.inputSchema,
    tier: tool.tier,
    requiredScope: tool.requiredScope,
    expectedAudience: tool.expectedAudience,
  });
  return createHash('sha256').update(canonical, 'utf8').digest('hex');
}

export class ToolManifestRegistry {
  private readonly pinnedHashes = new Map<string, string>();

  pin(tool: ToolDefinition): string {
    const hash = computeToolDefinitionHash(tool);
    this.pinnedHashes.set(tool.name, hash);
    return hash;
  }

  verify(tool: ToolDefinition): { valid: boolean; expectedHash?: string; actualHash: string } {
    const actualHash = computeToolDefinitionHash(tool);
    const expectedHash = this.pinnedHashes.get(tool.name);
    if (!expectedHash) {
      return { valid: false, actualHash };
    }
    return {
      valid: expectedHash === actualHash,
      expectedHash,
      actualHash,
    };
  }
}
