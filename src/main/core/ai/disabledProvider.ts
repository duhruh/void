import {
  AiSecurityError,
  type AiCapability,
  type AiProvider,
  type AiRequestContext,
} from './types';

export const DISABLED_PROVIDER_ID = 'disabled';

/**
 * Zero-network, zero-compute default AI provider.
 * Ensures Void works deterministically out of the box with no AI calls or downloads.
 */
export class DisabledProvider implements AiProvider {
  readonly id = DISABLED_PROVIDER_ID;
  readonly kind = 'disabled' as const;
  readonly locality = 'none' as const;
  readonly capabilities: AiCapability[] = [];

  async isAvailable(): Promise<boolean> {
    return false;
  }

  async embed(_texts: string[], _ctx: AiRequestContext): Promise<number[][]> {
    throw new AiSecurityError('PROVIDER_UNAVAILABLE', 'AI is disabled.');
  }

  async completeStructured<T>(
    _systemPrompt: string,
    _userPayload: string,
    _schemaId: string,
    _ctx: AiRequestContext
  ): Promise<T> {
    throw new AiSecurityError('PROVIDER_UNAVAILABLE', 'AI is disabled.');
  }

  async *streamText(
    _systemPrompt: string,
    _userPayload: string,
    _ctx: AiRequestContext
  ): AsyncIterable<string> {
    throw new AiSecurityError('PROVIDER_UNAVAILABLE', 'AI is disabled.');
  }
}
