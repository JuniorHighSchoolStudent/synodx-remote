import { toBase64 } from '@synodx/protocol';

export type VoiceTranscribePayload = {
  audio_b64: string;
  filename: string;
  locale: string;
};

export function buildVoiceTranscribePayload(
  bytes: Uint8Array,
  options?: { filename?: string; locale?: string },
): VoiceTranscribePayload {
  return {
    audio_b64: toBase64(bytes),
    filename: options?.filename ?? 'clip.webm',
    locale: options?.locale ?? 'zh-CN',
  };
}
