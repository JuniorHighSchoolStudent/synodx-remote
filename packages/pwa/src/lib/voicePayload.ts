import { toBase64 } from '@synodx/protocol';

export type VoiceTranscribePayload = {
  audio_b64: string;
  filename: string;
  locale: string;
  project_id?: string;
};

export type VoiceTranscribeRequest = {
  query?: { project: string };
  body: VoiceTranscribePayload;
};

export function buildVoiceTranscribePayload(
  bytes: Uint8Array,
  options?: { filename?: string; locale?: string; projectId?: string },
): VoiceTranscribePayload {
  const projectId = typeof options?.projectId === 'string' ? options.projectId.trim() : '';
  return {
    audio_b64: toBase64(bytes),
    filename: options?.filename ?? 'clip.webm',
    locale: options?.locale ?? 'zh-CN',
    ...(projectId ? { project_id: projectId } : {}),
  };
}

export function buildVoiceTranscribeRequest(
  bytes: Uint8Array,
  options?: { filename?: string; locale?: string; projectId?: string },
): VoiceTranscribeRequest {
  const projectId = typeof options?.projectId === 'string' ? options.projectId.trim() : '';
  const body = buildVoiceTranscribePayload(bytes, options);
  return projectId
    ? { query: { project: projectId }, body }
    : { body };
}
