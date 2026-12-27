import React, { useState } from 'react';
import { buildVoiceTranscribePayload } from '../lib/voicePayload.js';
import type { RemoteTransport } from '../lib/transport.js';

async function transcribeClip(
  transport: RemoteTransport,
  bytes: Uint8Array,
  onResult: (transcript: string, notice: string) => void,
): Promise<void> {
  const res = await transport.request<{ transcript?: string }>('POST', '/api/v1/voice/transcribe', {
    body: buildVoiceTranscribePayload(bytes, { filename: 'clip.webm', locale: 'zh-CN' }),
  });
  if (res.status === 200 && res.body?.transcript) {
    onResult(res.body.transcript, '本机离线 STT 转写完成，请确认发送');
  } else {
    onResult('', `离线 STT 不可用 (${res.status})，请使用输入法语音`);
  }
}

export function VoiceBar({
  transport,
  projectId,
  onDispatched,
}: {
  transport: RemoteTransport | null;
  projectId: string;
  onDispatched: (notice: string) => void;
}) {
  const [text, setText] = useState('');
  const [busy, setBusy] = useState(false);
  const [recording, setRecording] = useState(false);
  const [recorder, setRecorder] = useState<MediaRecorder | null>(null);

  const sendText = async () => {
    const prompt = text.trim();
    if (!prompt || !transport || busy) return;
    setBusy(true);
    try {
      const res = await transport.request('POST', '/api/v1/voice/intake', {
        body: {
          project_id: projectId, raw_transcript: prompt, source: 'keyboard_dictation', locale: 'zh-CN',
          submit_as_help_request: true, dispatch_turn: true, mode: 'ask',
        },
      });
      if (res.status >= 200 && res.status < 300) {
        setText('');
        onDispatched('已加密下发指令');
      } else {
        onDispatched(`下发失败 (${res.status})`);
      }
    } catch (err) {
      onDispatched(err instanceof Error ? err.message : '发送失败');
    } finally {
      setBusy(false);
    }
  };

  const toggleAudioCapture = async () => {
    if (!transport) return;
    if (recording && recorder) {
      recorder.stop();
      setRecording(false);
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      const chunks: BlobPart[] = [];
      const mr = new MediaRecorder(stream);
      mr.ondataavailable = (e) => {
        if (e.data.size > 0) chunks.push(e.data);
      };
      mr.onstop = async () => {
        stream.getTracks().forEach((t) => t.stop());
        const blob = new Blob(chunks, { type: mr.mimeType || 'audio/webm' });
        const bytes = new Uint8Array(await blob.arrayBuffer());
        setBusy(true);
        try {
          await transcribeClip(transport, bytes, (transcript, notice) => {
            if (transcript) setText(transcript);
            onDispatched(notice);
          });
        } finally {
          setBusy(false);
        }
      };
      mr.start();
      setRecorder(mr);
      setRecording(true);
    } catch {
      onDispatched('麦克风不可用，请直接使用输入法语音键盘');
    }
  };

  return (
    <div className="voice-dock">
      <div className="voice-dock-inner">
        <button className="btn" disabled={!transport || busy} onClick={() => void toggleAudioCapture()}>
          {recording ? '停止' : '录音'}
        </button>
        <input
          className="input"
          placeholder="输入法语音口述或输入指令…"
          value={text}
          disabled={!transport || busy}
          onChange={(e) => setText(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') void sendText();
          }}
        />
        <button className="btn btn-primary" disabled={!transport || busy || !text.trim()} onClick={() => void sendText()}>
          派活
        </button>
      </div>
    </div>
  );
}
