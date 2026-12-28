import React, { useEffect, useRef, useState } from 'react';
import { buildVoiceTranscribePayload } from '../lib/voicePayload.js';
import type { RemoteTransport } from '../lib/transport.js';
import {
  createSpeechRecognitionController,
  isBrowserSpeechSupported,
  type SpeechRecognitionController,
} from '../lib/speechRecognition.js';
import {
  createVoiceRecorderController,
  type MediaRecorderLike,
  type VoiceRecorderController,
} from '../lib/voiceRecorder.js';

type VoiceSource = 'keyboard_dictation' | 'browser_speech_recognition' | 'local_stt';

async function transcribeClip(
  transport: RemoteTransport,
  bytes: Uint8Array,
): Promise<{ transcript: string; notice: string }> {
  const res = await transport.request<{ transcript?: string }>('POST', '/api/v1/voice/transcribe', {
    body: buildVoiceTranscribePayload(bytes, { filename: 'clip.webm', locale: 'zh-CN' }),
  });
  if (res.status === 200 && res.body?.transcript) {
    return { transcript: res.body.transcript, notice: '本机离线 STT 转写完成，请确认发送' };
  }
  return { transcript: '', notice: `离线 STT 不可用 (${res.status})，请使用输入法语音` };
}

interface VoiceControllersArgs {
  effectGen: number;
  generationRef: React.MutableRefObject<number>;
  frozenRef: React.RefObject<boolean>;
  transport: RemoteTransport | null;
  setText: (text: string) => void;
  setSource: (source: VoiceSource) => void;
  setBusy: (busy: boolean) => void;
  noticeRef: React.MutableRefObject<(notice: string) => void>;
  setRecording: (recording: boolean) => void;
  setSpeechListening: (listening: boolean) => void;
}

function createVoiceControllers(args: VoiceControllersArgs): {
  recorder: VoiceRecorderController;
  speech: SpeechRecognitionController;
} {
  const { effectGen, generationRef, frozenRef, transport } = args;
  const isActive = () => generationRef.current === effectGen && !frozenRef.current;
  const handleClipReady = async (bytes: Uint8Array) => {
    if (!isActive() || !transport) return;
    args.setBusy(true);
    try {
      const result = await transcribeClip(transport, bytes);
      if (!isActive()) return;
      if (result.transcript) {
        args.setText(result.transcript);
        args.setSource('local_stt');
      }
      args.noticeRef.current(result.notice);
    } catch (err) {
      if (!isActive()) return;
      args.noticeRef.current(err instanceof Error ? err.message : '离线 STT 转写失败');
    } finally {
      if (generationRef.current === effectGen) args.setBusy(false);
    }
  };
  const recorder = createVoiceRecorderController({
    getUserMedia: () => {
      if (!isActive()) return Promise.reject(new Error('voice_generation_stale'));
      if (typeof navigator === 'undefined' || !navigator.mediaDevices?.getUserMedia) {
        return Promise.reject(new Error('media_devices_unavailable'));
      }
      return navigator.mediaDevices.getUserMedia({ audio: true });
    },
    createRecorder: (stream) => new MediaRecorder(stream as MediaStream) as unknown as MediaRecorderLike,
    onClipReady: (bytes) => handleClipReady(bytes),
    onStateChange: (next) => {
      if (!isActive()) args.setRecording(false);
      else args.setRecording(next);
    },
    onError: (message) => {
      if (isActive()) args.noticeRef.current(message);
    },
  });
  const speech = createSpeechRecognitionController({
    locale: 'zh-CN',
    onTranscript: (transcript) => {
      if (!isActive() || !transcript) return;
      args.setText(transcript);
      args.setSource('browser_speech_recognition');
    },
    onStateChange: (next) => {
      if (!isActive()) args.setSpeechListening(false);
      else args.setSpeechListening(next);
    },
    onError: (message) => {
      if (isActive()) args.noticeRef.current(message);
    },
  });
  return { recorder, speech };
}

function useVoiceRuntime(
  transport: RemoteTransport | null,
  frozenRef: React.RefObject<boolean>,
  frozen: boolean,
  setText: (text: string) => void,
  setSource: (source: VoiceSource) => void,
  setBusy: (busy: boolean) => void,
  onNotice: (notice: string) => void,
) {
  const generationRef = useRef(0);
  const recorderRef = useRef<VoiceRecorderController | null>(null);
  const speechRef = useRef<SpeechRecognitionController | null>(null);
  const noticeRef = useRef(onNotice);
  const [recording, setRecording] = useState(false);
  const [speechListening, setSpeechListening] = useState(false);
  noticeRef.current = onNotice;

  useEffect(() => {
    if (!frozen) return;
    generationRef.current += 1;
    recorderRef.current?.stop();
    speechRef.current?.stop();
    setRecording(false);
    setSpeechListening(false);
    setBusy(false);
  }, [frozen, setBusy]);

  useEffect(() => {
    const effectGen = ++generationRef.current;
    if (frozen) {
      recorderRef.current = null;
      speechRef.current = null;
      setRecording(false);
      setSpeechListening(false);
      setBusy(false);
      return;
    }
    const { recorder, speech } = createVoiceControllers({
      effectGen, generationRef, frozenRef, transport, setText, setSource,
      setBusy, noticeRef, setRecording, setSpeechListening,
    });
    recorderRef.current = recorder;
    speechRef.current = speech;
    return () => {
      generationRef.current += 1;
      recorder.dispose();
      speech.dispose();
      if (recorderRef.current === recorder) recorderRef.current = null;
      if (speechRef.current === speech) speechRef.current = null;
      setRecording(false);
      setSpeechListening(false);
      setBusy(false);
    };
    // Setters are stable React state setters; controllers are rebuilt on transport/freeze changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [transport, frozen]);

  return { generationRef, recorderRef, speechRef, recording, speechListening };
}

export function VoiceBar({
  transport,
  projectId,
  onDispatched,
  frozen = false,
}: {
  transport: RemoteTransport | null;
  projectId: string;
  onDispatched: (notice: string) => void;
  frozen?: boolean;
}) {
  const [text, setText] = useState('');
  const [busy, setBusy] = useState(false);
  const [source, setSource] = useState<VoiceSource>('keyboard_dictation');
  const frozenRef = useRef(frozen);
  frozenRef.current = frozen;
  const speechSupported = isBrowserSpeechSupported();
  const runtime = useVoiceRuntime(transport, frozenRef, frozen, setText, setSource, setBusy, onDispatched);
  const controlsDisabled = frozen || !transport || busy;

  const sendText = async () => {
    const prompt = text.trim();
    if (frozenRef.current || !prompt || !transport || busy) return;
    const opGen = runtime.generationRef.current;
    setBusy(true);
    try {
      const res = await transport.request('POST', '/api/v1/voice/intake', {
        body: {
          project_id: projectId,
          raw_transcript: prompt,
          source,
          locale: 'zh-CN',
          submit_as_help_request: true,
          dispatch_turn: true,
          mode: 'ask',
        },
      });
      if (runtime.generationRef.current !== opGen || frozenRef.current) return;
      if (res.status >= 200 && res.status < 300) {
        setText('');
        onDispatched('已加密下发指令');
      } else {
        onDispatched(`下发失败 (${res.status})`);
      }
    } catch (err) {
      if (runtime.generationRef.current === opGen && !frozenRef.current) {
        onDispatched(err instanceof Error ? err.message : '发送失败');
      }
    } finally {
      if (runtime.generationRef.current === opGen) setBusy(false);
    }
  };

  const toggleRecording = () => {
    const controller = runtime.recorderRef.current;
    if (frozenRef.current || !controller || !transport) return;
    if (runtime.recording) controller.stop();
    else void controller.start();
  };

  const toggleSpeech = () => {
    const controller = runtime.speechRef.current;
    if (frozenRef.current || !controller) return;
    if (controller.isListening()) controller.stop();
    else controller.start();
  };

  return (
    <div className="voice-dock" data-frozen={frozen ? 'true' : 'false'}>
      <div className="voice-dock-inner">
        {speechSupported && (
          <button className="btn" disabled={controlsDisabled} onClick={toggleSpeech}>
            {runtime.speechListening ? '停止口述' : '口述'}
          </button>
        )}
        <button className="btn" disabled={controlsDisabled} onClick={toggleRecording}>
          {runtime.recording ? '停止' : '录音'}
        </button>
        <input
          className="input"
          placeholder="输入法语音口述或输入指令…"
          value={text}
          disabled={controlsDisabled}
          onChange={(e) => {
            setText(e.target.value);
            setSource('keyboard_dictation');
          }}
          onKeyDown={(e) => {
            if (e.key === 'Enter') void sendText();
          }}
        />
        <button className="btn btn-primary" disabled={controlsDisabled || !text.trim()} onClick={() => void sendText()}>
          派活
        </button>
      </div>
    </div>
  );
}
