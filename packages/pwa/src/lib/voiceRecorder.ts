export interface MediaTrackLike {
  stop(): void;
}

export interface MediaStreamLike {
  getTracks(): MediaTrackLike[];
}

export interface MediaRecorderLike {
  mimeType?: string;
  ondataavailable: ((ev: { data: { size: number } }) => void) | null;
  onstop: (() => void) | null;
  onerror?: ((ev: unknown) => void) | null;
  start(): void;
  stop(): void;
}

export interface VoiceRecorderControllerOptions {
  getUserMedia: () => Promise<MediaStreamLike>;
  createRecorder: (stream: MediaStreamLike) => MediaRecorderLike;
  buildBytes?: (chunks: unknown[], mimeType: string) => Promise<Uint8Array>;
  onClipReady: (bytes: Uint8Array, mimeType: string) => Promise<void> | void;
  onStateChange?: (recording: boolean) => void;
  onError?: (message: string) => void;
}

export interface VoiceRecorderController {
  start(): Promise<void>;
  stop(): void;
  isRecording(): boolean;
  dispose(): void;
}

interface RecorderRuntime {
  generation: number;
  disposed: boolean;
  recording: boolean;
  activeStream: MediaStreamLike | null;
  activeRecorder: MediaRecorderLike | null;
  options: VoiceRecorderControllerOptions;
  emitState(next: boolean): void;
  cleanupHandles(stream: MediaStreamLike | null, recorder: MediaRecorderLike | null): void;
}

const MIC_UNAVAILABLE_MESSAGE = '麦克风不可用，请直接使用输入法语音键盘';

async function buildDefaultBytes(chunks: unknown[], mimeType: string): Promise<Uint8Array> {
  const blob = new Blob(chunks as BlobPart[], { type: mimeType });
  return new Uint8Array(await blob.arrayBuffer());
}

function stopStreamTracks(stream: MediaStreamLike | null): void {
  if (!stream) return;
  try {
    for (const track of stream.getTracks()) {
      try {
        track.stop();
      } catch {
        // Ignore individual track stop failures.
      }
    }
  } catch {
    // Ignore stream iteration failures.
  }
}

async function processStoppedRecorder(
  runtime: RecorderRuntime,
  gen: number,
  stream: MediaStreamLike,
  recorder: MediaRecorderLike,
  chunks: unknown[],
): Promise<void> {
  stopStreamTracks(stream);
  if (stream && runtime.activeStream === stream) runtime.activeStream = null;
  if (runtime.activeRecorder === recorder) runtime.activeRecorder = null;
  if (runtime.disposed || gen !== runtime.generation) return;
  const mimeType = recorder.mimeType || 'audio/webm';
  let bytes: Uint8Array;
  try {
    bytes = runtime.options.buildBytes
      ? await runtime.options.buildBytes(chunks, mimeType)
      : await buildDefaultBytes(chunks, mimeType);
  } catch {
    if (runtime.disposed || gen !== runtime.generation) return;
    runtime.emitState(false);
    runtime.options.onError?.(MIC_UNAVAILABLE_MESSAGE);
    return;
  }
  if (runtime.disposed || gen !== runtime.generation) return;
  runtime.emitState(false);
  try {
    await runtime.options.onClipReady(bytes, mimeType);
  } catch {
    // Clip consumption errors are handled by the caller; never leak rejections.
  }
}

async function startRecording(runtime: RecorderRuntime): Promise<void> {
  if (runtime.disposed) return;
  const gen = ++runtime.generation;
  let stream: MediaStreamLike;
  try {
    stream = await runtime.options.getUserMedia();
  } catch {
    if (runtime.disposed || gen !== runtime.generation) return;
    runtime.emitState(false);
    runtime.options.onError?.(MIC_UNAVAILABLE_MESSAGE);
    return;
  }
  if (runtime.disposed || gen !== runtime.generation) {
    stopStreamTracks(stream);
    return;
  }
  let recorder: MediaRecorderLike | null = null;
  const chunks: unknown[] = [];
  try {
    recorder = runtime.options.createRecorder(stream);
    runtime.activeStream = stream;
    runtime.activeRecorder = recorder;
    recorder.ondataavailable = (ev) => {
      if (ev?.data && typeof ev.data.size === 'number' && ev.data.size > 0) chunks.push(ev.data);
    };
    recorder.onstop = () => {
      void processStoppedRecorder(runtime, gen, stream, recorder as MediaRecorderLike, chunks);
    };
    recorder.onerror = () => {
      if (runtime.disposed || gen !== runtime.generation) return;
      runtime.generation += 1;
      runtime.cleanupHandles(stream, recorder);
      runtime.emitState(false);
      runtime.options.onError?.(MIC_UNAVAILABLE_MESSAGE);
    };
    recorder.start();
  } catch {
    runtime.cleanupHandles(stream, recorder);
    runtime.emitState(false);
    if (!runtime.disposed) runtime.options.onError?.(MIC_UNAVAILABLE_MESSAGE);
    return;
  }
  if (runtime.disposed || gen !== runtime.generation) {
    runtime.cleanupHandles(stream, recorder);
    return;
  }
  runtime.emitState(true);
}

function stopRecording(runtime: RecorderRuntime): void {
  if (runtime.disposed) return;
  const recorder = runtime.activeRecorder;
  if (!recorder || !runtime.recording) return;
  try {
    recorder.stop();
  } catch {
    const stream = runtime.activeStream;
    runtime.cleanupHandles(stream, recorder);
    runtime.emitState(false);
    runtime.options.onError?.(MIC_UNAVAILABLE_MESSAGE);
    return;
  }
  runtime.emitState(false);
}

function disposeRecording(runtime: RecorderRuntime): void {
  if (runtime.disposed) return;
  runtime.disposed = true;
  runtime.generation += 1;
  const recorder = runtime.activeRecorder;
  const stream = runtime.activeStream;
  runtime.activeRecorder = null;
  runtime.activeStream = null;
  if (recorder) {
    try {
      recorder.onstop = null;
    } catch {
      // Ignore handler reset failures.
    }
    try {
      recorder.ondataavailable = null;
    } catch {
      // Ignore handler reset failures.
    }
    try {
      recorder.onerror = null;
    } catch {
      // Ignore handler reset failures.
    }
    try {
      recorder.stop();
    } catch {
      // Ignore recorder stop failures during dispose.
    }
  }
  stopStreamTracks(stream);
  runtime.recording = false;
}

export function createVoiceRecorderController(
  options: VoiceRecorderControllerOptions,
): VoiceRecorderController {
  const runtime: RecorderRuntime = {
    generation: 0,
    disposed: false,
    recording: false,
    activeStream: null,
    activeRecorder: null,
    options,
    emitState(next: boolean): void {
      if (runtime.recording === next) return;
      runtime.recording = next;
      if (!runtime.disposed) options.onStateChange?.(next);
    },
    cleanupHandles(stream: MediaStreamLike | null, recorder: MediaRecorderLike | null): void {
      stopStreamTracks(stream);
      if (stream && runtime.activeStream === stream) runtime.activeStream = null;
      if (recorder && runtime.activeRecorder === recorder) runtime.activeRecorder = null;
    },
  };
  return {
    start: () => startRecording(runtime),
    stop: () => stopRecording(runtime),
    isRecording: () => runtime.recording,
    dispose: () => disposeRecording(runtime),
  };
}
