export interface SpeechRecognitionResultLike {
  isFinal?: boolean;
  [index: number]: { transcript?: string } | undefined;
}

export interface SpeechRecognitionEventLike {
  resultIndex?: number;
  results?: ArrayLike<SpeechRecognitionResultLike>;
}

export interface SpeechRecognitionErrorEventLike {
  error?: string;
  message?: string;
}

export interface SpeechRecognitionLike {
  lang: string;
  interimResults: boolean;
  continuous: boolean;
  onresult: ((ev: SpeechRecognitionEventLike) => void) | null;
  onerror: ((ev: SpeechRecognitionErrorEventLike) => void) | null;
  onend: (() => void) | null;
  start(): void;
  stop(): void;
  abort(): void;
}

export interface SpeechRecognitionControllerOptions {
  win?: Record<string, unknown> | null;
  locale?: string;
  onTranscript: (text: string, isFinal: boolean) => void;
  onStateChange?: (listening: boolean) => void;
  onError?: (message: string) => void;
}

export interface SpeechRecognitionController {
  start(): boolean;
  stop(): void;
  abort(): void;
  isListening(): boolean;
  dispose(): void;
}

interface SpeechRuntime {
  recognition: SpeechRecognitionLike | null;
  listening: boolean;
  disposed: boolean;
}

function mapSpeechError(code: string | undefined): string {
  switch (code) {
    case 'not-allowed':
    case 'service-not-allowed':
      return '未获得麦克风权限，请在浏览器设置中允许后重试';
    case 'no-speech':
      return '未检测到语音，请靠近麦克风后重试';
    case 'network':
      return '语音识别网络不可用，请检查网络或改用输入法语音';
    case 'audio-capture':
      return '未检测到可用麦克风，请检查设备或改用输入法语音';
    case 'aborted':
      return '语音识别已取消';
    case 'language-not-supported':
      return '当前语言不支持浏览器语音识别';
    default:
      return code ? `语音识别失败（${code}）` : '语音识别失败，请改用输入法语音';
  }
}

export function isBrowserSpeechSupported(win?: Record<string, unknown> | null): boolean {
  const target = (win ?? globalThis) as Record<string, unknown>;
  const ctor = target.SpeechRecognition ?? target.webkitSpeechRecognition;
  return typeof ctor === 'function';
}

function applyRecognitionResult(
  ev: SpeechRecognitionEventLike,
  runtime: SpeechRuntime,
  options: SpeechRecognitionControllerOptions,
): void {
  if (runtime.disposed) return;
  const results = ev?.results;
  if (!results) return;
  let finalText = '';
  let interimText = '';
  const startIndex = typeof ev.resultIndex === 'number' && ev.resultIndex >= 0 ? ev.resultIndex : 0;
  for (let i = startIndex; i < results.length; i += 1) {
    const result = results[i];
    if (!result) continue;
    const alternative = result[0];
    const transcript = typeof alternative?.transcript === 'string' ? alternative.transcript : '';
    if (!transcript) continue;
    if (result.isFinal) finalText += transcript;
    else interimText += transcript;
  }
  if (finalText.trim()) options.onTranscript(finalText.trim(), true);
  if (interimText.trim()) options.onTranscript(interimText.trim(), false);
}

function bindRecognitionHandlers(
  rec: SpeechRecognitionLike,
  runtime: SpeechRuntime,
  options: SpeechRecognitionControllerOptions,
  setListening: (next: boolean) => void,
): void {
  rec.onresult = (ev) => applyRecognitionResult(ev, runtime, options);
  rec.onerror = (ev) => {
    if (runtime.disposed) return;
    const code = typeof ev?.error === 'string' ? ev.error : undefined;
    options.onError?.(mapSpeechError(code));
    setListening(false);
  };
  rec.onend = () => {
    if (runtime.disposed) return;
    setListening(false);
  };
}

function startRecognition(
  target: Record<string, unknown>,
  runtime: SpeechRuntime,
  options: SpeechRecognitionControllerOptions,
  setListening: (next: boolean) => void,
): boolean {
  if (runtime.disposed) return false;
  if (runtime.listening && runtime.recognition) return true;
  const ctor = target.SpeechRecognition ?? target.webkitSpeechRecognition;
  if (typeof ctor !== 'function') {
    options.onError?.('当前浏览器不支持语音识别，请改用输入法语音键盘');
    return false;
  }
  let rec: SpeechRecognitionLike;
  try {
    rec = new (ctor as new () => SpeechRecognitionLike)();
  } catch {
    options.onError?.('语音识别启动失败，请改用输入法语音键盘');
    return false;
  }
  rec.lang = options.locale ?? 'zh-CN';
  rec.interimResults = true;
  rec.continuous = false;
  bindRecognitionHandlers(rec, runtime, options, setListening);
  runtime.recognition = rec;
  try {
    rec.start();
  } catch {
    runtime.recognition = null;
    setListening(false);
    options.onError?.('语音识别启动失败，请改用输入法语音键盘');
    return false;
  }
  setListening(true);
  return true;
}

export function createSpeechRecognitionController(
  options: SpeechRecognitionControllerOptions,
): SpeechRecognitionController {
  const target = (options.win ?? globalThis) as Record<string, unknown>;
  const runtime: SpeechRuntime = { recognition: null, listening: false, disposed: false };

  const setListening = (next: boolean): void => {
    if (runtime.listening === next) return;
    runtime.listening = next;
    if (!runtime.disposed) options.onStateChange?.(next);
  };

  const start = (): boolean => startRecognition(target, runtime, options, setListening);

  const stop = (): void => {
    if (runtime.disposed) return;
    const rec = runtime.recognition;
    if (!rec) {
      setListening(false);
      return;
    }
    if (runtime.listening) {
      try {
        rec.stop();
      } catch {
        // Ignore stop failures.
      }
    }
    setListening(false);
  };

  const abort = (): void => {
    if (runtime.disposed) return;
    const rec = runtime.recognition;
    if (!rec) {
      setListening(false);
      return;
    }
    try {
      rec.abort();
    } catch {
      // Ignore abort failures.
    }
    setListening(false);
  };

  const dispose = (): void => {
    if (runtime.disposed) return;
    runtime.disposed = true;
    runtime.listening = false;
    const rec = runtime.recognition;
    runtime.recognition = null;
    if (rec) {
      try {
        rec.abort();
      } catch {
        // Ignore abort failures.
      }
    }
  };

  return {
    start,
    stop,
    abort,
    isListening: () => runtime.listening,
    dispose,
  };
}
