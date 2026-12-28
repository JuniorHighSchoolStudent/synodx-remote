import type { StorageLike } from './lib/keyStore.js';
import type { WebSocketLike } from './lib/transport.js';

type MiniListener = (event: Record<string, unknown>) => void;

export class MiniNode {
  nodeType: number;
  nodeName: string;
  tagName: string;
  childNodes: MiniNode[] = [];
  parentNode: MiniNode | null = null;
  attributes = new Map<string, string>();
  style: Record<string, unknown> = {
    setProperty: (name: string, value: string) => { this.style[name] = value; },
    removeProperty: (name: string) => { delete this.style[name]; },
  };
  listeners = new Map<string, Set<MiniListener>>();
  ownerDocument: MiniDocument | null = null;
  namespaceURI: string | null = null;
  private text = '';

  constructor(nodeName: string, nodeType = 1) {
    this.nodeName = nodeName;
    this.tagName = nodeName.toUpperCase();
    this.nodeType = nodeType;
  }

  get value(): string { return this.attributes.get('value') ?? this.textContent; }
  set value(next: string) { this.attributes.set('value', String(next)); }

  get options(): MiniNode[] {
    const result: MiniNode[] = [];
    const walk = (node: MiniNode) => {
      for (const child of node.childNodes) {
        if (child.tagName === 'OPTION') result.push(child);
        walk(child);
      }
    };
    walk(this);
    return result;
  }

  getAttribute(name: string): string | null { return this.attributes.get(name) ?? null; }
  get nodeValue(): string | null { return this.nodeType === 3 ? this.text : null; }
  set nodeValue(value: string | null) { if (this.nodeType === 3) this.text = value ?? ''; }

  get textContent(): string {
    return this.nodeType === 3 ? this.text : this.childNodes.map((c) => c.textContent).join('');
  }

  set textContent(value: string) {
    this.childNodes = [];
    if (value) {
      const text = new MiniNode('#text', 3);
      text.text = value;
      text.parentNode = this;
      this.childNodes.push(text);
    }
  }

  get firstChild(): MiniNode | null { return this.childNodes[0] ?? null; }
  get lastChild(): MiniNode | null { return this.childNodes[this.childNodes.length - 1] ?? null; }
  get nextSibling(): MiniNode | null {
    if (!this.parentNode) return null;
    const i = this.parentNode.childNodes.indexOf(this);
    return this.parentNode.childNodes[i + 1] ?? null;
  }

  appendChild(child: MiniNode): MiniNode {
    if (child.parentNode) child.parentNode.removeChild(child);
    child.parentNode = this;
    this.childNodes.push(child);
    return child;
  }

  removeChild(child: MiniNode): MiniNode {
    const i = this.childNodes.indexOf(child);
    if (i >= 0) this.childNodes.splice(i, 1);
    child.parentNode = null;
    return child;
  }

  insertBefore(child: MiniNode, ref: MiniNode | null): MiniNode {
    if (child.parentNode) child.parentNode.removeChild(child);
    const i = ref ? this.childNodes.indexOf(ref) : this.childNodes.length;
    child.parentNode = this;
    this.childNodes.splice(i < 0 ? this.childNodes.length : i, 0, child);
    return child;
  }

  setAttribute(name: string, value: string): void { this.attributes.set(name, String(value)); }
  setAttributeNS(_ns: string | null, name: string, value: string): void { this.setAttribute(name, value); }
  removeAttribute(name: string): void { this.attributes.delete(name); }
  removeAttributeNS(_ns: string | null, name: string): void { this.removeAttribute(name); }
  hasAttribute(name: string): boolean { return this.attributes.has(name); }

  addEventListener(type: string, fn: MiniListener): void {
    if (!this.listeners.has(type)) this.listeners.set(type, new Set());
    this.listeners.get(type)!.add(fn);
  }

  removeEventListener(type: string, fn: MiniListener): void { this.listeners.get(type)?.delete(fn); }

  focus(): void { this.ownerDocument?.activeElement; }
  blur(): void { /* no-op for fixture */ }
  select(): void { /* no-op for fixture */ }
  contains(node: MiniNode | null): boolean {
    let current = node;
    while (current) {
      if (current === this) return true;
      current = current.parentNode;
    }
    return false;
  }

  dispatchEvent(event: Record<string, unknown>): boolean {
    const evt: Record<string, unknown> = {
      bubbles: true,
      cancelable: true,
      defaultPrevented: false,
      timeStamp: Date.now(),
      ...event,
      target: this,
      currentTarget: this,
      preventDefault() { evt.defaultPrevented = true; },
      stopPropagation() {},
      persist() {},
      isDefaultPrevented: () => evt.defaultPrevented,
      isPropagationStopped: () => false,
    };
    let current: MiniNode | null = this;
    while (current) {
      for (const fn of [...(current.listeners.get(String(evt.type)) ?? [])]) fn(evt);
      current = current.parentNode;
    }
    return true;
  }
}

export class MiniDocument extends MiniNode {
  activeElement: MiniNode | null = null;
  defaultView: (Window & typeof globalThis) | null = null;
  body: MiniNode;
  documentElement: MiniNode;
  head: MiniNode;

  constructor() {
    super('#document', 9);
    const html = new MiniNode('html');
    const body = new MiniNode('body');
    const head = new MiniNode('head');
    html.appendChild(head);
    html.appendChild(body);
    this.appendChild(html);
    this.body = body;
    this.documentElement = html;
    this.head = head;
  }

  createElement(tag: string): MiniNode { const n = new MiniNode(tag); n.ownerDocument = this; return n; }
  createElementNS(ns: string, tag: string): MiniNode {
    const n = new MiniNode(tag);
    n.ownerDocument = this;
    n.namespaceURI = ns;
    return n;
  }
  createTextNode(text: string): MiniNode {
    const n = new MiniNode('#text', 3);
    n.ownerDocument = this;
    n.nodeValue = text;
    return n;
  }
  createComment(text: string): MiniNode {
    const n = new MiniNode('#comment', 8);
    n.ownerDocument = this;
    n.nodeValue = text;
    return n;
  }
}

export type MemoryStorageWrite =
  | { op: 'set'; key: string; value: string }
  | { op: 'remove'; key: string };

export function createMemoryStorage(initial: Record<string, string> = {}) {
  const map = new Map<string, string>(Object.entries(initial));
  const writeLog: MemoryStorageWrite[] = [];
  const storage: StorageLike & { map: Map<string, string>; writeLog: typeof writeLog } = {
    map,
    writeLog,
    getItem(key: string): string | null { return map.has(key) ? map.get(key)! : null; },
    setItem(key: string, value: string): void {
      writeLog.push({ op: 'set', key, value });
      map.set(key, value);
    },
    removeItem(key: string): void {
      writeLog.push({ op: 'remove', key });
      map.delete(key);
    },
  };
  return storage;
}

export interface MiniWindowOptions {
  hash?: string;
  storage?: StorageLike;
}

export interface MiniWindowFixture {
  window: Record<string, unknown>;
  document: MiniDocument;
  container: MiniNode;
  storage: StorageLike;
  replaceStateCalls: string[];
  setHash(hash: string): void;
  emitStorage(key: string | null): void;
  dispose(): void;
}

const INSTALLED_GLOBALS = [
  'window', 'document', 'navigator', 'HTMLElement', 'Node', 'HTMLIFrameElement',
] as const;

export function installMiniWindow(options: MiniWindowOptions = {}): MiniWindowFixture {
  const document = new MiniDocument();
  const storage = options.storage ?? createMemoryStorage();
  const listeners = new Map<string, Set<MiniListener>>();
  const replaceStateCalls: string[] = [];
  const location = {
    hash: options.hash ?? '',
    pathname: '/app/',
    search: '',
    protocol: 'https:',
    host: 'pwa.example',
    origin: 'https://pwa.example',
  };
  const previous = new Map<string, PropertyDescriptor | undefined>();
  for (const key of INSTALLED_GLOBALS) {
    previous.set(key, Object.getOwnPropertyDescriptor(globalThis, key));
  }
  const previousActEnv = (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT;
  const fakeNavigator = Object.create((globalThis as { navigator?: unknown }).navigator ?? {}) as Record<string, unknown>;
  fakeNavigator.userAgent = 'node';

  const mockWindow: Record<string, unknown> = {
    document,
    location,
    localStorage: storage,
    navigator: fakeNavigator,
    history: {
      replaceState(_data: unknown, _title: string, url?: string) {
        if (typeof url !== 'string') return;
        replaceStateCalls.push(url);
        const parsed = new URL(url, location.origin);
        location.hash = parsed.hash;
        location.pathname = parsed.pathname;
        location.search = parsed.search;
      },
    },
    HTMLIFrameElement: class HTMLIFrameElement {},
    addEventListener(type: string, fn: MiniListener) {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type)!.add(fn);
    },
    removeEventListener(type: string, fn: MiniListener) { listeners.get(type)?.delete(fn); },
    dispatchEvent(event: Record<string, unknown>) {
      for (const fn of [...(listeners.get(String(event.type)) ?? [])]) fn(event);
    },
  };
  document.defaultView = mockWindow as unknown as Window & typeof globalThis;
  Object.defineProperty(globalThis, 'window', { value: mockWindow, configurable: true, writable: true });
  Object.defineProperty(globalThis, 'document', { value: document, configurable: true, writable: true });
  Object.defineProperty(globalThis, 'navigator', { value: fakeNavigator, configurable: true, writable: true });
  Object.defineProperty(globalThis, 'HTMLElement', { value: MiniNode, configurable: true, writable: true });
  Object.defineProperty(globalThis, 'Node', { value: MiniNode, configurable: true, writable: true });
  Object.defineProperty(globalThis, 'HTMLIFrameElement', { value: mockWindow.HTMLIFrameElement, configurable: true, writable: true });
  (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  const container = document.createElement('div');
  document.body.appendChild(container);
  return {
    window: mockWindow,
    document,
    container,
    storage,
    replaceStateCalls,
    setHash(hash: string) {
      location.hash = hash;
      (mockWindow.dispatchEvent as (e: Record<string, unknown>) => void)({ type: 'hashchange' });
    },
    emitStorage(key: string | null) {
      (mockWindow.dispatchEvent as (e: Record<string, unknown>) => void)({ type: 'storage', key });
    },
    dispose() {
      for (const [key, desc] of previous) {
        if (desc) Object.defineProperty(globalThis, key, desc);
        else delete (globalThis as Record<string, unknown>)[key];
      }
      (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = previousActEnv;
    },
  };
}

export interface FakeMediaRecorderEnv {
  restore(): void;
  readonly stopCount: number;
  readonly recordedCount: number;
  readonly startedCount: number;
  readonly trackStopCount: number;
}

export function createFakeMediaRecorderEnv(audioBytes = new Uint8Array([1, 2, 3, 4, 5, 6])): FakeMediaRecorderEnv {
  const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  const previousRecorder = Object.getOwnPropertyDescriptor(globalThis, 'MediaRecorder');
  let stopped = 0;
  let recorded = 0;
  let started = 0;
  let trackStops = 0;
  const fakeNavigator = Object.create((globalThis as { navigator?: unknown }).navigator ?? {}) as Record<string, unknown>;
  fakeNavigator.mediaDevices = {
    getUserMedia: async () => ({
      getTracks: () => [{ stop: () => { trackStops += 1; } }],
    }),
  };
  class FakeMediaRecorder {
    mimeType = 'audio/webm';
    ondataavailable: ((ev: { data: Blob }) => void) | null = null;
    onstop: (() => void) | null = null;
    onerror: ((ev: unknown) => void) | null = null;
    constructor(_stream: unknown) { /* stream unused */ }
    start(): void { started += 1; }
    stop(): void {
      stopped += 1;
      recorded += 1;
      const blob = new Blob([audioBytes], { type: this.mimeType });
      this.ondataavailable?.({ data: blob });
      this.onstop?.();
    }
  }
  Object.defineProperty(globalThis, 'navigator', { value: fakeNavigator, configurable: true, writable: true });
  Object.defineProperty(globalThis, 'MediaRecorder', { value: FakeMediaRecorder, configurable: true, writable: true });
  return {
    restore() {
      if (previousNavigator) Object.defineProperty(globalThis, 'navigator', previousNavigator);
      else delete (globalThis as Record<string, unknown>).navigator;
      if (previousRecorder) Object.defineProperty(globalThis, 'MediaRecorder', previousRecorder);
      else delete (globalThis as Record<string, unknown>).MediaRecorder;
    },
    get stopCount() { return stopped; },
    get recordedCount() { return recorded; },
    get startedCount() { return started; },
    get trackStopCount() { return trackStops; },
  };
}

export interface NodeWsLike {
  readonly readyState: number;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  on(event: string, listener: (...args: any[]) => void): unknown;
}

export interface NodeWebSocketCtor {
  new (url: string): NodeWsLike;
}

export function createNodeWsAdapter(WebSocketCtor: NodeWebSocketCtor): (url: string) => WebSocketLike {
  return (url: string): WebSocketLike => {
    const socket = new WebSocketCtor(url);
    const adapter: WebSocketLike = {
      get readyState(): number { return socket.readyState; },
      send(data: string) { socket.send(data); },
      close(code?: number, reason?: string) { socket.close(code, reason); },
      onmessage: null,
      onclose: null,
      onerror: null,
      onopen: null,
    };
    socket.on('open', () => adapter.onopen?.({}));
    socket.on('message', (data: unknown) => adapter.onmessage?.({ data }));
    socket.on('close', (code: number, reason: Buffer | string) => {
      adapter.onclose?.({ code, reason: typeof reason === 'string' ? reason : reason?.toString?.() ?? '' });
    });
    socket.on('error', (err: unknown) => adapter.onerror?.(err));
    return adapter;
  };
}

export function findAllByTag(root: MiniNode, tag: string): MiniNode[] {
  const result: MiniNode[] = [];
  const target = tag.toUpperCase();
  const walk = (node: MiniNode) => {
    if (node.tagName === target) result.push(node);
    for (const child of node.childNodes) walk(child);
  };
  walk(root);
  return result;
}

export function findByText(root: MiniNode, text: string): MiniNode | null {
  let best: MiniNode | null = null;
  const walk = (node: MiniNode) => {
    if (node.nodeType === 1 && node.textContent.includes(text)) {
      if (!best || node.textContent.length < best.textContent.length) best = node;
    }
    for (const child of node.childNodes) walk(child);
  };
  walk(root);
  return best;
}

export function findButtonByText(root: MiniNode, text: string): MiniNode | null {
  return findAllByTag(root, 'BUTTON').find((node) => node.textContent.includes(text)) ?? null;
}

export function clickNode(node: MiniNode): void {
  node.dispatchEvent({ type: 'click' });
}

export function setInputValue(node: MiniNode, value: string): void {
  const protoSetter = Object.getOwnPropertyDescriptor(MiniNode.prototype, 'value')?.set;
  if (protoSetter) protoSetter.call(node, value);
  else node.value = value;
  node.dispatchEvent({ type: 'input' });
  node.dispatchEvent({ type: 'change' });
}

export async function waitForCondition(
  condition: () => boolean,
  timeoutMs = 8000,
  intervalMs = 15,
): Promise<void> {
  const start = Date.now();
  while (!condition()) {
    if (Date.now() - start > timeoutMs) throw new Error('wait_for_condition_timeout');
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
}
