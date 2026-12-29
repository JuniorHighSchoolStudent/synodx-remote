import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseEnv } from 'node:util';
import { describe, expect, it } from 'vitest';
import { resolveBridgeEnvDefaults } from '../packages/bridge/src/cliCommands.js';
import { buildRelayStartupLog, resolveRelayCliConfig } from '../packages/relay/src/cli.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DEPLOY_DIR = path.join(REPO_ROOT, 'deploy');
const ENV_EXAMPLE = path.join(DEPLOY_DIR, '.env.example');
const COMPOSE_FILE = path.join(DEPLOY_DIR, 'docker-compose.relay.yml');
const SYSTEMD_FILE = path.join(DEPLOY_DIR, 'systemd', 'synodx-bridge.service.example');
const LAUNCHD_FILE = path.join(DEPLOY_DIR, 'launchd', 'io.synodx.bridge.plist.example');
const WINDOWS_FILE = path.join(DEPLOY_DIR, 'windows', 'install-bridge-task.ps1.example');

const CLI_FILES = [
  path.join(REPO_ROOT, 'packages/relay/src/cli.ts'),
  path.join(REPO_ROOT, 'packages/bridge/src/cli.ts'),
  path.join(REPO_ROOT, 'packages/bridge/src/cliCommands.ts'),
];

// Test-only flag that must not be shipped in deploy/.env.example.
const CLI_ENV_EXCLUSIONS = new Set(['FEISHU_ALLOW_LOOPBACK_PLAIN_WS']);

const S5_RELAY_ENV_KEYS = [
  'RELAY_DRAIN_TIMEOUT_MS',
  'RELAY_MAX_HOSTS',
  'RELAY_MAX_CLIENTS_PER_HOST',
  'RELAY_UPGRADE_RATE_PER_SEC',
  'RELAY_UPGRADE_BURST',
  'RELAY_FRAME_RATE_PER_SEC',
  'RELAY_FRAME_BURST',
  'RELAY_EGRESS_RATE_PER_SEC',
  'RELAY_EGRESS_BURST',
  'RELAY_TRUSTED_PROXIES',
];

const S6_RELAY_ENV_KEYS = [
  'ENABLE_WECOM_CALLBACK',
  'RELAY_WECOM_CALLBACK_HOST_ID',
  'RELAY_WECOM_CALLBACK_TIMEOUT_MS',
  'RELAY_WECOM_ALLOWED_PWA_ORIGINS',
  'RELAY_WECOM_EGRESS_TIMEOUT_MS',
  'RELAY_CALLBACK_RATE_PER_SEC',
  'RELAY_CALLBACK_BURST',
];

const S6_BRIDGE_ONLY_ENV_KEYS = [
  'WEBPUSH_VAPID_PUBLIC_KEY',
  'WEBPUSH_VAPID_PRIVATE_KEY',
  'WEBPUSH_VAPID_SUBJECT',
  'WECOM_CORP_ID',
  'WECOM_ENABLE_INTERACTIVE_BUTTONS',
  'WECOM_CALLBACK_TOKEN',
  'WECOM_ENCODING_AES_KEY',
  'WECOM_USERID_BINDINGS_JSON',
  'WECOM_CALLBACK_DEADLINE_MS',
  'WECOM_MAX_SKEW_SEC',
];

const S7_RELAY_DUAL_SECRET_KEYS = [
  'RELAY_HOST_SECRET_PREVIOUS',
  'RELAY_TICKET_SECRET_PREVIOUS',
];

const SECRET_BEARING_KEY_RE = /_(?:SECRET|TOKEN|PRIVATE_KEY|AES_KEY|BINDINGS_JSON)(?:_PREVIOUS)?\b/i;

function read(file: string): string {
  return fs.readFileSync(file, 'utf8');
}

function parseEnvAssignments(content: string): Record<string, string> {
  const result: Record<string, string> = {};
  for (const line of content.split(/\r?\n/)) {
    if (/^\s*#/.test(line) || line.trim() === '') continue;
    const match = /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$/.exec(line);
    if (!match) continue;
    let value = match[2]!.trim();
    if (
      (value.startsWith('"') && value.endsWith('"') && value.length >= 2) ||
      (value.startsWith("'") && value.endsWith("'") && value.length >= 2)
    ) {
      value = value.slice(1, -1);
    }
    result[match[1]!] = value;
  }
  return result;
}

// REV-001: strict XML well-formedness check (no npm deps, no platform assumptions).
// Rejects `--` inside comments, malformed comments/entities/tags, and unbalanced elements.
interface XmlNode {
  name: string;
  attrs: Record<string, string>;
  children: XmlNode[];
  text: string;
}

function findXmlCommentViolations(xml: string): string[] {
  const errors: string[] = [];
  const comments = [...xml.matchAll(/<!--([\s\S]*?)-->/g)];
  for (const comment of comments) {
    const body = comment[1]!;
    if (body.includes('--')) {
      errors.push(`XML comment contains consecutive double hyphens: ${body.trim()}`);
    }
    if (body.endsWith('-')) {
      errors.push('XML comment must not end with a hyphen');
    }
  }
  const withoutComments = xml.replace(/<!--[\s\S]*?-->/g, '');
  if (withoutComments.includes('<!--') || withoutComments.includes('-->')) {
    errors.push('Unterminated or stray XML comment delimiter');
  }
  return errors;
}

function extractXmlComments(xml: string): string[] {
  return [...xml.matchAll(/<!--([\s\S]*?)-->/g)].map((match) => match[1]!.trim());
}

function parseStrictXml(xml: string): XmlNode {
  const errors = findXmlCommentViolations(xml);
  const root: XmlNode = { name: '#document', attrs: {}, children: [], text: '' };
  const stack: XmlNode[] = [root];
  const len = xml.length;
  let i = 0;

  const appendText = (raw: string): void => {
    const knownEntity = /&(?:amp|lt|gt|quot|apos|#[0-9]+|#x[0-9a-fA-F]+);/g;
    if (raw.replace(knownEntity, '').includes('&')) {
      errors.push(`Invalid or unescaped ampersand in XML text: ${raw.trim()}`);
    }
    if (raw.includes(']]>')) {
      errors.push('CDATA end delimiter is forbidden in XML text');
    }
    stack[stack.length - 1]!.text += raw;
  };

  while (i < len) {
    const lt = xml.indexOf('<', i);
    if (lt === -1) {
      appendText(xml.slice(i));
      break;
    }
    if (lt > i) appendText(xml.slice(i, lt));

    if (xml.startsWith('<!--', lt)) {
      const end = xml.indexOf('-->', lt + 4);
      if (end === -1) {
        errors.push('Unterminated XML comment');
        break;
      }
      i = end + 3;
      continue;
    }
    if (xml.startsWith('<?', lt)) {
      const end = xml.indexOf('?>', lt + 2);
      if (end === -1) {
        errors.push('Unterminated XML processing instruction');
        break;
      }
      i = end + 2;
      continue;
    }
    if (xml.startsWith('<!DOCTYPE', lt)) {
      let j = lt + 9;
      let quote = '';
      while (j < len) {
        const c = xml[j]!;
        if (quote) {
          if (c === quote) quote = '';
        } else if (c === '"' || c === "'") quote = c;
        else if (c === '>') break;
        j++;
      }
      if (j >= len) {
        errors.push('Unterminated XML DOCTYPE');
        break;
      }
      i = j + 1;
      continue;
    }
    if (xml.startsWith('</', lt)) {
      const end = xml.indexOf('>', lt + 2);
      if (end === -1) {
        errors.push('Unterminated XML end tag');
        break;
      }
      const name = xml.slice(lt + 2, end).trim();
      const current = stack[stack.length - 1]!;
      if (current.name !== name) {
        errors.push(`Mismatched end tag </${name}> for <${current.name}>`);
        break;
      }
      stack.pop();
      i = end + 1;
      continue;
    }
    const startTag =
      /^<([A-Za-z_][\w.:-]*)((?:\s+[A-Za-z_][\w.:-]*\s*=\s*(?:"[^"]*"|'[^']*'))*)\s*(\/?)>/.exec(
        xml.slice(lt),
      );
    if (!startTag) {
      errors.push(`Malformed XML start tag near: ${xml.slice(lt, lt + 60)}`);
      break;
    }
    const [, name, attrText, selfClose] = startTag;
    const attrs: Record<string, string> = {};
    for (const attr of attrText!.matchAll(/([A-Za-z_][\w.:-]*)\s*=\s*"([^"]*)"/g)) {
      attrs[attr[1]!] = attr[2]!;
    }
    const node: XmlNode = { name: name!, attrs, children: [], text: '' };
    stack[stack.length - 1]!.children.push(node);
    if (!selfClose) stack.push(node);
    i = lt + startTag[0].length;
  }

  if (stack.length !== 1) {
    errors.push(`Unclosed XML tags: ${stack.slice(1).map((node) => node.name).join(', ')}`);
  }
  if (root.children.length !== 1) {
    errors.push(`Expected exactly one top-level XML document element, found ${root.children.length}`);
  }
  if (errors.length > 0) throw new Error(errors.join('; '));
  return root.children[0]!;
}

// Validates the plist's structural contract: <plist> -> <dict> of <key>/value pairs.
function parsePlistRoot(xml: string): XmlNode {
  const root = parseStrictXml(xml);
  if (root.name !== 'plist' || root.attrs.version !== '1.0') {
    throw new Error('Expected <plist version="1.0"> root element');
  }
  const allowedValueTags = new Set([
    'string',
    'array',
    'dict',
    'true',
    'false',
    'integer',
    'real',
    'date',
    'data',
  ]);
  if (root.children.length !== 1 || root.children[0]!.name !== 'dict') {
    throw new Error('Expected a single top-level <dict> in <plist>');
  }
  const dict = root.children[0]!;
  if (dict.children.length % 2 !== 0) {
    throw new Error('Odd number of children in top-level <dict>');
  }
  for (let i = 0; i < dict.children.length; i += 2) {
    if (dict.children[i]!.name !== 'key') {
      throw new Error(`Expected <key> at top-level dict position ${i}`);
    }
    if (!allowedValueTags.has(dict.children[i + 1]!.name)) {
      throw new Error(`Unexpected plist value tag: ${dict.children[i + 1]!.name}`);
    }
  }
  return dict;
}

function plistDictEntryKeys(plist: string, dictKey: string): string[] {
  const topDict = parsePlistRoot(plist);
  let innerDict: XmlNode | undefined;
  for (let i = 0; i < topDict.children.length; i += 2) {
    if (topDict.children[i]!.text.trim() === dictKey) innerDict = topDict.children[i + 1];
  }
  if (!innerDict || innerDict.name !== 'dict') return [];
  if (innerDict.children.length % 2 !== 0) {
    throw new Error(`Odd number of children in <dict> for key ${dictKey}`);
  }
  const keys: string[] = [];
  for (let i = 0; i < innerDict.children.length; i += 2) {
    if (innerDict.children[i]!.name !== 'key') {
      throw new Error(`Expected <key> inside ${dictKey} <dict>`);
    }
    keys.push(innerDict.children[i]!.text.trim());
  }
  return keys;
}

// REV-004: mirrors the util.parseEnv validation embedded in install-bridge-task.ps1.example.
function findEnvValidationErrors(content: string): string[] {
  const env = parseEnv(content);
  return ['RELAY_HOST_SECRET', 'RELAY_WS_URL'].filter((key) => {
    const val = String(env[key] ?? '').trim();
    return !val || /(replace-with-|changeme|your-|<.*>|example)/i.test(val);
  });
}

// Only empty values, explicit placeholders, or non-fallback Compose interpolation
// may appear for secret/token-bearing keys.
function isAllowedSecretValue(value: string): boolean {
  if (value === '') return true;
  if (/^(?:replace-with-|example|changeme|your-|<[^>]*>)/i.test(value)) return true;
  // REV-005 / S7: allow only ${VAR}, ${VAR:?required message}, or empty-default ${VAR:-};
  // reject non-empty default-value fallbacks such as ${VAR:-literal_secret} and ${VAR-literal_secret}.
  if (/^\$\{[A-Za-z_][A-Za-z0-9_]*(?::\?.+|:-)?\}$/.test(value)) return true;
  return false;
}

// REV-003 / REV-005: assignment-aware secret hygiene across deploy/**.
// Scans KEY=value, YAML KEY: value, and plist <key>/<string> pairs for
// secret/token-bearing keys.
function findSecretHygieneViolations(content: string): string[] {
  const violations: string[] = [];
  const withoutXmlComments = content.replace(/<!--[\s\S]*?-->/g, '');
  for (const line of withoutXmlComments.split(/\r?\n/)) {
    if (/^\s*#/.test(line)) continue;
    const match = /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|:)\s*(.*)$/.exec(line);
    if (!match) continue;
    const key = match[1]!;
    if (!SECRET_BEARING_KEY_RE.test(key)) continue;
    let value = match[2]!.trim();
    if (
      (value.startsWith('"') && value.endsWith('"') && value.length >= 2) ||
      (value.startsWith("'") && value.endsWith("'") && value.length >= 2)
    ) {
      value = value.slice(1, -1).trim();
    }
    value = value.replace(/\s+#.*$/, '').trim();
    if (!isAllowedSecretValue(value)) violations.push(line.trim());
  }
  // REV-005: plist <key>SECRET_NAME</key>\s*<string>VALUE</string> pairs.
  for (const pair of withoutXmlComments.matchAll(
    /<key>\s*([A-Za-z_][A-Za-z0-9_]*)\s*<\/key>\s*<string>([\s\S]*?)<\/string>/g,
  )) {
    const key = pair[1]!;
    if (!SECRET_BEARING_KEY_RE.test(key)) continue;
    const value = pair[2]!.trim();
    if (!isAllowedSecretValue(value)) {
      violations.push(`<key>${key}</key><string>${value}</string>`);
    }
  }
  return violations;
}

// REV-004: any non-comment `ports:` key (multiline or inline) publishes host ports.
function hasPublishedComposePorts(yamlText: string): boolean {
  const withoutComments = yamlText
    .split(/\r?\n/)
    .map((line) => line.replace(/#.*$/, ''))
    .join('\n');
  return /^\s*ports\s*:/m.test(withoutComments);
}

function extractStaticCliEnvKeys(content: string): Set<string> {
  const keys = new Set<string>();
  // Dot access: process.env.FOO_BAR / env.FOO_BAR
  for (const match of content.matchAll(/\b(?:process\.env|env)\.([A-Z][A-Z0-9_]*)/g)) {
    keys.add(match[1]!);
  }
  // Bracket access: env['FOO_BAR'] / process.env["FOO_BAR"]
  for (const match of content.matchAll(/\b(?:process\.env|env)\[['"]([A-Z][A-Z0-9_]*)['"]\]/g)) {
    keys.add(match[1]!);
  }
  // Helper-call string literals: parsePositiveIntEnv / parseOptionalPreviousSecretEnv
  for (const match of content.matchAll(
    /\b(?:parsePositiveIntEnv|parseOptionalPreviousSecretEnv)\(\s*env\s*,\s*['"]([A-Z][A-Z0-9_]*)['"]/g,
  )) {
    keys.add(match[1]!);
  }
  return keys;
}

function listDeployFiles(dir: string): string[] {
  const files: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) files.push(...listDeployFiles(full));
    else if (entry.isFile()) files.push(full);
  }
  return files.sort();
}

describe('AC-S5-03 deploy templates', () => {
  describe('1. Full 3-CLI env parity', () => {
    it('declares every static CLI env var as a real assignment in deploy/.env.example', () => {
      const cliKeys = new Set<string>();
      for (const file of CLI_FILES) {
        for (const key of extractStaticCliEnvKeys(read(file))) cliKeys.add(key);
      }
      // Sanity check that extraction actually sees both dot-access and helper-call forms.
      expect(cliKeys.size).toBeGreaterThan(40);
      expect(cliKeys.has('RELAY_MAX_HOSTS')).toBe(true);
      expect(cliKeys.has('BRIDGE_STATE_DIR')).toBe(true);

      const env = parseEnvAssignments(read(ENV_EXAMPLE));
      const missing = [...cliKeys]
        .filter((key) => !CLI_ENV_EXCLUSIONS.has(key) && !Object.hasOwn(env, key))
        .sort();
      expect(missing).toEqual([]);
    });

    it('ignores comment lines when parsing assignments and documents the exclusion set', () => {
      const sample = '# COMMENT_KEY=ignored\n\nREAL_KEY=kept\n  # INDENTED_KEY=ignored\n';
      expect(parseEnvAssignments(sample)).toEqual({ REAL_KEY: 'kept' });
      expect([...CLI_ENV_EXCLUSIONS]).toEqual(['FEISHU_ALLOW_LOOPBACK_PLAIN_WS']);

      const env = parseEnvAssignments(read(ENV_EXAMPLE));
      expect(env.BRIDGE_STATE_DIR).toBe('/var/lib/synodx-bridge');
      expect(env.SYNODX_BRIDGE_STATE_DIR).toBeUndefined();
    });

    it('never mentions SYNODX_BRIDGE_STATE_DIR anywhere under deploy/**', () => {
      for (const file of listDeployFiles(DEPLOY_DIR)) {
        expect(read(file), path.relative(REPO_ROOT, file)).not.toContain('SYNODX_BRIDGE_STATE_DIR');
      }
    });
  });

  describe('2. Runtime wiring parity', () => {
    const env = parseEnvAssignments(read(ENV_EXAMPLE));

    it('resolves bridge env defaults directly from deploy/.env.example', () => {
      const defaults = resolveBridgeEnvDefaults(env);
      expect(defaults.stateDir).toBe(env.BRIDGE_STATE_DIR);
      expect(defaults.localSynodxUrl).toBe(env.SYNODX_LOCAL_URL);
      expect(defaults.explicitHostId).toBe(env.SYNODX_HOST_ID);
      expect(defaults.relayWsUrl).toBe(env.RELAY_WS_URL);
      expect(defaults.pwaBaseUrl).toBe(env.PWA_BASE_URL);
    });

    it('resolves relay CLI config directly from deploy/.env.example with exact values', () => {
      const config = resolveRelayCliConfig(env);
      expect(config.host).toBe(env.RELAY_HOST);
      expect(config.port).toBe(Number(env.RELAY_PORT));
      expect(config.hostSecret).toBe(env.RELAY_HOST_SECRET);
      expect(config.previousHostSecret).toBeUndefined();
      expect(config.ticketSecret).toBe(env.RELAY_TICKET_SECRET);
      expect(config.previousTicketSecret).toBeUndefined();
      expect(config.pwaDistDir).toBe(env.PWA_DIST_DIR);
      expect(config.enableWeComEgress).toBe(false);
      expect(config.drainTimeoutMs).toBe(Number(env.RELAY_DRAIN_TIMEOUT_MS));
      expect(config.maxHosts).toBe(Number(env.RELAY_MAX_HOSTS));
      expect(config.maxClientsPerHost).toBe(Number(env.RELAY_MAX_CLIENTS_PER_HOST));
      expect(config.upgradeRatePerSec).toBe(Number(env.RELAY_UPGRADE_RATE_PER_SEC));
      expect(config.upgradeBurst).toBe(Number(env.RELAY_UPGRADE_BURST));
      expect(config.frameRatePerSec).toBe(Number(env.RELAY_FRAME_RATE_PER_SEC));
      expect(config.frameBurst).toBe(Number(env.RELAY_FRAME_BURST));
      expect(config.egressRatePerSec).toBe(Number(env.RELAY_EGRESS_RATE_PER_SEC));
      expect(config.egressBurst).toBe(Number(env.RELAY_EGRESS_BURST));
      expect(config.trustedProxies).toEqual([]);
    });

    it('parses RELAY_TRUSTED_PROXIES cleanly through resolveRelayCliConfig', () => {
      const config = resolveRelayCliConfig({
        ...env,
        RELAY_TRUSTED_PROXIES: '10.0.0.0/8, 127.0.0.1',
      });
      expect(config.trustedProxies).toEqual(['10.0.0.0/8', '127.0.0.1']);
    });
  });

  describe('3. deploy/docker-compose.relay.yml contract', () => {
    const compose = read(COMPOSE_FILE);

    it('preserves the hardened runtime constraints and external proxy network', () => {
      expect(compose).toMatch(/^\s*read_only:\s*true\s*$/m);
      expect(compose).toMatch(/^\s*mem_limit:\s*128m\s*$/m);
      expect(compose).toMatch(/^\s*cpus:\s*0\.25\s*$/m);
      expect(compose).toMatch(/^\s*restart:\s*unless-stopped\s*$/m);
      expect(compose).toMatch(/^\s*stop_grace_period:\s*10s\s*$/m);
      expect(compose).toMatch(/^\s*external:\s*true\s*$/m);
      expect(compose).toMatch(/^\s*-\s*proxy_network\s*$/m);
      // Zero host port exposure (multiline and inline).
      expect(compose).not.toMatch(/^\s*ports:\s*$/m);
      expect(hasPublishedComposePorts(compose)).toBe(false);
    });

    it('declares the /health healthcheck with expected timings', () => {
      expect(compose).toMatch(/^\s*healthcheck:\s*$/m);
      expect(compose).toMatch(/^\s*test:.*\/health/m);
      expect(compose).toMatch(/^\s*interval:\s*30s\s*$/m);
      expect(compose).toMatch(/^\s*timeout:\s*5s\s*$/m);
      expect(compose).toMatch(/^\s*retries:\s*3\s*$/m);
      expect(compose).toMatch(/^\s*start_period:\s*10s\s*$/m);
    });

    it('passes through all 10 S5 Relay env vars', () => {
      for (const key of S5_RELAY_ENV_KEYS) {
        expect(compose, key).toMatch(
          new RegExp(`^\\s*${key}:\\s*\\$\\{${key}:-`, 'm'),
        );
      }
    });
  });

  describe('4. Daemon templates & hygiene', () => {
    it('declares the systemd unit with restart and sandboxing settings', () => {
      const unit = read(SYSTEMD_FILE);
      expect(unit).toMatch(/^\[Unit\]/m);
      expect(unit).toMatch(/^\[Service\]/m);
      expect(unit).toMatch(/^\[Install\]/m);
      for (const line of [
        'Restart=on-failure',
        'RestartSec=5',
        'NoNewPrivileges=true',
        'EnvironmentFile=',
        'ReadWritePaths=/var/lib/synodx-bridge',
        'ExecStart=/usr/bin/node /opt/synodx-remote/packages/bridge/dist/cli.js run',
      ]) {
        expect(unit).toContain(line);
      }
    });

    it('declares a valid launchd plist with BRIDGE_STATE_DIR and KeepAlive', () => {
      const plist = read(LAUNCHD_FILE);
      expect(plist).toMatch(/^<\?xml version="1\.0" encoding="UTF-8"\?>/);
      expect(plist).toContain('<!DOCTYPE plist');
      expect(plist).toContain('<plist version="1.0">');
      expect(plist).toContain('</plist>');
      expect(plist).toContain('<string>io.synodx.bridge</string>');
      expect(plist).toContain('BRIDGE_STATE_DIR');
      expect(plist).toMatch(/<key>KeepAlive<\/key>\s*<true\/>/);
      expect(plist).toContain('/var/log/synodx/');
      expect(plist).toContain('run');
    });

    it('declares a parameterized Windows scheduled-task installer', () => {
      const ps1 = read(WINDOWS_FILE);
      expect(ps1).toContain('param(');
      expect(ps1).toContain('BRIDGE_STATE_DIR');
      expect(ps1).toContain('Register-ScheduledTask');
      expect(ps1).toContain('packages\\bridge\\dist\\cli.js');
      expect(ps1).toContain('RestartCount');
    });

    it('keeps every file under deploy/** free of personal paths, domains, secrets, and bad env names', () => {
      const files = listDeployFiles(DEPLOY_DIR);
      expect(files.length).toBeGreaterThanOrEqual(6);

      const allowedHosts = new Set([
        'your-domain.example.com',
        'registry.npmjs.org',
        'www.apple.com',
        'localhost',
        '127.0.0.1',
        'synodx_relay',
      ]);
      const realSecretPatterns = [
        /\bsk-[A-Za-z0-9_-]{16,}/,
        /\bghp_[A-Za-z0-9]{20,}/,
        /\bcli_[a-z0-9]{16,}/,
        /\bAKIA[0-9A-Z]{16}/,
        /\bxox[baprs]-[A-Za-z0-9-]{10,}/,
        /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\./,
      ];

      for (const file of files) {
        const label = path.relative(REPO_ROOT, file);
        const content = read(file);

        // No personal user paths or local workspace paths.
        expect(content, label).not.toMatch(/[A-Za-z]:\\Users\\/i);
        expect(content, label).not.toMatch(/\/Users\//);
        expect(content, label).not.toMatch(/[dD]:\\project\\/);
        expect(content, label).not.toContain('SYNODX_BRIDGE_STATE_DIR');

        // Every URL host must be a known generic placeholder or infrastructure endpoint.
        for (const match of content.matchAll(/\b(?:https?|wss?):\/\/([^\s"'<>]+)/g)) {
          const host = /^([A-Za-z0-9._-]+)/.exec(match[1]!)?.[1]?.toLowerCase() ?? '';
          expect(allowedHosts.has(host) || host.endsWith('.example.com'), `${label}: ${host}`).toBe(
            true,
          );
        }

        // No real secret / key / token patterns.
        for (const pattern of realSecretPatterns) {
          expect(content, label).not.toMatch(pattern);
        }
      }
    });
  });

  describe('5. REVIEW-1 R1 remediation', () => {
    it('REV-001: launchd loads an access-controlled env file before the CLI and embeds no secrets', () => {
      const plist = read(LAUNCHD_FILE);
      expect(plist).toContain('--env-file=/etc/synodx/bridge.env');
      expect(plist).toMatch(/chmod 600/);
      const programArgs = /<key>ProgramArguments<\/key>\s*<array>([\s\S]*?)<\/array>/.exec(plist)?.[1] ?? '';
      const args = [...programArgs.matchAll(/<string>([^<]*)<\/string>/g)].map((match) => match[1]!);
      expect(args[0]).toBe('/usr/local/bin/node');
      const envFileIdx = args.findIndex((arg) => arg.startsWith('--env-file='));
      const cliIdx = args.findIndex((arg) => arg.includes('packages/bridge/dist/cli.js'));
      expect(envFileIdx).toBeGreaterThan(0);
      expect(cliIdx).toBeGreaterThan(envFileIdx);
      expect(args).toContain('run');
      expect(findSecretHygieneViolations(plist)).toEqual([]);
    });

    it('REV-002: Windows task never persists machine-wide secrets and loads env at task runtime', () => {
      const ps1 = read(WINDOWS_FILE);
      expect(ps1).toContain('Test-Path -LiteralPath $EnvFile');
      expect(ps1).toContain('RELAY_HOST_SECRET');
      expect(ps1).toContain('RELAY_WS_URL');
      expect(ps1).toContain('--env-file=');
      expect(ps1).toContain('--state-dir');
      expect(ps1).toContain('util.parseEnv');
      expect(ps1).toMatch(/\$NodeExe\s+-e\s+\$nodeValidateScript/);
      expect(ps1).not.toMatch(/SetEnvironmentVariable|\[Environment\]::SetEnvironmentVariable/i);
      expect(findSecretHygieneViolations(ps1)).toEqual([]);
    });

    it('REV-003: all deploy/** assignments pass secret hygiene', () => {
      const files = listDeployFiles(DEPLOY_DIR);
      expect(files.length).toBeGreaterThanOrEqual(6);
      for (const file of files) {
        expect(findSecretHygieneViolations(read(file)), path.relative(REPO_ROOT, file)).toEqual([]);
      }
    });

    it('REV-003: rejects hardcoded secret/token literals in assignments (negative fixtures)', () => {
      expect(
        findSecretHygieneViolations('RELAY_HOST_SECRET=a1b2c3d4e5f60718293a4b5c6d7e8f90'),
      ).toEqual(['RELAY_HOST_SECRET=a1b2c3d4e5f60718293a4b5c6d7e8f90']);
      expect(
        findSecretHygieneViolations('FEISHU_APP_SECRET=9f8e7d6c5b4a39281716151413121110'),
      ).toEqual(['FEISHU_APP_SECRET=9f8e7d6c5b4a39281716151413121110']);
      expect(
        findSecretHygieneViolations('YAML:\n  WECOM_CORP_SECRET: a1b2c3d4e5f60718293a4b5c6d7e8f90'),
      ).toEqual(['WECOM_CORP_SECRET: a1b2c3d4e5f60718293a4b5c6d7e8f90']);
      // Explicit placeholders, empty values, and Compose interpolation remain allowed.
      expect(
        findSecretHygieneViolations(
          [
            'RELAY_HOST_SECRET=',
            'RELAY_HOST_SECRET=replace-with-strong-random-host-secret',
            'FEISHU_APP_SECRET=example-app-secret',
            'WECOM_CORP_SECRET=changeme',
            'SYNODX_DEVICE_TOKEN=your-device-token',
            'FEISHU_VERIFICATION_TOKEN=<verification-token>',
            'RELAY_TICKET_SECRET: ${RELAY_TICKET_SECRET:?RELAY_TICKET_SECRET is required}',
          ].join('\n'),
        ),
      ).toEqual([]);
    });

    it('REV-004: rejects both multiline and inline published compose ports (negative fixtures)', () => {
      const multiline = [
        'services:',
        '  synodx_relay:',
        '    image: node:24-alpine',
        '    ports:',
        '      - "8790:8790"',
      ].join('\n');
      const inline = [
        'services:',
        '  synodx_relay:',
        '    image: node:24-alpine',
        '    ports: ["8790:8790"]',
      ].join('\n');
      expect(hasPublishedComposePorts(multiline)).toBe(true);
      expect(hasPublishedComposePorts(inline)).toBe(true);
      expect(hasPublishedComposePorts('# ports: ["8790:8790"]\n#   - "8790:8790"')).toBe(false);
      expect(hasPublishedComposePorts(read(COMPOSE_FILE))).toBe(false);
    });
  });

  describe('6. REVIEW-1 R3 final audit remediation', () => {
    const plist = read(LAUNCHD_FILE);
    const ps1 = read(WINDOWS_FILE);

    it('REV-001: plist is standards-compliant XML with zero double hyphens inside comments', () => {
      expect(findXmlCommentViolations(plist)).toEqual([]);
      expect(() => parseStrictXml(plist)).not.toThrow();
      // Structural <plist>/<dict>/<key>/<value> validation.
      const dict = parsePlistRoot(plist);
      const keys: string[] = [];
      for (let i = 0; i < dict.children.length; i += 2) {
        keys.push(dict.children[i]!.text.trim());
      }
      expect(keys).toContain('ProgramArguments');
      expect(keys).toContain('EnvironmentVariables');
      expect(keys).toContain('KeepAlive');
      // The env-file flag lives ONLY inside <array><string>, never inside a comment.
      expect(extractXmlComments(plist).join('\n')).not.toContain('--');
      expect(plist).toContain('<string>--env-file=/etc/synodx/bridge.env</string>');
    });

    it('REV-001: strict XML checker rejects `--` in comments and malformed structures (negative fixtures)', () => {
      expect(findXmlCommentViolations('<!-- --env-file --><plist/>')).toHaveLength(1);
      expect(() => parseStrictXml('<!-- --env-file --><plist/>')).toThrow(/double hyphens/);
      expect(findXmlCommentViolations(read(LAUNCHD_FILE).replace('env-file flag', '--env-file flag')))
        .toHaveLength(1);
      expect(() => parseStrictXml('<plist><dict><key>A</key></dict>')).toThrow();
      expect(() => parseStrictXml('<plist><dict><key>A</key><string>x</string></wrong></plist>'))
        .toThrow(/Mismatched end tag/);
      expect(() => parseStrictXml('<plist version="1.0"><dict><key>A</key><string>a & b</string></dict></plist>'))
        .toThrow(/ampersand/);
      // Single-root enforcement: reject 0 and >1 top-level document elements.
      expect(() => parseStrictXml('<!-- only a comment -->')).toThrow(
        /exactly one top-level XML document element/,
      );
      expect(() => parseStrictXml('<plist><dict/></plist><extra/>')).toThrow(
        /exactly one top-level XML document element/,
      );
      // Optional cross-check against Python stdlib's strict XML parser when available.
      // Gate ONLY on interpreter availability; never gate assertions on py.status === 0.
      const pyAvail = spawnSync('python', ['--version'], { encoding: 'utf8' });
      if (!pyAvail.error && pyAvail.status === 0) {
        const pyCheck = (input: string) =>
          spawnSync(
            'python',
            ['-c', 'import sys, xml.etree.ElementTree as ET; ET.fromstring(sys.stdin.read())'],
            { input, encoding: 'utf8' },
          );
        const py = pyCheck(plist);
        expect(py.status).toBe(0);
        const negPy = pyCheck('<!-- --env-file --><plist/>');
        expect(negPy.status).not.toBe(0);
        const multiRootPy = pyCheck('<plist><dict/></plist><extra/>');
        expect(multiRootPy.status).not.toBe(0);
      }
    });

    it('REV-002: env file permissions prescribe LaunchAgent account ownership, never root-only 600', () => {
      const comments = extractXmlComments(plist).join('\n');
      expect(comments).toMatch(/LaunchAgent/i);
      expect(comments).toMatch(/chmod 600/);
      expect(comments).toMatch(/owned by the LaunchAgent user account/i);
      expect(comments).not.toMatch(/owned by root|root-only/i);
    });

    it('REV-003: EnvironmentVariables contains only BRIDGE_STATE_DIR, never shadowing --env-file values', () => {
      expect(plistDictEntryKeys(plist, 'EnvironmentVariables')).toEqual(['BRIDGE_STATE_DIR']);
      for (const key of ['RELAY_WS_URL', 'PWA_BASE_URL', 'RELAY_HOST_SECRET']) {
        expect(plistDictEntryKeys(plist, 'EnvironmentVariables')).not.toContain(key);
      }
      expect(extractXmlComments(plist).join(' ').replace(/\s+/g, ' ')).toMatch(
        /all secrets and endpoints come from the env file/i,
      );
    });

    it('REV-004: Windows installer delegates $EnvFile validation to util.parseEnv via $NodeExe', () => {
      expect(ps1).toContain('require(\'node:util\')');
      expect(ps1).toContain('parseEnv');
      expect(ps1).toContain('util.parseEnv');
      expect(ps1).toContain('fs.readFileSync');
      expect(ps1).toMatch(/\$NodeExe\s+-e\s+\$nodeValidateScript\s+\$EnvFile/);
      expect(ps1).toContain('$LASTEXITCODE');
      expect(ps1).not.toContain('$envValues');
      expect(ps1).not.toMatch(/SetEnvironmentVariable|\[Environment\]::SetEnvironmentVariable/i);
      expect(ps1).toContain('--env-file=');
      expect(ps1).toContain('--state-dir');
      expect(ps1).not.toMatch(/[A-Za-z]:\\Users\\/i);
    });

    it('REV-004: util.parseEnv validation rejects pending/quoted-empty/placeholder secrets (negative fixtures)', () => {
      expect(findEnvValidationErrors('RELAY_HOST_SECRET= # pending\nRELAY_WS_URL=wss://relay.synodx.internal/ws'))
        .toEqual(['RELAY_HOST_SECRET']);
      expect(findEnvValidationErrors('RELAY_HOST_SECRET=""\nRELAY_WS_URL=wss://relay.synodx.internal/ws'))
        .toEqual(['RELAY_HOST_SECRET']);
      expect(findEnvValidationErrors("RELAY_HOST_SECRET=''\nRELAY_WS_URL=wss://relay.synodx.internal/ws"))
        .toEqual(['RELAY_HOST_SECRET']);
      expect(findEnvValidationErrors('RELAY_HOST_SECRET=replace-with-strong-random-host-secret\nRELAY_WS_URL=wss://your-domain.example.com/ws'))
        .toEqual(['RELAY_HOST_SECRET', 'RELAY_WS_URL']);
      expect(findEnvValidationErrors('')).toEqual(['RELAY_HOST_SECRET', 'RELAY_WS_URL']);
      // Valid non-placeholder env file passes.
      expect(
        findEnvValidationErrors(
          [
            '# bridge env',
            'RELAY_HOST_SECRET=a1b2c3d4e5f60718293a4b5c6d7e8f90',
            'RELAY_WS_URL=wss://relay.synodx.internal/synodx-relay/ws',
          ].join('\n'),
        ),
      ).toEqual([]);
    });

    it('REV-005: rejects secret literals in plist <key>/<string> pairs and Compose default fallbacks', () => {
      const plistFixture = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<plist version="1.0"><dict>',
        '  <key>RELAY_HOST_SECRET</key>',
        '  <string>a1b2c3d4e5f60718293a4b5c6d7e8f90</string>',
        '</dict></plist>',
      ].join('\n');
      expect(findSecretHygieneViolations(plistFixture)).toEqual([
        '<key>RELAY_HOST_SECRET</key><string>a1b2c3d4e5f60718293a4b5c6d7e8f90</string>',
      ]);
      expect(
        findSecretHygieneViolations(
          'RELAY_HOST_SECRET: ${RELAY_HOST_SECRET:-a1b2c3d4e5f60718293a4b5c6d7e8f90}',
        ),
      ).toEqual(['RELAY_HOST_SECRET: ${RELAY_HOST_SECRET:-a1b2c3d4e5f60718293a4b5c6d7e8f90}']);
      expect(
        findSecretHygieneViolations(
          'RELAY_HOST_SECRET: ${RELAY_HOST_SECRET-a1b2c3d4e5f60718293a4b5c6d7e8f90}',
        ),
      ).toEqual(['RELAY_HOST_SECRET: ${RELAY_HOST_SECRET-a1b2c3d4e5f60718293a4b5c6d7e8f90}']);
      // Safe forms remain allowed: empty, placeholders, ${VAR}, ${VAR:?required message}.
      expect(
        findSecretHygieneViolations(
          [
            '<key>RELAY_HOST_SECRET</key><string></string>',
            '<key>RELAY_HOST_SECRET</key><string>replace-with-strong-random-host-secret</string>',
            'RELAY_HOST_SECRET: ${RELAY_HOST_SECRET}',
            'RELAY_HOST_SECRET: ${RELAY_HOST_SECRET:?RELAY_HOST_SECRET is required}',
          ].join('\n'),
        ),
      ).toEqual([]);
    });
  });

  describe('7. REVIEW-1 R4 final test polish', () => {
    it('REV-002: executes the exact $nodeValidateScript here-string shipped in install-bridge-task.ps1.example', () => {
      const ps1 = read(WINDOWS_FILE);
      const extracted = /^\$nodeValidateScript\s*=\s*@'\r?\n([\s\S]*?)\r?\n'@\s*$/m.exec(ps1)?.[1];
      expect(extracted).toBeDefined();
      expect(extracted!.trim().length).toBeGreaterThan(0);
      const extractedScript = extracted!;

      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'synodx-validate-'));
      try {
        const runValidator = (content: string | null) => {
          const envFile = path.join(tmpDir, 'bridge.env');
          if (content === null) fs.rmSync(envFile, { force: true });
          else fs.writeFileSync(envFile, content, 'utf8');
          return spawnSync(process.execPath, ['-e', extractedScript, envFile], { encoding: 'utf8' });
        };

        // Comment-only, double-quoted empty, single-quoted empty, missing, and placeholder
        // secrets fail closed on RELAY_HOST_SECRET with a valid non-placeholder endpoint.
        for (const content of [
          'RELAY_HOST_SECRET= # pending\nRELAY_WS_URL=wss://relay.synodx.internal/ws\n',
          'RELAY_HOST_SECRET=""\nRELAY_WS_URL=wss://relay.synodx.internal/ws\n',
          "RELAY_HOST_SECRET=''\nRELAY_WS_URL=wss://relay.synodx.internal/ws\n",
          'RELAY_WS_URL=wss://relay.synodx.internal/ws\n',
          'RELAY_HOST_SECRET=replace-with-strong-random-host-secret\nRELAY_WS_URL=wss://relay.synodx.internal/ws\n',
        ]) {
          const res = runValidator(content);
          expect(res.status).toBe(1);
          expect(res.stderr).toContain('RELAY_HOST_SECRET');
        }
        // Valid secret with an invalid/placeholder endpoint fails closed on RELAY_WS_URL.
        const badEndpoint = runValidator(
          'RELAY_HOST_SECRET=prod_valid_secret_value_0123456789\nRELAY_WS_URL=wss://relay.example.com/ws\n',
        );
        expect(badEndpoint.status).toBe(1);
        expect(badEndpoint.stderr).toContain('RELAY_WS_URL');
        // Valid non-placeholder secret and endpoint pass (endpoint avoids the "example" placeholder pattern).
        expect(
          runValidator(
            'RELAY_HOST_SECRET=prod_valid_secret_value_0123456789\nRELAY_WS_URL=wss://relay.synodx.internal/ws\n',
          ).status,
        ).toBe(0);
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });
  });

  describe('8. S6 env ownership & template parity', () => {
    const compose = read(COMPOSE_FILE);
    const env = parseEnvAssignments(read(ENV_EXAMPLE));

    it('passes through all 7 S6 Relay env vars and resolves them via resolveRelayCliConfig', () => {
      for (const key of S6_RELAY_ENV_KEYS) {
        expect(compose, key).toMatch(new RegExp(`^\\s*${key}:\\s*\\$\\{${key}:-`, 'm'));
      }

      // Default disabled config from deploy/.env.example resolves cleanly.
      const disabled = resolveRelayCliConfig(env);
      expect(disabled.enableWeComCallback).toBe(false);
      expect(disabled.wecomCallbackHostId).toBeUndefined();
      expect(disabled.wecomCallbackTimeoutMs).toBe(Number(env.RELAY_WECOM_CALLBACK_TIMEOUT_MS));
      expect(disabled.wecomAllowedPwaOrigins).toEqual([]);
      expect(disabled.wecomEgressTimeoutMs).toBe(Number(env.RELAY_WECOM_EGRESS_TIMEOUT_MS));
      expect(disabled.callbackRatePerSec).toBe(Number(env.RELAY_CALLBACK_RATE_PER_SEC));
      expect(disabled.callbackBurst).toBe(Number(env.RELAY_CALLBACK_BURST));

      // Enabled config resolves cleanly with a valid host id and allowed PWA origin.
      const enabled = resolveRelayCliConfig({
        ...env,
        ENABLE_WECOM_CALLBACK: 'true',
        RELAY_WECOM_CALLBACK_HOST_ID: 'pc-home',
        RELAY_WECOM_ALLOWED_PWA_ORIGINS: 'https://your-domain.example.com',
        RELAY_WECOM_CALLBACK_TIMEOUT_MS: '2500',
        RELAY_WECOM_EGRESS_TIMEOUT_MS: '9000',
        RELAY_CALLBACK_RATE_PER_SEC: '12',
        RELAY_CALLBACK_BURST: '45',
      });
      expect(enabled.enableWeComCallback).toBe(true);
      expect(enabled.wecomCallbackHostId).toBe('pc-home');
      expect(enabled.wecomCallbackTimeoutMs).toBe(2500);
      expect(enabled.wecomAllowedPwaOrigins).toEqual(['https://your-domain.example.com']);
      expect(enabled.wecomEgressTimeoutMs).toBe(9000);
      expect(enabled.callbackRatePerSec).toBe(12);
      expect(enabled.callbackBurst).toBe(45);
    });

    it('matches exact Compose fallbacks for all 7 S6 Relay vars to deploy/.env.example', () => {
      for (const key of S6_RELAY_ENV_KEYS) {
        const pattern = new RegExp(`^\\s*${key}:\\s*\\$\\{${key}:-(.*)\\}\\s*$`, 'm');
        const match = pattern.exec(compose);
        expect(match, key).not.toBeNull();
        expect(match![1], key).toBe(env[key] ?? '');
      }
    });

    it('resolves each S6 Relay var for absent, empty, and explicit values and rejects burst 0', () => {
      const absentEnv: NodeJS.ProcessEnv = { ...env };
      for (const key of S6_RELAY_ENV_KEYS) delete absentEnv[key];
      const absent = resolveRelayCliConfig(absentEnv);
      expect(absent.enableWeComCallback).toBe(false);
      expect(absent.wecomCallbackHostId).toBeUndefined();
      expect(absent.wecomCallbackTimeoutMs).toBe(3000);
      expect(absent.wecomAllowedPwaOrigins).toEqual([]);
      expect(absent.wecomEgressTimeoutMs).toBe(8000);
      expect(absent.callbackRatePerSec).toBe(10);
      expect(absent.callbackBurst).toBe(30);

      const emptyEnv: NodeJS.ProcessEnv = { ...env };
      for (const key of S6_RELAY_ENV_KEYS) emptyEnv[key] = '';
      const empty = resolveRelayCliConfig(emptyEnv);
      expect(empty.enableWeComCallback).toBe(false);
      expect(empty.wecomCallbackHostId).toBeUndefined();
      expect(empty.wecomCallbackTimeoutMs).toBe(3000);
      expect(empty.wecomAllowedPwaOrigins).toEqual([]);
      expect(empty.wecomEgressTimeoutMs).toBe(8000);
      expect(empty.callbackRatePerSec).toBe(10);
      expect(empty.callbackBurst).toBe(30);

      const explicit = resolveRelayCliConfig({
        ...env,
        ENABLE_WECOM_CALLBACK: 'true',
        RELAY_WECOM_CALLBACK_HOST_ID: 'pc-home',
        RELAY_WECOM_CALLBACK_TIMEOUT_MS: '2500',
        RELAY_WECOM_ALLOWED_PWA_ORIGINS: 'https://your-domain.example.com',
        RELAY_WECOM_EGRESS_TIMEOUT_MS: '9000',
        RELAY_CALLBACK_RATE_PER_SEC: '12',
        RELAY_CALLBACK_BURST: '45',
      });
      expect(explicit.enableWeComCallback).toBe(true);
      expect(explicit.wecomCallbackHostId).toBe('pc-home');
      expect(explicit.wecomCallbackTimeoutMs).toBe(2500);
      expect(explicit.wecomAllowedPwaOrigins).toEqual(['https://your-domain.example.com']);
      expect(explicit.wecomEgressTimeoutMs).toBe(9000);
      expect(explicit.callbackRatePerSec).toBe(12);
      expect(explicit.callbackBurst).toBe(45);

      expect(() => resolveRelayCliConfig({ ...env, RELAY_CALLBACK_BURST: '0' }))
        .toThrow('invalid_relay_callback_burst');
    });

    it('keeps all 10 Bridge-only S6 env vars strictly out of docker-compose.relay.yml', () => {
      for (const key of S6_BRIDGE_ONLY_ENV_KEYS) {
        expect(compose, key).not.toContain(key);
      }
    });

    it('documents host-only WebPush and WeCom callback env vars in all 3 OS templates with hygiene', () => {
      const templates: Array<[string, string]> = [
        ['systemd', read(SYSTEMD_FILE)],
        ['launchd', read(LAUNCHD_FILE)],
        ['windows', read(WINDOWS_FILE)],
      ];
      for (const [name, content] of templates) {
        for (const key of S6_BRIDGE_ONLY_ENV_KEYS) {
          expect(content, `${name}: ${key}`).toContain(key);
        }
        expect(findSecretHygieneViolations(content), name).toEqual([]);
      }
      for (const key of [
        'WEBPUSH_VAPID_PUBLIC_KEY',
        'WEBPUSH_VAPID_PRIVATE_KEY',
        'WEBPUSH_VAPID_SUBJECT',
        'WECOM_CORP_ID',
        'WECOM_ENABLE_INTERACTIVE_BUTTONS',
        'WECOM_CALLBACK_TOKEN',
        'WECOM_ENCODING_AES_KEY',
        'WECOM_USERID_BINDINGS_JSON',
        'WECOM_CALLBACK_DEADLINE_MS',
        'WECOM_MAX_SKEW_SEC',
      ]) {
        expect(env, key).toHaveProperty(key);
      }
    });

    it('keeps the launchd plist strict XML and locked to BRIDGE_STATE_DIR only', () => {
      const plist = read(LAUNCHD_FILE);
      expect(findXmlCommentViolations(plist)).toEqual([]);
      expect(() => parseStrictXml(plist)).not.toThrow();
      expect(plistDictEntryKeys(plist, 'EnvironmentVariables')).toEqual(['BRIDGE_STATE_DIR']);
    });

    it('rejects hardcoded S6 secret literals in assignments and plist pairs (negative fixtures)', () => {
      const literal = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';
      for (const key of [
        'WEBPUSH_VAPID_PRIVATE_KEY',
        'WECOM_CALLBACK_TOKEN',
        'WECOM_ENCODING_AES_KEY',
        'WECOM_USERID_BINDINGS_JSON',
      ]) {
        expect(findSecretHygieneViolations(`${key}=${literal}`)).toEqual([`${key}=${literal}`]);
      }
      const plistFixture = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<plist version="1.0"><dict>',
        '  <key>WECOM_ENCODING_AES_KEY</key>',
        `  <string>${literal}</string>`,
        '</dict></plist>',
      ].join('\n');
      expect(findSecretHygieneViolations(plistFixture)).toEqual([
        `<key>WECOM_ENCODING_AES_KEY</key><string>${literal}</string>`,
      ]);
      expect(findSecretHygieneViolations('WEBPUSH_VAPID_PRIVATE_KEY=\nWECOM_CALLBACK_TOKEN=\nWECOM_ENCODING_AES_KEY=\nWECOM_USERID_BINDINGS_JSON=')).toEqual([]);
    });
  });

  describe('9. S7 dual-secret rollover & blind vs optional WeCom egress modes', () => {
    const compose = read(COMPOSE_FILE);
    const env = parseEnvAssignments(read(ENV_EXAMPLE));

    it('declares S7 dual-secret env vars in deploy/.env.example and passes empty defaults in Compose', () => {
      for (const key of S7_RELAY_DUAL_SECRET_KEYS) {
        expect(Object.hasOwn(env, key), key).toBe(true);
        expect(env[key], key).toBe('');
        expect(compose, key).toMatch(new RegExp(`^\\s*${key}:\\s*\\$\\{${key}:-\\}\\s*$`, 'm'));
      }
      expect(findSecretHygieneViolations(compose)).toEqual([]);
      expect(findSecretHygieneViolations(read(ENV_EXAMPLE))).toEqual([]);
    });

    it('defaults to Zero-Knowledge Blind E2EE Mode (ENABLE_WECOM_EGRESS=false) in .env.example and Compose', () => {
      expect(env.ENABLE_WECOM_EGRESS).toBe('false');
      expect(compose).toMatch(/^\s*ENABLE_WECOM_EGRESS:\s*\$\{ENABLE_WECOM_EGRESS:-false\}\s*$/m);

      const blindConfig = resolveRelayCliConfig(env);
      expect(blindConfig.enableWeComEgress).toBe(false);
      expect(blindConfig.enableWeComCallback).toBe(false);
      expect(blindConfig.previousHostSecret).toBeUndefined();
      expect(blindConfig.previousTicketSecret).toBeUndefined();

      const startupLog = buildRelayStartupLog(blindConfig, { host: '0.0.0.0', port: 8790 });
      expect(startupLog).toMatchObject({
        ok: true,
        mode: 'zero_knowledge_blind_relay',
        wecom_egress: false,
        wecom_callback: false,
        dual_host_secret_active: false,
        dual_ticket_secret_active: false,
      });
    });

    it('supports Optional Fixed-IP WeCom Egress Mode (ENABLE_WECOM_EGRESS=true) without exposing host-only secrets', () => {
      const egressConfig = resolveRelayCliConfig({
        ...env,
        ENABLE_WECOM_EGRESS: 'true',
      });
      expect(egressConfig.enableWeComEgress).toBe(true);
      const startupLog = buildRelayStartupLog(egressConfig, { host: '0.0.0.0', port: 8790 });
      expect(startupLog.wecom_egress).toBe(true);

      // Host-only secrets remain strictly forbidden in docker-compose.relay.yml even when egress is enabled.
      for (const forbiddenKey of [
        'WECOM_CORP_ID',
        'WECOM_CORP_SECRET',
        'WECOM_CALLBACK_TOKEN',
        'WECOM_ENCODING_AES_KEY',
        'WEBPUSH_VAPID_PRIVATE_KEY',
        'FEISHU_APP_SECRET',
      ]) {
        expect(compose, forbiddenKey).not.toContain(forbiddenKey);
      }
    });

    it('resolves valid S7 dual-secret overlap windows and rejects invalid or hardcoded previous secrets', () => {
      const prevHost = 'previous-host-secret-rollover-0123456789';
      const prevTicket = 'previous-ticket-secret-rollover-9876543210';
      const rolloverConfig = resolveRelayCliConfig({
        ...env,
        RELAY_HOST_SECRET_PREVIOUS: prevHost,
        RELAY_TICKET_SECRET_PREVIOUS: prevTicket,
      });
      expect(rolloverConfig.previousHostSecret).toBe(prevHost);
      expect(rolloverConfig.previousTicketSecret).toBe(prevTicket);

      const startupLog = buildRelayStartupLog(rolloverConfig, { host: '0.0.0.0', port: 8790 });
      expect(startupLog.dual_host_secret_active).toBe(true);
      expect(startupLog.dual_ticket_secret_active).toBe(true);
      // Startup log must never echo secret material.
      const serialized = JSON.stringify(startupLog);
      expect(serialized).not.toContain(prevHost);
      expect(serialized).not.toContain(prevTicket);

      expect(() =>
        resolveRelayCliConfig({ ...env, RELAY_HOST_SECRET_PREVIOUS: 'too-short' }),
      ).toThrow('relay_previous_host_secret_too_short');
      expect(() =>
        resolveRelayCliConfig({ ...env, RELAY_HOST_SECRET_PREVIOUS: env.RELAY_HOST_SECRET }),
      ).toThrow('relay_previous_host_secret_matches_primary');
      expect(() =>
        resolveRelayCliConfig({ ...env, RELAY_TICKET_SECRET_PREVIOUS: env.RELAY_TICKET_SECRET }),
      ).toThrow('relay_previous_ticket_secret_matches_primary');

      // Secret hygiene rejects hardcoded literals on *_SECRET_PREVIOUS in .env and Compose defaults.
      const literal = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';
      expect(findSecretHygieneViolations(`RELAY_HOST_SECRET_PREVIOUS=${literal}`)).toEqual([
        `RELAY_HOST_SECRET_PREVIOUS=${literal}`,
      ]);
      expect(findSecretHygieneViolations(`RELAY_TICKET_SECRET_PREVIOUS=${literal}`)).toEqual([
        `RELAY_TICKET_SECRET_PREVIOUS=${literal}`,
      ]);
      expect(
        findSecretHygieneViolations(`RELAY_HOST_SECRET_PREVIOUS: \${RELAY_HOST_SECRET_PREVIOUS:-${literal}}`),
      ).toEqual([`RELAY_HOST_SECRET_PREVIOUS: \${RELAY_HOST_SECRET_PREVIOUS:-${literal}}`]);
      expect(
        findSecretHygieneViolations('RELAY_HOST_SECRET_PREVIOUS: ${RELAY_HOST_SECRET_PREVIOUS:-}'),
      ).toEqual([]);
    });
  });
});
