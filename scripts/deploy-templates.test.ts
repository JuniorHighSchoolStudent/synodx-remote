import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { resolveBridgeEnvDefaults } from '../packages/bridge/src/cliCommands.js';
import { resolveRelayCliConfig } from '../packages/relay/src/cli.js';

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
  // Helper-call string literals: parsePositiveIntEnv(env, 'RELAY_MAX_HOSTS', ...)
  for (const match of content.matchAll(
    /\bparsePositiveIntEnv\(\s*env\s*,\s*['"]([A-Z][A-Z0-9_]*)['"]/g,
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
      expect(config.ticketSecret).toBe(env.RELAY_TICKET_SECRET);
      expect(config.pwaDistDir).toBe(env.PWA_DIST_DIR);
      expect(config.enableWeComEgress).toBe(true);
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
      // Zero host port exposure.
      expect(compose).not.toMatch(/^\s*ports:\s*$/m);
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
});
