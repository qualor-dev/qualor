import { existsSync, readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

const COMPOSE_PATH = 'deploy/server/compose.yml';
const RAW_COMPOSE_URL = `https://raw.githubusercontent.com/qualor-dev/qualor/main/${COMPOSE_PATH}`;
const INSTALL_GUIDE_PATH = 'docs/guide/install-server.md';
const QUICK_START_PATH = 'docs/guide/quick-start.md';
const README_PATH = 'README.md';

interface ComposeFile {
  name?: string;
  services?: {
    server?: {
      image?: string;
      restart?: string;
      environment?: Record<string, string>;
      volumes?: string[];
      ports?: string[];
      read_only?: boolean;
      tmpfs?: string[];
      cap_drop?: string[];
      security_opt?: string[];
      stop_grace_period?: string;
      healthcheck?: {
        test?: string[];
        interval?: string;
        timeout?: string;
        start_period?: string;
        retries?: number;
      };
    };
  };
  volumes?: Record<string, unknown>;
}

const readLf = (file: string): string => readFileSync(file, 'utf8').replace(/\r\n/g, '\n');

function extractSection(markdown: string, heading: string): string {
  const level = /^(#+)\s/.exec(heading)?.[1]?.length;
  if (!level) throw new Error(`invalid heading: ${heading}`);
  const start = markdown.indexOf(`\n${heading}\n`);
  const offset = start >= 0 ? start + 1 : markdown.startsWith(`${heading}\n`) ? 0 : -1;
  if (offset < 0) throw new Error(`heading not found: ${heading}`);
  const rest = markdown.slice(offset + heading.length + 1);
  const next = new RegExp(`^#{1,${level}}\\s`, 'm').exec(rest);
  return next ? rest.slice(0, next.index) : rest;
}

function extractFencedBlocks(markdown: string, lang: string): string[] {
  const re = new RegExp(`^\`\`\`${lang}\\n([\\s\\S]*?)\\n\`\`\`$`, 'gm');
  return [...markdown.matchAll(re)].map((m) => m[1] ?? '');
}

describe('the canonical server compose template (deploy/server/compose.yml)', () => {
  it('matches the compose file shown in docs/guide/install-server.md byte-for-byte', () => {
    const template = readLf(COMPOSE_PATH);
    const guide = readLf(INSTALL_GUIDE_PATH);
    const section = extractSection(guide, '### The compose file');
    const blocks = extractFencedBlocks(section, 'yaml');
    expect(blocks).toHaveLength(1);
    expect(template).toBe(`${blocks[0]}\n`);
    expect(section).toContain('(../../deploy/server/compose.yml)');
  });

  it('defines the hardened single-container server with required secret and version guards', () => {
    const doc = parse(readLf(COMPOSE_PATH)) as ComposeFile;
    expect(doc.name).toBe('qualor');

    const server = doc.services?.server;
    expect(server).toBeDefined();
    expect(server?.image).toBe(
      '${QUALOR_IMAGE_PREFIX:-qualor}/server:${QUALOR_VERSION:?set QUALOR_VERSION in .env}',
    );
    expect(server?.image).not.toMatch(/:latest\b|:\d+\.\d+/);
    expect(server?.restart).toBe('unless-stopped');

    expect(server?.environment?.['QUALOR_SECRET_KEY']).toMatch(/^\$\{QUALOR_SECRET_KEY:\?/);
    expect(server?.environment?.['QUALOR_BOOTSTRAP_ADMIN_PASSWORD']).toMatch(
      /^\$\{QUALOR_BOOTSTRAP_ADMIN_PASSWORD:\?/,
    );

    expect(server?.volumes).toEqual([
      'data:/var/lib/qualor',
      'vulndb-cache:/var/cache/qualor/vulndb',
    ]);
    expect(server?.ports).toEqual(['${QUALOR_BIND_ADDRESS:-127.0.0.1}:${QUALOR_PORT:-8080}:8080']);
    expect(server?.read_only).toBe(true);
    expect(server?.tmpfs).toEqual(['/tmp']);
    expect(server?.cap_drop).toEqual(['ALL']);
    expect(server?.security_opt).toEqual(['no-new-privileges:true']);
    expect(server?.stop_grace_period).toBe('60s');
    expect(server?.healthcheck?.test?.join(' ')).toContain('http://127.0.0.1:8080/readyz');

    expect(Object.keys(doc.volumes ?? {})).toEqual(['data', 'vulndb-cache']);
  });

  it('is downloaded in one copy-pasteable Quick start block in README.md', () => {
    const repoPath = RAW_COMPOSE_URL.split('/main/')[1] ?? '';
    expect(repoPath).toBe(COMPOSE_PATH);
    expect(existsSync(repoPath)).toBe(true);

    const section = extractSection(readLf(README_PATH), '## Quick start');
    expect(section).toContain('`curl`');
    expect(section).toContain('`openssl`');
    expect(section).toContain('(deploy/server/compose.yml)');
    expect(section).toContain('(docs/guide/install-server.md)');

    const blocks = extractFencedBlocks(section, 'sh');
    expect(blocks).toHaveLength(1);
    const lines = (blocks[0] ?? '').split('\n');
    expect(lines[0]).toBe(`curl -fsSLO ${RAW_COMPOSE_URL}`);
    expect(blocks[0]).toContain('umask 077');
    expect(blocks[0]).toContain('QUALOR_VERSION=');
    expect(blocks[0]).toContain('QUALOR_SECRET_KEY=$(openssl rand -hex 32)');
    expect(blocks[0]).toContain('QUALOR_BOOTSTRAP_ADMIN_PASSWORD=$(openssl rand -hex 16)');
    expect(blocks[0]).toContain('docker compose up -d');
    expect(blocks[0]).toContain('docker compose ps');
  });

  it('is downloaded in one copy-pasteable Start the server block in docs/guide/quick-start.md', () => {
    const guide = readLf(QUICK_START_PATH);
    const intro = guide.slice(0, guide.indexOf('\n## '));
    expect(intro).toContain('`curl`');
    expect(intro).toContain('`openssl`');

    const section = extractSection(guide, '## 1. Start the server');
    expect(section).toContain('(./install-server.md#the-compose-file)');

    const blocks = extractFencedBlocks(section, 'sh');
    expect(blocks).toHaveLength(1);
    const lines = (blocks[0] ?? '').split('\n');
    expect(lines[0]).toBe('mkdir -p ~/qualor && cd ~/qualor');
    expect(lines[1]).toBe(`curl -fsSLO ${RAW_COMPOSE_URL}`);
    expect(blocks[0]).toContain('umask 077');
    expect(blocks[0]).toContain('QUALOR_VERSION=');
    expect(blocks[0]).toContain('QUALOR_SECRET_KEY=$(openssl rand -hex 32)');
    expect(blocks[0]).toContain('QUALOR_BOOTSTRAP_ADMIN_PASSWORD=$(openssl rand -hex 16)');
    expect(blocks[0]).toContain('docker compose up -d');
    expect(blocks[0]).toContain('docker compose ps');
    expect(blocks[0]).toContain('grep BOOTSTRAP .env');
  });
});
