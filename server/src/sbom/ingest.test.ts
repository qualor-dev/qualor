import { gzipSync } from 'node:zlib';
import type { SbomInventory, SbomRefusal } from '@qualor/shared';
import { bom, lib } from '@qualor/shared/test/sbom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AuditActorContext, AuditRecorder } from '../audit/recorder';
import type { Db } from '../db/client';
import { ProblemError } from '../http/problem';
import {
  labelTaken,
  parseSbomText,
  readSbomInventory,
  refusalProblem,
  storeSbomVersion,
} from './ingest';

const mocks = vi.hoisted(() => ({
  upsertVersion: vi.fn(),
  projectRefs: vi.fn(),
  monitoringOn: vi.fn(),
  enqueueRecheck: vi.fn(),
  requestMissingEcosystems: vi.fn(),
}));

vi.mock('../versions/store', () => ({
  upsertVersion: mocks.upsertVersion,
}));
vi.mock('../audit/refs', () => ({
  projectRefs: mocks.projectRefs,
}));
vi.mock('../vulnerabilities/targets', () => ({
  monitoringOn: mocks.monitoringOn,
}));
vi.mock('../vulnerabilities/recheck', () => ({
  enqueueRecheck: mocks.enqueueRecheck,
}));
vi.mock('../malicious/request', () => ({
  requestMissingEcosystems: mocks.requestMissingEcosystems,
}));

async function* chunks(...parts: Buffer[]): AsyncIterable<Buffer> {
  for (const part of parts) yield part;
}

describe('refusalProblem', () => {
  it('maps SBOM_TOO_LARGE to 413 and other codes to 422 with exact titles and 2000-char detail cap', () => {
    const tooLarge = refusalProblem({ code: 'SBOM_TOO_LARGE', message: 'x'.repeat(2500) });
    expect(tooLarge).toBeInstanceOf(ProblemError);
    expect(tooLarge.status).toBe(413);
    expect(tooLarge.code).toBe('SBOM_TOO_LARGE');
    expect(tooLarge.message).toBe('The SBOM is too large');
    expect(tooLarge.detail).toHaveLength(2000);

    const codes: [SbomRefusal['code'], string][] = [
      ['SBOM_INVALID', 'The SBOM cannot be read'],
      ['SBOM_FORMAT_UNSUPPORTED', 'The SBOM format is not supported'],
      ['SBOM_TOO_MANY_PACKAGES', 'The SBOM holds too many packages'],
      ['SBOM_MULTIPLE_OS', 'The SBOM describes more than one operating system'],
    ];
    for (const [code, title] of codes) {
      const p = refusalProblem({ code, message: 'detail text' });
      expect(p.status).toBe(422);
      expect(p.code).toBe(code);
      expect(p.message).toBe(title);
      expect(p.detail).toBe('detail text');
    }
  });
});

describe('labelTaken', () => {
  it('builds a 409 VERSION_LABEL_TAKEN problem naming the project key and label', () => {
    const problem = labelTaken('acme/shop', '1.4.0');
    expect(problem.status).toBe(409);
    expect(problem.code).toBe('VERSION_LABEL_TAKEN');
    expect(problem.message).toBe('A tag scan made this version');
    expect(problem.detail).toContain('version 1.4.0');
    expect(problem.detail).toContain('acme/shop-image');
  });
});

describe('parseSbomText and readSbomInventory', () => {
  const sampleBom = bom([lib('pkg:npm/left-pad@1.3.0')], {
    metadata: { component: { type: 'application', name: 'shop', version: '1.4.0' } },
  });

  it('parses valid CycloneDX text and throws ProblemError on invalid text', () => {
    const inv = parseSbomText(sampleBom);
    expect(inv.subjectVersion).toBe('1.4.0');
    expect(inv.entries).toHaveLength(1);

    expect(() => parseSbomText('<bom/>')).toThrowError(ProblemError);
    try {
      parseSbomText('<bom xmlns="http://cyclonedx.org/schema/bom/1.5"/>');
    } catch (err) {
      expect(err).toMatchObject({ status: 422, code: 'SBOM_FORMAT_UNSUPPORTED' });
    }
    try {
      parseSbomText('{}');
    } catch (err) {
      expect(err).toMatchObject({ status: 422, code: 'SBOM_INVALID' });
    }
  });

  it('reads and parses plain and gzipped streams', async () => {
    const plain = await readSbomInventory(chunks(Buffer.from(sampleBom)), false);
    expect(plain.entries).toHaveLength(1);

    const gzipped = await readSbomInventory(chunks(gzipSync(Buffer.from(sampleBom))), true);
    expect(gzipped.entries).toHaveLength(1);
  });
});

describe('storeSbomVersion', () => {
  const project = {
    id: '0190a6c2-0000-7000-8000-000000000001',
    key: 'acme/shop',
    name: 'Shop',
  };
  const actor: AuditActorContext = {
    actor: { type: 'user', userId: 'u1', username: 'alice', tokenId: null },
    ip: '127.0.0.1',
    userAgent: 'test',
  };
  const inventory: SbomInventory = {
    format: 'CycloneDX 1.6',
    subject: 'shop 1.4.0',
    subjectVersion: '1.4.0',
    distribution: null,
    entries: [
      {
        ecosystem: 'npm',
        name: 'left-pad',
        version: '1.3.0',
        path: 'package-lock.json',
        licenses: ['MIT'],
        direct: true,
        source: null,
        arch: null,
        modularityLabel: null,
      },
    ],
    osPackages: 0,
    skipped: { noPurl: 0, unsupportedType: 0, duplicate: 0 },
    warnings: [],
  };

  const tx = { kind: 'tx' };
  const db = {
    transaction: vi.fn(async (fn: (tx: unknown) => Promise<unknown>) => fn(tx)),
  } as unknown as Db;

  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('stores a new version, records audit when active, and enqueues recheck when monitored', async () => {
    const version = { id: 'v1', label: '1.4.0' };
    mocks.upsertVersion.mockResolvedValue({ version, previous: null });
    mocks.projectRefs.mockResolvedValue({
      project: { id: project.id, key: project.key },
      organization: { id: 'o1', key: 'acme' },
    });
    mocks.monitoringOn.mockResolvedValue(true);
    mocks.enqueueRecheck.mockResolvedValue(undefined);

    const audit: AuditRecorder = {
      active: () => true,
      record: vi.fn(async () => undefined),
      recordOrSkipWhenAnchorMalformed: vi.fn(async () => undefined),
    };

    const result = await storeSbomVersion({
      db,
      audit,
      actor,
      project,
      label: '1.4.0',
      inventory,
    });

    expect(result).toEqual({ version, created: true, monitored: true });
    expect(mocks.upsertVersion).toHaveBeenCalledWith(
      tx,
      expect.objectContaining({
        projectId: project.id,
        label: '1.4.0',
        source: 'sbom',
        tag: null,
        analysisId: null,
        sbom: { format: 'CycloneDX 1.6', subject: 'shop 1.4.0', distribution: null },
      }),
    );
    expect(audit.record).toHaveBeenCalledWith(tx, actor, [
      {
        action: 'project_version.sbom_uploaded',
        organization: { id: 'o1', key: 'acme' },
        project: { id: project.id, key: project.key },
        target: { type: 'project', id: project.id, label: project.name },
        details: {
          label: '1.4.0',
          format: 'CycloneDX 1.6',
          packages: 1,
          osPackages: 0,
          outcome: 'created',
        },
      },
    ]);
    expect(mocks.enqueueRecheck).toHaveBeenCalledWith(tx, { projectIds: [project.id] });
  });

  it('records replaced outcome when previous is non-null and skips audit/recheck when inactive/unmonitored', async () => {
    const version = { id: 'v1', label: '1.4.0' };
    mocks.upsertVersion.mockResolvedValue({ version, previous: 'sbom' });
    mocks.monitoringOn.mockResolvedValue(false);

    const audit: AuditRecorder = {
      active: () => false,
      record: vi.fn(async () => undefined),
      recordOrSkipWhenAnchorMalformed: vi.fn(async () => undefined),
    };

    const result = await storeSbomVersion({
      db,
      audit,
      actor,
      project,
      label: '1.4.0',
      inventory,
    });

    expect(result).toEqual({ version, created: false, monitored: false });
    expect(mocks.projectRefs).not.toHaveBeenCalled();
    expect(audit.record).not.toHaveBeenCalled();
    expect(mocks.enqueueRecheck).not.toHaveBeenCalled();
  });

  it('throws 409 VERSION_LABEL_TAKEN when upsertVersion returns taken', async () => {
    mocks.upsertVersion.mockResolvedValue('taken');
    const audit: AuditRecorder = {
      active: () => true,
      record: vi.fn(async () => undefined),
      recordOrSkipWhenAnchorMalformed: vi.fn(async () => undefined),
    };

    await expect(
      storeSbomVersion({
        db,
        audit,
        actor,
        project,
        label: '1.4.0',
        inventory,
      }),
    ).rejects.toMatchObject({ status: 409, code: 'VERSION_LABEL_TAKEN' });
    expect(audit.record).not.toHaveBeenCalled();
    expect(mocks.enqueueRecheck).not.toHaveBeenCalled();
  });
});
