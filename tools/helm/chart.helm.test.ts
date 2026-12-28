import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';
import {
  CHART_DIR,
  helmLint,
  helmNotes,
  helmTemplate,
  podSpecs,
  type K8sObject,
  type RenderResult,
} from './render';

const chart = parse(readFileSync(`${CHART_DIR}/Chart.yaml`, 'utf8')) as { appVersion: string };
const appVersion = chart.appVersion;
const MODES = ['embedded', 'external', 'bundled'] as const;

function render(files: string[], over: Record<string, unknown> = {}): K8sObject[] {
  const r: RenderResult = helmTemplate(files, over);
  if (!r.ok) throw new Error(r.error);
  return r.objects;
}
const kinds = (objects: K8sObject[]): string[] =>
  objects.map((o) => `${o.kind}/${o.metadata.name}`).sort();
function find(objects: K8sObject[], kind: string, name: string): K8sObject {
  const o = objects.find((x) => x.kind === kind && x.metadata.name === name);
  if (!o) throw new Error(`no ${kind}/${name} in ${kinds(objects).join(', ')}`);
  return o;
}
const server = (o: K8sObject) => o.spec?.template?.spec.containers.find((c) => c.name === 'server');
const env = (o: K8sObject, name: string) => server(o)?.env?.find((e) => e.name === name);
const EMBEDDED = ['ci/embedded-values.yaml'];

describe('helm lint (release.md §15 item 3)', () => {
  it.each(MODES)('passes --strict with ci/%s-values.yaml', (mode) => {
    const r = helmLint(`ci/${mode}-values.yaml`);
    expect(r.code, r.stdout + r.stderr).toBe(0);
  });
});

describe('database modes (release.md §6.2)', () => {
  it('embedded: one StatefulSet with its data claim, kept on uninstall, and an empty DATABASE_URL', () => {
    const objects = render(EMBEDDED);
    expect(kinds(objects)).toEqual([
      'Pod/qualor-test-ready',
      'Secret/qualor-secrets',
      'Service/qualor',
      'Service/qualor-headless',
      'ServiceAccount/qualor',
      'StatefulSet/qualor',
    ]);
    const sts = find(objects, 'StatefulSet', 'qualor');
    expect(sts.spec?.replicas).toBe(1);
    expect(sts.spec?.serviceName).toBe('qualor-headless');
    expect(sts.spec?.persistentVolumeClaimRetentionPolicy).toEqual({
      whenDeleted: 'Retain',
      whenScaled: 'Retain',
    });
    expect(sts.spec?.volumeClaimTemplates?.[0]?.metadata.name).toBe('data');
    expect(sts.spec?.volumeClaimTemplates?.[0]?.spec.resources.requests.storage).toBe('10Gi');
    expect(env(sts, 'DATABASE_URL')).toEqual({ name: 'DATABASE_URL', value: '' });
    expect(server(sts)?.volumeMounts).toContainEqual({
      name: 'data',
      mountPath: '/var/lib/qualor',
    });
  });

  it('external: a Deployment with DATABASE_URL from the named Secret, and no Secret of its own', () => {
    const objects = render(['ci/external-values.yaml']);
    const dep = find(objects, 'Deployment', 'qualor');
    expect(dep.spec?.replicas).toBe(2);
    expect(env(dep, 'DATABASE_URL')?.valueFrom?.secretKeyRef).toEqual({
      name: 'qualor-database',
      key: 'DATABASE_URL',
    });
    expect(env(dep, 'QUALOR_SECRET_KEY')?.valueFrom?.secretKeyRef).toEqual({
      name: 'qualor-secrets',
      key: 'QUALOR_SECRET_KEY',
    });
    expect(objects.some((o) => o.kind === 'Secret' || o.kind === 'StatefulSet')).toBe(false);
    expect(env(dep, 'QUALOR_PUBLIC_URL')?.value).toBe('https://qualor.example.test');
    expect(env(dep, 'QUALOR_TRUST_PROXY')?.value).toBe('1');
    // An empty setting is not set at all (the server's defaults apply).
    expect(env(dep, 'QUALOR_SCM_INTERNAL_HOSTS')).toBeUndefined();
    expect(env(dep, 'QUALOR_SSO_INTERNAL_HOSTS')).toBeUndefined();
    expect(env(dep, 'QUALOR_FORCE_PASSWORD_SIGN_IN')).toBeUndefined();
    expect(env(dep, 'QUALOR_TELEMETRY')).toBeUndefined();
    expect(server(dep)?.volumeMounts?.some((m) => m.mountPath === '/var/lib/qualor')).toBe(false);
  });

  it('single sign-on: ssoInternalHosts and forcePasswordSignIn become their variables', () => {
    const sts = find(
      render(EMBEDDED, {
        config: { ssoInternalHosts: 'keycloak.corp:8443', forcePasswordSignIn: true },
      }),
      'StatefulSet',
      'qualor',
    );
    expect(env(sts, 'QUALOR_SSO_INTERNAL_HOSTS')?.value).toBe('keycloak.corp:8443');
    expect(env(sts, 'QUALOR_FORCE_PASSWORD_SIGN_IN')?.value).toBe('true');
  });

  it('Jira: jiraInternalHosts becomes QUALOR_JIRA_INTERNAL_HOSTS, and nothing when empty (R23)', () => {
    const sts = find(
      render(EMBEDDED, { config: { jiraInternalHosts: 'jira.corp:8443' } }),
      'StatefulSet',
      'qualor',
    );
    expect(env(sts, 'QUALOR_JIRA_INTERNAL_HOSTS')?.value).toBe('jira.corp:8443');
    expect(
      env(find(render(EMBEDDED), 'StatefulSet', 'qualor'), 'QUALOR_JIRA_INTERNAL_HOSTS'),
    ).toBeUndefined();
  });

  it('config.telemetry: false becomes QUALOR_TELEMETRY=false', () => {
    const sts = find(render(EMBEDDED, { config: { telemetry: false } }), 'StatefulSet', 'qualor');
    expect(env(sts, 'QUALOR_TELEMETRY')?.value).toBe('false');
  });

  it('config.telemetry absent (a --reuse-values upgrade from 0.5) leaves telemetry on', () => {
    // null deletes the key from the merged values, as an old release's stored values lack it.
    const sts = find(render(EMBEDDED, { config: { telemetry: null } }), 'StatefulSet', 'qualor');
    expect(env(sts, 'QUALOR_TELEMETRY')).toBeUndefined();
  });

  it('bundled: PostgreSQL pinned by digest, and DATABASE_URL built from its password after it', () => {
    const objects = render(['ci/bundled-values.yaml']);
    const pg = find(objects, 'StatefulSet', 'qualor-postgres');
    expect(pg.spec?.template?.spec.containers[0]?.image).toBe(
      'postgres:18.7-alpine@sha256:160c9d77c84f677c94b26bd4756374f9e5a482a2d225b727776e4d8ad864bf58',
    );
    find(objects, 'Service', 'qualor-postgres');
    find(objects, 'Secret', 'qualor-postgres');
    const dep = find(objects, 'Deployment', 'qualor');
    const names = server(dep)?.env?.map((e) => e.name) ?? [];
    expect(names.indexOf('POSTGRES_PASSWORD')).toBeGreaterThan(-1);
    expect(names.indexOf('POSTGRES_PASSWORD')).toBeLessThan(names.indexOf('DATABASE_URL'));
    expect(env(dep, 'DATABASE_URL')?.value).toBe(
      'postgres://qualor:$(POSTGRES_PASSWORD)@qualor-postgres:5432/qualor',
    );
    const ingress = JSON.stringify(find(objects, 'Ingress', 'qualor').spec);
    expect(ingress).toContain('qualor.example.test');
    expect(ingress).toContain('qualor-tls');
  });
});

describe('the vulnerability database upload (plan 2a, R18)', () => {
  const UPLOAD = 'qualor-vulndb-upload';
  const PATH = '/api/v0/system/vulnerability-db/file';

  it('gets an Ingress of its own, also for the files below its path: 1g, no buffering, 300 s', () => {
    const objects = render(['ci/bundled-values.yaml']);
    const main = find(objects, 'Ingress', 'qualor');
    const upload = find(objects, 'Ingress', UPLOAD);
    expect(upload.metadata.annotations).toEqual({
      'nginx.ingress.kubernetes.io/proxy-body-size': '1g',
      'nginx.ingress.kubernetes.io/proxy-request-buffering': 'off',
      'nginx.ingress.kubernetes.io/proxy-read-timeout': '300',
    });
    // Everything else keeps the global 50m.
    expect(main.metadata.annotations?.['nginx.ingress.kubernetes.io/proxy-body-size']).toBe('50m');
    expect(upload.spec).toEqual({
      ingressClassName: 'nginx',
      tls: main.spec?.tls,
      rules: [
        {
          host: 'qualor.example.test',
          http: {
            paths: [
              {
                path: PATH,
                pathType: 'Prefix',
                backend: { service: { name: 'qualor', port: { name: 'http' } } },
              },
            ],
          },
        },
      ],
    });
  });

  it('takes vulnerabilityDatabase.uploadBodySize, and your annotations under its own three', () => {
    const upload = find(
      render(['ci/bundled-values.yaml'], {
        vulnerabilityDatabase: { uploadBodySize: '2g' },
        ingress: {
          annotations: {
            'nginx.ingress.kubernetes.io/whitelist-source-range': '10.0.0.0/8',
            'nginx.ingress.kubernetes.io/proxy-body-size': '80m',
          },
        },
      }),
      'Ingress',
      UPLOAD,
    );
    expect(upload.metadata.annotations).toMatchObject({
      'nginx.ingress.kubernetes.io/proxy-body-size': '2g',
      'nginx.ingress.kubernetes.io/whitelist-source-range': '10.0.0.0/8',
    });
  });

  it('leaves cert-manager annotations to the main Ingress and shares its TLS secret', () => {
    const objects = render(['ci/bundled-values.yaml'], {
      ingress: {
        annotations: {
          'cert-manager.io/cluster-issuer': 'letsencrypt',
          'cert-manager.io/issuer-kind': 'ClusterIssuer',
          'nginx.ingress.kubernetes.io/whitelist-source-range': '10.0.0.0/8',
        },
      },
    });
    const main = find(objects, 'Ingress', 'qualor');
    const upload = find(objects, 'Ingress', UPLOAD);
    // Two Ingresses asking cert-manager for one secret would fight over it.
    expect(Object.keys(main.metadata.annotations ?? {})).toEqual(
      expect.arrayContaining(['cert-manager.io/cluster-issuer', 'cert-manager.io/issuer-kind']),
    );
    expect(
      Object.keys(upload.metadata.annotations ?? {}).filter((k) =>
        k.startsWith('cert-manager.io/'),
      ),
    ).toEqual([]);
    expect(upload.metadata.annotations).toMatchObject({
      'nginx.ingress.kubernetes.io/whitelist-source-range': '10.0.0.0/8',
    });
    const tls = main.spec?.tls as { secretName?: string }[] | undefined;
    expect(tls?.[0]?.secretName).toBeTruthy();
    expect(upload.spec?.tls).toEqual(main.spec?.tls);
  });

  it('exists only with the main Ingress', () => {
    expect(kinds(render(EMBEDDED))).not.toContain(`Ingress/${UPLOAD}`);
    expect(kinds(render(EMBEDDED, { ingress: { enabled: true, host: 'q.example.test' } }))).toEqual(
      expect.arrayContaining(['Ingress/qualor', `Ingress/${UPLOAD}`]),
    );
  });
});

describe('security (release.md §6.4)', () => {
  it.each(MODES)('%s: every pod and container is locked down', (mode) => {
    const pods = podSpecs(render([`ci/${mode}-values.yaml`]));
    expect(pods.length).toBeGreaterThan(0);
    for (const { owner, spec } of pods) {
      expect(spec.automountServiceAccountToken, owner).toBe(false);
      expect(spec.enableServiceLinks, owner).toBe(false);
      expect(spec.securityContext, owner).toMatchObject({
        runAsNonRoot: true,
        seccompProfile: { type: 'RuntimeDefault' },
      });
      const tmp = spec.volumes?.find((v) => v.name === 'tmp');
      expect(tmp?.emptyDir?.sizeLimit, owner).toMatch(/^\d+Mi$/);
      for (const c of [...(spec.initContainers ?? []), ...spec.containers]) {
        expect(c.securityContext, `${owner} ${c.name}`).toEqual({
          allowPrivilegeEscalation: false,
          readOnlyRootFilesystem: true,
          capabilities: { drop: ['ALL'] },
        });
        expect(c.volumeMounts, `${owner} ${c.name}`).toContainEqual({
          name: 'tmp',
          mountPath: '/tmp',
        });
      }
    }
  });

  it('keeps the pod name stable and does not re-chown the data volume on every mount', () => {
    const sts = find(render(EMBEDDED), 'StatefulSet', 'qualor');
    expect(sts.kind).toBe('StatefulSet');
    expect(sts.spec?.template?.spec.securityContext).toMatchObject({
      runAsUser: 65532,
      runAsGroup: 65532,
      fsGroup: 65532,
      fsGroupChangePolicy: 'OnRootMismatch',
    });
  });

  it('probes /readyz at start-up for up to 150 s, then /readyz and /healthz, and waits 60 s on stop', () => {
    const sts = find(render(EMBEDDED), 'StatefulSet', 'qualor');
    const c = server(sts);
    expect(c?.startupProbe).toMatchObject({
      httpGet: { path: '/readyz' },
      periodSeconds: 5,
      failureThreshold: 30,
    });
    expect(c?.readinessProbe?.httpGet?.path).toBe('/readyz');
    expect(c?.livenessProbe?.httpGet?.path).toBe('/healthz');
    expect(sts.spec?.template?.spec.terminationGracePeriodSeconds).toBe(60);
  });
});

describe('images (release.md §6.3, ruling RE6)', () => {
  it('uses qualor/server at the app version by default, and repository@digest when a digest is set', () => {
    expect(server(find(render(EMBEDDED), 'StatefulSet', 'qualor'))?.image).toBe(
      `qualor/server:${appVersion}`,
    );
    const digest = `sha256:${'b'.repeat(64)}`;
    const pinned = render(EMBEDDED, { image: { digest, tag: 'ignored' } });
    expect(server(find(pinned, 'StatefulSet', 'qualor'))?.image).toBe(`qualor/server@${digest}`);
  });

  it('never renders a latest tag or an unpinned third-party image', () => {
    for (const mode of MODES) {
      const pods = podSpecs(render([`ci/${mode}-values.yaml`]));
      expect(pods.length, mode).toBeGreaterThan(0);
      for (const { spec } of pods) {
        for (const c of [...(spec.initContainers ?? []), ...spec.containers]) {
          expect(c.image).not.toMatch(/:latest(@|$)/);
          if (!c.image.startsWith('qualor/server'))
            expect(c.image).toMatch(/@sha256:[0-9a-f]{64}$/);
        }
      }
    }
  });
});

describe('secrets (release.md §6.4)', () => {
  it('restarts the pods when a chart-managed secret changes', () => {
    const sum = (o: K8sObject) => o.spec?.template?.metadata?.annotations?.['checksum/secret'];
    const a = find(render(EMBEDDED), 'StatefulSet', 'qualor');
    const other = { secrets: { secretKey: 'another-value-another-value-another-value' } };
    const b = find(render(EMBEDDED, other), 'StatefulSet', 'qualor');
    expect(sum(a)).toMatch(/^[0-9a-f]{64}$/);
    expect(sum(b)).not.toBe(sum(a));
  });
});

describe('render-time checks (release.md §6.5)', () => {
  function fails(files: string[], over: Record<string, unknown>): string {
    const r = helmTemplate(files, over);
    if (r.ok) throw new Error('rendered, but should have failed');
    return r.error;
  }

  it('fails embedded mode with more than one replica, naming external mode', () => {
    expect(fails(EMBEDDED, { replicaCount: 3 })).toContain(
      'database.mode=embedded runs one server per volume: set replicaCount to 1, or use database.mode=external',
    );
  });

  it('fails without secrets', () => {
    expect(fails([], {})).toContain(
      'set secrets.existingSecret, or both secrets.secretKey (32+ characters) and secrets.bootstrapAdminPassword (12+)',
    );
  });

  it('fails external mode without its database Secret', () => {
    expect(fails(EMBEDDED, { database: { mode: 'external' } })).toContain(
      'database.mode=external needs database.external.existingSecret (a Secret holding DATABASE_URL)',
    );
  });

  it('fails bundled mode without a password', () => {
    expect(fails(EMBEDDED, { database: { mode: 'bundled' } })).toContain(
      'database.mode=bundled needs database.bundled.existingSecret or database.bundled.password (hex)',
    );
  });

  it('fails an ingress without a host', () => {
    expect(fails(EMBEDDED, { ingress: { enabled: true } })).toContain(
      'ingress.enabled needs ingress.host',
    );
  });

  it('lets Helm enforce values.schema.json', () => {
    expect(fails(EMBEDDED, { config: { trustProxy: 'true' } })).toMatch(/schema/i);
  });
});

describe('the test hook (release.md §6.6)', () => {
  it('fetches /readyz of the Service from the server image', () => {
    const pod = find(render(EMBEDDED), 'Pod', 'qualor-test-ready');
    expect(pod.metadata.annotations?.['helm.sh/hook']).toBe('test');
    const c = pod.spec?.containers?.[0];
    expect(c?.image).toBe(`qualor/server:${appVersion}`);
    expect(c?.command?.join(' ')).toContain("fetch('http://qualor:8080/readyz')");
  });
});

describe('Helm global values (the Task 2 probe)', () => {
  it('renders with the global key Helm passes to every chart', () => {
    expect(kinds(render(EMBEDDED, { global: { imageRegistry: 'x' } }))).toContain(
      'StatefulSet/qualor',
    );
  });
});

describe('image refusals (release.md §2, §5)', () => {
  function fails(over: Record<string, unknown>, flags: string[] = []): string {
    const r = helmTemplate(EMBEDDED, over, flags);
    if (r.ok) throw new Error('rendered, but should have failed');
    return r.error;
  }
  const SKIP = ['--skip-schema-validation'];

  it('refuses a latest tag through the schema, and in the template when the schema is skipped', () => {
    expect(fails({ image: { tag: 'latest' } })).toMatch(/schema/i);
    expect(fails({ image: { tag: 'latest' } }, SKIP)).toContain(
      'image.tag latest is refused: set a release version, or image.digest',
    );
    expect(fails({ image: { tag: 'LATEST' } }, SKIP)).toContain('image.tag latest is refused');
    const bundled = {
      database: {
        mode: 'bundled',
        bundled: { password: 'a'.repeat(32), image: { tag: 'latest' } },
      },
    };
    expect(fails(bundled)).toMatch(/schema/i);
    expect(fails(bundled, SKIP)).toContain('database.bundled.image.tag latest is refused');
  });

  it('refuses the bundled PostgreSQL without its digest, and a malformed server digest', () => {
    expect(
      fails({
        database: { mode: 'bundled', bundled: { password: 'a'.repeat(32), image: { digest: '' } } },
      }),
    ).toContain('database.bundled.image.digest must pin the bundled PostgreSQL (sha256:<64 hex>)');
    expect(fails({ image: { digest: 'sha256:abc' } }, SKIP)).toContain(
      'image.digest must be sha256:<64 hex>',
    );
  });
});

describe('secrets never in plain text (release.md §6.4)', () => {
  const SECRET_KEY = 'not-a-secret-not-a-secret-not-a-secret';
  const PASSWORD = 'not-a-password';
  const BUNDLED = 'a'.repeat(32);

  it.each(MODES)(
    '%s: no ConfigMap, and no rendered object holds a secret value in clear',
    (mode) => {
      const objects = render([`ci/${mode}-values.yaml`]);
      expect(objects.length).toBeGreaterThan(0);
      expect(objects.some((o) => o.kind === 'ConfigMap')).toBe(false);
      const text = JSON.stringify(objects);
      for (const secret of [SECRET_KEY, PASSWORD, BUNDLED]) expect(text).not.toContain(secret);
      for (const s of objects.filter((o) => o.kind === 'Secret')) {
        // Only base64 `data`, never `stringData`.
        expect(Object.keys(s)).not.toContain('stringData');
      }
    },
  );

  it.each(MODES)('%s: NOTES.txt names no secret value', (mode) => {
    const notes = helmNotes([`ci/${mode}-values.yaml`]);
    expect(notes).toContain('bootstrap password');
    for (const secret of [SECRET_KEY, PASSWORD, BUNDLED]) {
      expect(notes).not.toContain(secret);
      expect(notes).not.toContain(Buffer.from(secret).toString('base64'));
    }
  });

  it('never mounts the service account token, on the pods or the ServiceAccount', () => {
    const sa = find(render(EMBEDDED), 'ServiceAccount', 'qualor') as K8sObject & {
      automountServiceAccountToken?: boolean;
    };
    expect(sa.automountServiceAccountToken).toBe(false);
  });
});

describe('email (E1 spec)', () => {
  const URL = 'smtps://qualor%40example.com:not-a-real-password@smtp.example.com:465';

  it('puts secrets.smtpUrl into the chart’s Secret and reads it from there, optionally', () => {
    const objects = render(EMBEDDED, {
      secrets: { smtpUrl: URL },
      config: { smtpFrom: 'Qualor <qualor@example.com>', smtpReplyTo: 'help@example.com' },
    });
    const secret = find(objects, 'Secret', 'qualor-secrets') as K8sObject & {
      data: Record<string, string>;
    };
    expect(Buffer.from(secret.data['QUALOR_SMTP_URL'] ?? '', 'base64').toString()).toBe(URL);
    expect(JSON.stringify(objects)).not.toContain('not-a-real-password');
    const sts = find(objects, 'StatefulSet', 'qualor');
    expect(env(sts, 'QUALOR_SMTP_URL')?.valueFrom?.secretKeyRef).toEqual({
      name: 'qualor-secrets',
      key: 'QUALOR_SMTP_URL',
      optional: true,
    });
    expect(env(sts, 'QUALOR_SMTP_FROM')?.value).toBe('Qualor <qualor@example.com>');
    expect(env(sts, 'QUALOR_SMTP_REPLY_TO')?.value).toBe('help@example.com');
  });

  it('reads QUALOR_SMTP_URL from an existing Secret, optionally, and adds no sender without one', () => {
    const dep = find(render(['ci/external-values.yaml']), 'Deployment', 'qualor');
    expect(env(dep, 'QUALOR_SMTP_URL')?.valueFrom?.secretKeyRef).toEqual({
      name: 'qualor-secrets',
      key: 'QUALOR_SMTP_URL',
      optional: true,
    });
    expect(env(dep, 'QUALOR_SMTP_FROM')).toBeUndefined();
    expect(env(dep, 'QUALOR_SMTP_REPLY_TO')).toBeUndefined();
  });

  it('leaves the key out of the chart’s Secret without an SMTP URL', () => {
    const secret = find(render(EMBEDDED), 'Secret', 'qualor-secrets') as K8sObject & {
      data: Record<string, string>;
    };
    expect(Object.keys(secret.data).sort()).toEqual([
      'QUALOR_BOOTSTRAP_ADMIN_PASSWORD',
      'QUALOR_SECRET_KEY',
    ]);
  });
});

describe('fix wave: the bundled PostgreSQL (release.md §6.2, §6.4)', () => {
  const objects = render(['ci/bundled-values.yaml']);
  const pgImage =
    'postgres:18.7-alpine@sha256:160c9d77c84f677c94b26bd4756374f9e5a482a2d225b727776e4d8ad864bf58';

  it('governs the StatefulSet with a headless Service', () => {
    const svc = find(objects, 'Service', 'qualor-postgres');
    expect(svc.spec?.['clusterIP']).toBe('None');
    expect(find(objects, 'StatefulSet', 'qualor-postgres').spec?.serviceName).toBe(
      'qualor-postgres',
    );
  });

  it('gives PostgreSQL a start-up and a liveness probe, and requests with a memory limit', () => {
    const c = find(objects, 'StatefulSet', 'qualor-postgres').spec?.template?.spec.containers[0];
    expect(c?.startupProbe?.exec?.command).toContain('pg_isready');
    expect(c?.startupProbe).toMatchObject({ periodSeconds: 5, failureThreshold: 60 });
    expect(c?.livenessProbe?.exec?.command).toContain('pg_isready');
    expect(c?.livenessProbe).toMatchObject({ periodSeconds: 20, failureThreshold: 6 });
    expect(c?.resources).toEqual({
      requests: { cpu: '100m', memory: '256Mi' },
      limits: { memory: '1Gi' },
    });
  });

  it('starts the server only once PostgreSQL answers, instead of crash-looping', () => {
    const spec = find(objects, 'Deployment', 'qualor').spec?.template?.spec;
    expect(spec?.initContainers?.map((c) => c.name)).toEqual(['wait-for-postgres']);
    const wait = spec?.initContainers?.[0];
    expect(wait?.image).toBe(pgImage);
    const script = [...(wait?.command ?? []), ...(wait?.args ?? [])].join(' ');
    expect(script).toContain('pg_isready -h qualor-postgres -p 5432');
    expect(script).toMatch(/until .* do sleep 2; done/);
    expect(wait?.resources?.limits?.['memory']).toBeDefined();
    for (const mode of ['embedded', 'external']) {
      const other = render([`ci/${mode}-values.yaml`]);
      const w = other.find((o) => o.kind === 'StatefulSet' || o.kind === 'Deployment');
      expect(w?.spec?.template?.spec.initContainers, mode).toBeUndefined();
    }
  });

  it('restarts the servers when the chart-managed PostgreSQL password changes', () => {
    const sum = (o: K8sObject) => o.spec?.template?.metadata?.annotations?.['checksum/secret'];
    const other = render(['ci/bundled-values.yaml'], {
      database: { bundled: { password: 'b'.repeat(32) } },
    });
    expect(sum(find(other, 'Deployment', 'qualor'))).not.toBe(
      sum(find(objects, 'Deployment', 'qualor')),
    );
  });
});

describe('fix wave: the test hook (release.md §6.6)', () => {
  it('has requests, a memory limit and its own component label', () => {
    const pod = find(render(EMBEDDED), 'Pod', 'qualor-test-ready');
    expect(pod.metadata.labels?.['app.kubernetes.io/component']).toBe('test');
    expect(pod.spec?.containers?.[0]?.resources).toEqual({
      requests: { cpu: '10m', memory: '32Mi' },
      limits: { memory: '128Mi' },
    });
  });
});

describe('fix wave: names (release.md §6.1)', () => {
  it('cuts the full name to 43 characters, so every StatefulSet name fits 52', () => {
    const release = `r${'x'.repeat(52)}`;
    const r = helmTemplate(['ci/bundled-values.yaml'], {}, [], release);
    if (!r.ok) throw new Error(r.error);
    const sts = r.objects.filter((o) => o.kind === 'StatefulSet');
    expect(sts.map((o) => o.metadata.name)).toEqual([`${release.slice(0, 43)}-postgres`]);
    for (const o of r.objects) expect(o.metadata.name.length, o.metadata.name).toBeLessThan(64);
  });
});

describe('fix wave: NOTES.txt', () => {
  it('shows https only when the ingress has TLS', () => {
    const host = 'qualor.example.test';
    const tls = helmNotes(['ci/bundled-values.yaml']);
    expect(tls).toContain(`https://${host}`);
    const plain = helmNotes(['ci/bundled-values.yaml'], { ingress: { tls: { secretName: '' } } });
    expect(plain).toContain(`http://${host}`);
    expect(plain).not.toContain(`https://${host}`);
  });
});

describe('fix wave: a private CA for the external database (release.md §6.2)', () => {
  const EXTERNAL = ['ci/external-values.yaml'];
  const ca = { database: { external: { caSecret: 'db-ca', caKey: 'root.pem' } } };

  it('mounts only the CA key, read-only, and points NODE_EXTRA_CA_CERTS at it', () => {
    const dep = find(render(EXTERNAL, ca), 'Deployment', 'qualor');
    const spec = dep.spec?.template?.spec;
    expect(spec?.volumes).toContainEqual({
      name: 'database-ca',
      secret: { secretName: 'db-ca', items: [{ key: 'root.pem', path: 'ca.crt' }] },
    });
    expect(server(dep)?.volumeMounts).toContainEqual({
      name: 'database-ca',
      mountPath: '/etc/qualor/database-ca',
      readOnly: true,
    });
    expect(env(dep, 'NODE_EXTRA_CA_CERTS')).toEqual({
      name: 'NODE_EXTRA_CA_CERTS',
      value: '/etc/qualor/database-ca/ca.crt',
    });
  });

  it('adds nothing without a CA Secret', () => {
    const dep = find(render(EXTERNAL), 'Deployment', 'qualor');
    expect(env(dep, 'NODE_EXTRA_CA_CERTS')).toBeUndefined();
    expect(dep.spec?.template?.spec.volumes?.map((v) => v.name)).toEqual(['tmp', 'vulndb']);
  });
});

describe('vulnerability database cache (plan 2a)', () => {
  const MOUNT = { name: 'vulndb', mountPath: '/var/cache/qualor/vulndb' };
  const owner = (mode: string): K8sObject =>
    find(
      render([`ci/${mode}-values.yaml`]),
      mode === 'embedded' ? 'StatefulSet' : 'Deployment',
      'qualor',
    );

  it.each(MODES)('%s: the server mounts an emptyDir vulndb of 6Gi by default', (mode) => {
    const o = owner(mode);
    expect(server(o)?.volumeMounts).toContainEqual(MOUNT);
    expect(o.spec?.template?.spec.volumes).toContainEqual({
      name: 'vulndb',
      emptyDir: { sizeLimit: '6Gi' },
    });
  });

  it.each(MODES)('%s: vulnerabilityDatabase.cacheSizeLimit sets the limit', (mode) => {
    const objects = render([`ci/${mode}-values.yaml`], {
      vulnerabilityDatabase: { cacheSizeLimit: '10Gi' },
    });
    const o = find(objects, mode === 'embedded' ? 'StatefulSet' : 'Deployment', 'qualor');
    expect(o.spec?.template?.spec.volumes).toContainEqual({
      name: 'vulndb',
      emptyDir: { sizeLimit: '10Gi' },
    });
  });

  it('the bundled PostgreSQL pod and the test pod do not get the cache', () => {
    const pg = find(render(['ci/bundled-values.yaml']), 'StatefulSet', 'qualor-postgres');
    expect(pg.spec?.template?.spec.volumes?.map((v) => v.name)).not.toContain('vulndb');
    const probe = find(render(['ci/bundled-values.yaml']), 'Pod', 'qualor-test-ready');
    const probeVolumes = (probe.spec?.volumes ?? []) as { name: string }[];
    expect(probeVolumes.map((v) => v.name)).not.toContain('vulndb');
  });
});

describe('fix wave: more render-time checks (release.md §6.5)', () => {
  const SKIP = ['--skip-schema-validation'];
  function fails(files: string[], over: Record<string, unknown>, flags: string[] = []): string {
    const r = helmTemplate(files, over, flags);
    if (r.ok) throw new Error('rendered, but should have failed');
    return r.error;
  }

  it('refuses an SMTP URL without a sender, and one beside an existing Secret', () => {
    expect(
      fails(EMBEDDED, { secrets: { smtpUrl: 'smtp://relay.lan:25?security=none' } }),
    ).toContain('secrets.smtpUrl needs config.smtpFrom (the sender address)');
    expect(
      fails(['ci/external-values.yaml'], {
        secrets: { smtpUrl: 'smtp://relay.lan:25?security=none' },
        config: { smtpFrom: 'qualor@example.com' },
      }),
    ).toContain(
      'secrets.smtpUrl is not read with secrets.existingSecret: put QUALOR_SMTP_URL into that Secret',
    );
  });

  it('refuses an unknown database mode even without the schema', () => {
    expect(fails(EMBEDDED, { database: { mode: 'sqlite' } }, SKIP)).toContain(
      'database.mode must be embedded, external or bundled',
    );
  });

  it('refuses a CA Secret outside external mode, and a second NODE_EXTRA_CA_CERTS', () => {
    expect(fails(EMBEDDED, { database: { external: { caSecret: 'db-ca' } } })).toContain(
      'database.external.caSecret needs database.mode=external',
    );
    expect(
      fails(['ci/external-values.yaml'], {
        database: { external: { caSecret: 'db-ca' } },
        extraEnv: [{ name: 'NODE_EXTRA_CA_CERTS', value: '/x.pem' }],
      }),
    ).toContain('database.external.caSecret sets NODE_EXTRA_CA_CERTS: remove it from extraEnv');
  });

  it('refuses short secrets and a non-hex bundled password even without the schema', () => {
    const message = 'secrets.secretKey needs 32+ characters and secrets.bootstrapAdminPassword 12+';
    expect(fails(EMBEDDED, { secrets: { secretKey: 'short' } }, SKIP)).toContain(message);
    expect(fails(EMBEDDED, { secrets: { bootstrapAdminPassword: 'eleven-char' } }, SKIP)).toContain(
      message,
    );
    const bundled = { database: { mode: 'bundled', bundled: { password: 'not hex, not hex!' } } };
    expect(fails(EMBEDDED, bundled, SKIP)).toContain(
      'database.bundled.password must be hex (it goes into a URL)',
    );
  });
});

describe('fix wave: NetworkPolicy (ruling R-NP, release.md §6.4)', () => {
  interface Rule {
    from?: object[];
    to?: object[];
    ports?: { port: number | string; protocol?: string }[];
  }
  interface Policy {
    podSelector: { matchLabels: Record<string, string> };
    policyTypes: string[];
    ingress?: Rule[];
    egress?: Rule[];
  }
  const policy = (objects: K8sObject[], name: string) =>
    find(objects, 'NetworkPolicy', name).spec as unknown as Policy;
  const labels = (component: string) => ({
    podSelector: {
      matchLabels: {
        'app.kubernetes.io/name': 'qualor',
        'app.kubernetes.io/instance': 'qualor',
        'app.kubernetes.io/component': component,
      },
    },
  });
  const ON = { networkPolicy: { enabled: true } };

  it.each(MODES)('%s: renders no NetworkPolicy by default', (mode) => {
    expect(render([`ci/${mode}-values.yaml`]).some((o) => o.kind === 'NetworkPolicy')).toBe(false);
  });

  it('embedded: the server accepts only its port, from anywhere, and keeps its egress', () => {
    const objects = render(EMBEDDED, ON);
    expect(objects.filter((o) => o.kind === 'NetworkPolicy')).toHaveLength(1);
    const p = policy(objects, 'qualor');
    expect(p.podSelector).toEqual(labels('server').podSelector);
    expect(p.policyTypes).toEqual(['Ingress']);
    expect(p.ingress).toEqual([{ ports: [{ port: 8080, protocol: 'TCP' }] }]);
  });

  it('bundled: PostgreSQL accepts only the release’s servers, on 5432, and has no egress', () => {
    const p = policy(render(['ci/bundled-values.yaml'], ON), 'qualor-postgres');
    expect(p.podSelector).toEqual(labels('postgres').podSelector);
    expect(p.policyTypes).toEqual(['Ingress', 'Egress']);
    expect(p.ingress).toEqual([
      { from: [labels('server')], ports: [{ port: 5432, protocol: 'TCP' }] },
    ]);
    expect(p.egress ?? []).toEqual([]);
  });

  it('limits the sources to ingressFrom, and always lets the release’s test pod in', () => {
    const peer = { namespaceSelector: { matchLabels: { 'kubernetes.io/metadata.name': 'nginx' } } };
    const over = { networkPolicy: { enabled: true, ingressFrom: [peer] } };
    expect(policy(render(EMBEDDED, over), 'qualor').ingress).toEqual([
      { from: [peer, labels('test')], ports: [{ port: 8080, protocol: 'TCP' }] },
    ]);
  });

  it('with egress rules, allows only DNS, the bundled PostgreSQL and those rules', () => {
    const rule = { to: [{ ipBlock: { cidr: '10.0.0.0/8' } }], ports: [{ port: 443 }] };
    const over = { networkPolicy: { enabled: true, egress: [rule] } };
    const dns = {
      ports: [
        { port: 53, protocol: 'UDP' },
        { port: 53, protocol: 'TCP' },
      ],
    };
    const pg = { to: [labels('postgres')], ports: [{ port: 5432, protocol: 'TCP' }] };
    const bundled = policy(render(['ci/bundled-values.yaml'], over), 'qualor');
    expect(bundled.policyTypes).toEqual(['Ingress', 'Egress']);
    expect(bundled.egress).toEqual([dns, pg, rule]);
    expect(policy(render(EMBEDDED, over), 'qualor').egress).toEqual([dns, rule]);
  });
});
