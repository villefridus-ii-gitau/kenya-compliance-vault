import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {
  KenyaComplianceVaultClient,
  SDKValidationError,
  canonicalizeValue,
  normalizeChoice,
  type ClientOptions,
} from './index.ts';

function client(): KenyaComplianceVaultClient {
  return new KenyaComplianceVaultClient('http://127.0.0.1:1/');
}

test('baseUrl and enum helpers reject misspelled input', () => {
  for (const bad of ['', '   ', 'localhost:8090', 'ftp://example.com', 'http://',
    'https:example.com', 'https://user:secret@example.com', 'https://example.com/?key=secret']) {
    assert.throws(() => new KenyaComplianceVaultClient(bad), SDKValidationError, `baseUrl ${bad}`);
  }
  assert.equal(canonicalizeValue('  Will-Codicil '), 'will_codicil');
  assert.equal(
    normalizeChoice('classification', 'PHI', ['public', 'personal', 'sensitive_health'], { phi: 'sensitive_health' }),
    'sensitive_health',
  );
  assert.throws(
    () => normalizeChoice('classification', 'sensitiv_health', ['public', 'personal', 'sensitive_health']),
    (err: unknown) => err instanceof SDKValidationError && /did you mean "sensitive_health"/.test(err.message),
  );
});

test('uploadDocument validates local payload before fetching', async () => {
  const c = client();
  await assert.rejects(
    c.uploadDocument({ tenant_id: ' ', owner_id: 'P1', file_name: 'a.pdf', content_base64: 'JVBERg==' }),
    SDKValidationError,
  );
  await assert.rejects(
    c.uploadDocument({ tenant_id: 'gck', owner_id: 'P1', file_name: 'a.pdf', content_base64: 'not base64!' }),
    SDKValidationError,
  );
  await assert.rejects(
    c.uploadDocument({ tenant_id: 'gck', owner_id: 'P1', file_name: '', content_base64: 'JVBERg==' }),
    SDKValidationError,
  );
  await assert.rejects(
    c.uploadDocument({
      tenant_id: 'gck', owner_id: 'P1', file_name: 'a.pdf', content_base64: 'JVBERg==', classification: 'top_secret',
    }),
    (err: unknown) => err instanceof SDKValidationError && /expected one of/.test(err.message),
  );
});

test('createEnvelope blocks KICA exclusions and normalizes aliases', async () => {
  const c = client();
  for (const docType of ['Will Codicil', 'WILL-CODICIL', 'Last Will and Testament', 'title deed']) {
    await assert.rejects(
      c.createEnvelope({
        tenant_id: 'gck', document_id: 'doc_1', title: 'x', document_type: docType,
        signers: [{ name: 'A', email: 'a@example.ke' }],
      }),
      (err: unknown) => err instanceof SDKValidationError && /KICA/.test(err.message),
      `excluded type ${docType}`,
    );
  }
  await assert.rejects(
    c.createEnvelope({
      tenant_id: 'gck', document_id: 'doc_1', title: 'x', signers: [],
    }),
    SDKValidationError,
  );
  await assert.rejects(
    c.createEnvelope({
      tenant_id: 'gck', document_id: 'doc_1', title: 'x',
      signers: [{ name: 'A', email: 'invalid-email', verification_method: 'otpp' }],
    }),
    SDKValidationError,
  );
  await assert.rejects(
    c.createEnvelope({
      tenant_id: 'gck', document_id: 'doc_1', title: 'x',
      signers: [{ name: 'A', email: 'a@example.ke' }], fields: [{ signer_id: 's1', type: 'bogus' }],
    }),
    SDKValidationError,
  );
});

test('grantConsent enforces DPA §33 guardian proof', async () => {
  const c = client();
  await assert.rejects(
    c.grantConsent({ tenant_id: 'gck', purpose: 'care', policy_version: 'v1' }),
    SDKValidationError,
  );
  await assert.rejects(
    c.grantConsent({ tenant_id: 'gck', subject_id: 'child', purpose: 'care', policy_version: 'v1', is_minor: true }),
    (err: unknown) => err instanceof SDKValidationError && /guardian_id/.test(err.message),
  );
  await assert.rejects(
    c.grantConsent({ tenant_id: 'gck', subject_id: 'P1', purpose: 'care', policy_version: 'v1', lawful_basis: 'magic' }),
    SDKValidationError,
  );
});

test('path segments are escaped and blank identifiers rejected', async () => {
  const seen: string[] = [];
  const server = http.createServer((req, res) => {
    seen.push(req.url ?? '');
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{"id":"ok"}');
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('unexpected server address');
  try {
    const c = new KenyaComplianceVaultClient(`http://127.0.0.1:${address.port}`);
    await assert.rejects(c.sendEnvelope('gck', '   '), SDKValidationError);
    await assert.rejects(c.sendEnvelope('gck', '..'), SDKValidationError);
    await assert.rejects(c.verifySeal('', 'env_1'), SDKValidationError);
    await assert.rejects(c.checkConsent('gck', '', 'care'), SDKValidationError);
    await c.sendEnvelope('gck & co', 'env/1?x');
    assert.ok(seen[0]?.includes('/v1/envelopes/env%2F1%3Fx/send?tenant_id=gck%20%26%20co'), seen[0]);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('authenticated mounted requests stop at redirects', async () => {
  const seen: Array<{ path: string; authorization: string | undefined }> = [];
  const server = http.createServer((req, res) => {
    seen.push({ path: req.url ?? '', authorization: req.headers.authorization });
    res.writeHead(307, { Location: '/other' });
    res.end();
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('unexpected server address');
  try {
    const c = new KenyaComplianceVaultClient(`http://127.0.0.1:${address.port}/prefix/`, {
      headers: { Authorization: 'Bearer sdk-test-credential' },
    });
    await assert.rejects(c.health(), /GET \/health failed/);
    assert.deepEqual(seen, [{ path: '/prefix/health', authorization: 'Bearer sdk-test-credential' }]);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('Batch7: DSAR/breach/transfer and constructor misuse fail locally', async () => {
  const client = new KenyaComplianceVaultClient('http://127.0.0.1:9');
  await assert.rejects(client.submitDsar({ tenant_id: 'gck', subject_id: 'P1', right_type: 'acces' }), SDKValidationError);
  await assert.rejects(client.submitDsar({ tenant_id: 'gck', subject_id: 'P1', right_typ: 'access' }), SDKValidationError);
  await assert.rejects(client.reportBreach({ tenant_id: 'gck', title: 't', description: 'd', affected_count: -1 }), SDKValidationError);
  await assert.rejects(client.evaluateTransfer({ tenant_id: 'gck', destination_country: 'Nowherelandia' }), SDKValidationError);
  await assert.rejects(client.evaluateTransfer({ tenant_id: 'gck', destination_country: 'US', mechanism: 'scc' }), SDKValidationError);
  await assert.rejects(client.grantConsent({ subject_id: 'P1', purpose: 'x', policy_version: 'v1', is_minor: 'true' }), SDKValidationError);
  await assert.rejects(
    client.createEnvelope({ document_type: 'wills', document_id: 'd', title: 't', signers: [{ name: 'A', email: 'a@b.co' }] }),
    SDKValidationError,
  );
  await assert.rejects(client.sendEnvelope('gck', 'env_1', '  '), SDKValidationError);
  // null options from JS callers fall back to defaults instead of TypeError.
  assert.doesNotThrow(() => new KenyaComplianceVaultClient('http://127.0.0.1:9', null as unknown as ClientOptions));
  assert.throws(() => new KenyaComplianceVaultClient('http://host\\api'), SDKValidationError);
  assert.throws(() => new KenyaComplianceVaultClient('http://host/%2e%2e/etc'), SDKValidationError);
});
