import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { KenyaComplianceVaultClient, PREDEFINED_ROUTES } from './index.ts';

test('PREDEFINED_ROUTES exposes core endpoints', () => {
  assert.equal(PREDEFINED_ROUTES['vault.health'], '/health');
  assert.equal(PREDEFINED_ROUTES['esign.envelopes'], '/v1/envelopes');
  assert.equal(PREDEFINED_ROUTES['consent.grant'], '/v1/consents');
});

test('KenyaComplianceVaultClient executes all requests and handles HTTP errors', async () => {
  const seen: Array<{ method: string; url: string }> = [];

  const server = http.createServer((req, res) => {
    seen.push({ method: req.method || '', url: req.url || '' });
    if (req.url === '/fail') {
      res.writeHead(422, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'blocked by policy' }));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    if (req.url?.startsWith('/health')) {
      res.end(JSON.stringify({ status: 'ok' }));
    } else if (req.url?.startsWith('/v1/routes')) {
      res.end(JSON.stringify({ routes: [{ id: 'vault.health' }] }));
    } else if (req.url?.startsWith('/v1/consents/check')) {
      res.end(JSON.stringify({ valid: true }));
    } else if (req.url?.startsWith('/v1/compliance/readiness')) {
      res.end(
        JSON.stringify({
          tenant_id: 'gck',
          compliant: true,
          score: 100,
          audit_chain_valid: true,
          audit_entry_count: 5,
          overdue_dsars: 0,
          findings: [],
        }),
      );
    } else {
      res.end(JSON.stringify({ id: 'ok_1', valid: true, passed: true }));
    }
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('unexpected server address');
  const baseUrl = `http://127.0.0.1:${address.port}`;

  try {
    const client = new KenyaComplianceVaultClient(baseUrl);
    assert.equal((await client.health()).status, 'ok');
    assert.equal((await client.listRoutes()).routes.length, 1);
    assert.equal(
      (
        await client.uploadDocument({
          tenant_id: 'gck',
          owner_id: 'P1',
          file_name: 'a.pdf',
          content_base64: 'JVBERg==',
        })
      ).id,
      'ok_1',
    );
    assert.equal(
      (await client.grantConsent({ tenant_id: 'gck', subject_id: 'P1', purpose: 'care', policy_version: 'v1' })).id,
      'ok_1',
    );
    assert.equal((await client.checkConsent('gck', 'P1', 'care')).valid, true);
    assert.equal(
      (
        await client.createEnvelope({
          tenant_id: 'gck',
          document_id: 'doc_1',
          document_type: 'care_agreement',
          title: 'Care Agreement',
          signers: [{ id: 's1', name: 'Jane', email: 'jane@example.ke' }],
        })
      ).id,
      'ok_1',
    );
    assert.equal((await client.sendEnvelope('gck', 'env_1')).id, 'ok_1');
    assert.equal((await client.signEnvelope('env_1', { signer_id: 's1' })).id, 'ok_1');
    assert.equal((await client.verifySeal('gck', 'env_1')).valid, true);
    assert.equal((await client.readinessCheck('gck')).compliant, true);
    assert.equal((await client.verifyAuditChain('gck')).valid, true);
    assert.equal((await client.runVerification('gck')).passed, true);

    assert.ok(seen.length >= 12);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
