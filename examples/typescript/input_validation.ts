/**
 * Defensive SDK usage: validate input locally before making any HTTP call.
 * Run with: node examples/typescript/input_validation.ts
 */
import {
  KenyaComplianceVaultClient,
  SDKValidationError,
  canonicalizeValue,
  normalizeChoice,
} from '../../sdk/typescript/index.ts';

const dialectLike = normalizeChoice(
  'classification',
  'PHI',
  ['public', 'internal', 'personal', 'sensitive_health'],
  { phi: 'sensitive_health' },
);
console.log('normalized classification:', dialectLike);
console.log('canonical document type:', canonicalizeValue('Will Codicil'));

try {
  new KenyaComplianceVaultClient('postgress://localhost');
} catch (err) {
  console.log('base URL rejected:', err instanceof SDKValidationError);
}

async function main(): Promise<void> {
  const client = new KenyaComplianceVaultClient('http://localhost:8090');
  try {
    await client.createEnvelope({
      tenant_id: 'gck',
      document_id: 'doc_1',
      title: 'Will',
      document_type: 'Will Codicil',
      signers: [{ name: 'Jane', email: 'jane@example.ke' }],
    });
  } catch (err) {
    console.log('KICA §83B exclusion blocked locally:', err instanceof SDKValidationError);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
