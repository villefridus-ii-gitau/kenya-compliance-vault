/**
 * TypeScript SDK quickstart for Kenya Compliance Vault.
 *
 * Start the server first:
 *   ./bin/kenya-compliance-vault serve --addr :8090
 *
 * Run with Node 22+/25+:
 *   node examples/typescript/quickstart.ts
 */

import { KenyaComplianceVaultClient } from '../../sdk/typescript/index.ts';

async function main(): Promise<void> {
  const client = new KenyaComplianceVaultClient(process.env.KCV_URL || 'http://localhost:8090');
  const health = await client.health();
  console.log('Health:', health);

  const report = await client.runVerification('ts-quickstart');
  console.log('Verification passed:', report.passed);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
