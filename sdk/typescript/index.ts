/**
 * TypeScript SDK client for Kenya Compliance Vault (Kenya DPA 2019 / ODPC & KICA §83P E-Sign).
 * Compatible with Node.js (including native TypeScript on Node 22+/25+) and browsers via `fetch`.
 */

export const PREDEFINED_ROUTES = {
  'vault.health': '/health',
  'vault.routes': '/v1/routes',
  'vault.readiness': '/v1/compliance/readiness',
  'vault.documents': '/v1/documents',
  'vault.redact': '/v1/redact',
  'vault.verify.run': '/v1/verify/run',
  'esign.envelopes': '/v1/envelopes',
  'esign.signudoc.webhook': '/v1/webhooks/signudoc',
  'consent.grant': '/v1/consents',
  'consent.check': '/v1/consents/check',
  'dsar.submit': '/v1/dsar',
  'dsar.portability': '/v1/dsar/portability',
  'breach.report': '/v1/breaches',
  'transfer.evaluate': '/v1/transfers/evaluate',
  'retention.policies': '/v1/retention/policies',
  'retention.due': '/v1/retention/due',
  'licenses': '/v1/licenses',
  'licenses.expiring': '/v1/licenses/expiring',
  'audit.list': '/v1/audit',
  'audit.verify': '/v1/audit/verify',
} as const;

export type PredefinedRouteID = keyof typeof PREDEFINED_ROUTES;

export interface ReadinessReport {
  tenant_id: string;
  compliant: boolean;
  score: number;
  audit_chain_valid: boolean;
  audit_entry_count: number;
  overdue_dsars: number;
  findings: Array<{ severity: string; code: string; reference: string; message: string }>;
}

export class KenyaComplianceVaultClient {
  private readonly baseUrl: string;

  constructor(baseUrl: string = 'http://localhost:8090') {
    this.baseUrl = baseUrl.replace(/\/+$/, '');
  }

  async health(): Promise<Record<string, unknown>> {
    return this.request('GET', PREDEFINED_ROUTES['vault.health']);
  }

  async listRoutes(): Promise<{ routes: Array<Record<string, unknown>> }> {
    return this.request('GET', PREDEFINED_ROUTES['vault.routes']);
  }

  async uploadDocument(input: {
    tenant_id: string;
    owner_id: string;
    file_name: string;
    content_base64: string;
    category?: string;
    classification?: string;
  }): Promise<Record<string, unknown>> {
    return this.request('POST', PREDEFINED_ROUTES['vault.documents'], {
      tenant_id: input.tenant_id,
      owner_id: input.owner_id,
      file_name: input.file_name,
      category: input.category || 'general',
      classification: input.classification || 'personal',
      data_base64: input.content_base64,
    });
  }

  async grantConsent(payload: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request('POST', PREDEFINED_ROUTES['consent.grant'], payload);
  }

  async checkConsent(tenantId: string, subjectId: string, purpose: string): Promise<{ valid: boolean }> {
    const qs = new URLSearchParams({ tenant_id: tenantId, subject_id: subjectId, purpose }).toString();
    return this.request('GET', `${PREDEFINED_ROUTES['consent.check']}?${qs}`);
  }

  async createEnvelope(payload: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request('POST', PREDEFINED_ROUTES['esign.envelopes'], payload);
  }

  async sendEnvelope(tenantId: string, envelopeId: string, actorId: string = 'api'): Promise<Record<string, unknown>> {
    return this.request(
      'POST',
      `${PREDEFINED_ROUTES['esign.envelopes']}/${envelopeId}/send?tenant_id=${encodeURIComponent(tenantId)}`,
      { tenant_id: tenantId, actor_id: actorId },
    );
  }

  async signEnvelope(envelopeId: string, payload: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request('POST', `${PREDEFINED_ROUTES['esign.envelopes']}/${envelopeId}/sign`, payload);
  }

  async verifySeal(tenantId: string, envelopeId: string): Promise<Record<string, unknown>> {
    return this.request(
      'GET',
      `${PREDEFINED_ROUTES['esign.envelopes']}/${envelopeId}/verify?tenant_id=${encodeURIComponent(tenantId)}`,
    );
  }

  async readinessCheck(tenantId: string): Promise<ReadinessReport> {
    return this.request('GET', `${PREDEFINED_ROUTES['vault.readiness']}?tenant_id=${encodeURIComponent(tenantId)}`);
  }

  async verifyAuditChain(tenantId: string): Promise<Record<string, unknown>> {
    return this.request('GET', `${PREDEFINED_ROUTES['audit.verify']}?tenant_id=${encodeURIComponent(tenantId)}`);
  }

  async runVerification(tenantId: string = 'ts-verify'): Promise<Record<string, unknown>> {
    return this.request('POST', PREDEFINED_ROUTES['vault.verify.run'], { tenant_id: tenantId });
  }

  private async request<T = Record<string, unknown>>(method: string, path: string, body?: unknown): Promise<T> {
    const init: RequestInit = {
      method,
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    };
    if (body !== undefined) {
      init.body = JSON.stringify(body);
    }
    const res = await fetch(`${this.baseUrl}${path}`, init);
    if (!res.ok) {
      throw new Error(`${method} ${path} failed (${res.status}): ${await res.text()}`);
    }
    return (await res.json()) as T;
  }
}
