/**
 * TypeScript SDK client for Kenya Compliance Vault (Kenya DPA 2019 / ODPC & KICA §83P E-Sign).
 * Compatible with Node.js (including native TypeScript on Node 22+/25+) and browsers via `fetch`.
 *
 * The SDK validates inputs locally so a typo is reported before a request is
 * sent (and before a KICA §83B excluded document is dispatched for signature).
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

/** Raised for invalid SDK input, before any network call is made. */
export class SDKValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SDKValidationError';
  }
}

/** Document categories barred from e-signature by KICA §83B. */
export const KICA_EXCLUDED_DOCUMENT_TYPES: ReadonlySet<string> = new Set([
  'will_codicil', 'will', 'codicil', 'last_will', 'will_and_codicil',
  'negotiable_instrument', 'negotiable', 'promissory_note', 'bill_of_exchange',
  'bill', 'cheque', 'cheques', 'document_of_title', 'title_deed', 'title_deeds',
  'land_title', 'title',
]);

const DOCUMENT_TYPE_ALIASES: Record<string, string> = {
  last_will_and_testament: 'last_will',
  testament: 'will',
  deed: 'document_of_title',
  property_title: 'document_of_title',
  promissory: 'promissory_note',
  cheque_instrument: 'cheque',
};

const CLASSIFICATIONS = ['public', 'internal', 'personal', 'sensitive_health'] as const;
const CLASSIFICATION_ALIASES: Record<string, string> = {
  open: 'public', confidential: 'internal', pii: 'personal',
  sensitive: 'sensitive_health', health: 'sensitive_health', phi: 'sensitive_health',
};
const ROUTING_MODES = ['sequential', 'parallel'] as const;
const ROUTING_ALIASES: Record<string, string> = { seq: 'sequential', s: 'sequential', p: 'parallel', concurrent: 'parallel' };
const VERIFICATION_METHODS = ['link', 'otp', 'pin', 'biometric'] as const;
const VERIFICATION_ALIASES: Record<string, string> = {
  one_time_password: 'otp', sms: 'otp', code: 'otp', password: 'pin', email_link: 'link',
};
const FIELD_TYPES = ['signature', 'initials', 'date', 'text', 'number', 'checkbox', 'dropdown', 'radio'] as const;
const FIELD_TYPE_ALIASES: Record<string, string> = {
  sig: 'signature', sign: 'signature', init: 'initials', check: 'checkbox', select: 'dropdown', numeric: 'number',
};
const SUBJECT_TYPES = ['patient', 'child', 'caregiver', 'guardian', 'franchisee', 'customer', 'data_subject', 'organization', 'staff'] as const;
const LAWFUL_BASES = ['consent', 'contract', 'legal_obligation', 'vital_interest', 'public_task', 'legitimate_interest'] as const;
const PROOF_METHODS = ['checkbox', 'esign', 'paper_scan', 'otp', 'explicit_affirmative', 'web_form', 'verbal', 'unspecified'] as const;
const DSAR_RIGHTS = ['access', 'rectification', 'erasure', 'objection', 'restriction', 'portability'] as const;
const DSAR_RIGHT_ALIASES: Record<string, string> = {
  access_request: 'access', subject_access: 'access', delete: 'erasure',
  erasure_request: 'erasure', rectify: 'rectification', correction: 'rectification',
  object: 'objection', restrict: 'restriction', portability_request: 'portability',
};
const RISK_LEVELS = ['low', 'medium', 'high', 'critical'] as const;
const RISK_LEVEL_ALIASES: Record<string, string> = { moderate: 'medium', severe: 'high', low_risk: 'low', high_risk: 'high', critical_risk: 'critical' };
const BREACH_ROLES = ['controller', 'processor'] as const;
const BREACH_ROLE_ALIASES: Record<string, string> = { data_controller: 'controller', data_processor: 'processor' };
const TRANSFER_MECHANISMS = [
  'domestic', 'adequate_safeguards', 'standard_contractual_clauses', 'binding_corporate_rules',
  'explicit_consent', 'contract_necessity', 'public_interest', 'legal_claims',
] as const;
const TRANSFER_MECHANISM_ALIASES: Record<string, string> = {
  scc: 'standard_contractual_clauses', bcr: 'binding_corporate_rules',
  adequacy: 'adequate_safeguards', safeguards: 'adequate_safeguards', adequate: 'adequate_safeguards',
  explicit: 'explicit_consent', contract: 'contract_necessity', public: 'public_interest', legal: 'legal_claims',
};
const COUNTRY_ALIASES: Record<string, string> = {
  kenya: 'KE', uganda: 'UG', tanzania: 'TZ', rwanda: 'RW', burundi: 'BI',
  south_sudan: 'SS', ethiopia: 'ET', somalia: 'SO', usa: 'US', u_s_a: 'US',
  united_states: 'US', america: 'US', uk: 'UK', united_kingdom: 'UK',
  britain: 'UK', england: 'UK', germany: 'DE', france: 'FR', netherlands: 'NL',
  ireland: 'IE', india: 'IN', china: 'CN', japan: 'JP', canada: 'CA',
  australia: 'AU', uae: 'AE', united_arab_emirates: 'AE', south_africa: 'ZA',
  nigeria: 'NG', ghana: 'GH', egypt: 'EG', morocco: 'MA',
};

/** Reduces "  Will-Codicil " to "will_codicil" for tolerant comparisons. */
export function canonicalizeValue(value: string): string {
  return value.trim().toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '');
}

function editDistance(a: string, b: string): number {
  const prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  const curr = new Array<number>(b.length + 1).fill(0);
  for (let i = 1; i <= a.length; i++) {
    curr[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      curr[j] = Math.min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost);
    }
    for (let j = 0; j <= b.length; j++) prev[j] = curr[j];
  }
  return prev[b.length];
}

/** Normalizes an enum-like value or throws SDKValidationError with a hint. */
export function normalizeChoice(
  field: string,
  value: string,
  allowed: readonly string[],
  aliases: Record<string, string> = {},
): string {
  if (typeof value !== 'string' || value.trim() === '') {
    throw new SDKValidationError(`${field} is required`);
  }
  let candidate = canonicalizeValue(value);
  if (Object.hasOwn(aliases, candidate)) candidate = canonicalizeValue(aliases[candidate]);
  for (const option of allowed) {
    if (canonicalizeValue(option) === candidate) return option;
  }
  let best = '';
  let bestDistance = Infinity;
  for (const option of allowed) {
    const d = editDistance(candidate, canonicalizeValue(option));
    if (d < bestDistance) {
      bestDistance = d;
      best = option;
    }
  }
  const hint = best && bestDistance <= Math.max(2, candidate.length / 3) ? ` — did you mean "${best}"?` : '';
  throw new SDKValidationError(
    `invalid ${field} ${JSON.stringify(value)} (expected one of: ${allowed.join(', ')})${hint}`,
  );
}

function requireText(field: string, value: unknown): string {
  if (typeof value !== 'string' || value.trim() === '') {
    throw new SDKValidationError(`${field} is required and must be a non-empty string`);
  }
  return value.trim();
}

function envelopeSegment(value: string): string {
  const id = requireText('envelope_id', value);
  if (id === '.' || id === '..') throw new SDKValidationError('envelope_id must be a record identifier');
  return encodeURIComponent(id);
}

function requireObject(field: string, value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new SDKValidationError(`${field} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

function looksLikeEmail(value: string): boolean {
  const at = value.indexOf('@');
  const domain = value.slice(at + 1);
  return at > 0 && at === value.lastIndexOf('@') && domain.includes('.') && !domain.startsWith('.') && !domain.endsWith('.');
}

function rejectUnknownKeys(field: string, data: Record<string, unknown>, allowed: readonly string[]): void {
  for (const key of Object.keys(data)) {
    if (!allowed.includes(key)) {
      let best = '';
      let bestDistance = Infinity;
      for (const option of allowed) {
        const d = editDistance(canonicalizeValue(key), canonicalizeValue(option));
        if (d < bestDistance) { bestDistance = d; best = option; }
      }
      const hint = best && bestDistance <= Math.max(2, key.length / 3) ? ` — did you mean "${best}"?` : '';
      throw new SDKValidationError(`${field} contains unknown field ${JSON.stringify(key)}${hint} (allowed: ${[...allowed].sort().join(', ')})`);
    }
  }
}

function singularizeToken(token: string): string {
  return token.length > 3 && token.endsWith('s') && !token.endsWith('ss') ? token.slice(0, -1) : token;
}

/** Mirrors the server §83B matching: singularized tokens, word rules, fuzzy. */
function kicaExcludedLabel(docType: string): string {
  const tokens = docType.split('_').filter(Boolean).map(singularizeToken);
  let singular = tokens.join('_');
  if (Object.hasOwn(DOCUMENT_TYPE_ALIASES, singular)) singular = DOCUMENT_TYPE_ALIASES[singular];
  if (KICA_EXCLUDED_DOCUMENT_TYPES.has(singular) || KICA_EXCLUDED_DOCUMENT_TYPES.has(docType)) return singular;
  const tokenSet = new Set(tokens);
  if (['will', 'codicil', 'testament', 'cheque', 'negotiable', 'promissory'].some((w) => tokenSet.has(w))) return singular;
  if (tokenSet.has('title') && ['deed', 'document', 'land', 'property'].some((w) => tokenSet.has(w))) return singular;
  let best = '';
  let bestDistance = Infinity;
  for (const option of KICA_EXCLUDED_DOCUMENT_TYPES) {
    const d = editDistance(singular, option);
    if (d < bestDistance) { bestDistance = d; best = option; }
  }
  return best && bestDistance <= 2 ? best : '';
}

function normalizeCategory(category: unknown): string {
  if (category === undefined || category === null) return 'general';
  if (typeof category !== 'string') throw new SDKValidationError('category must be a string');
  return category.trim() || 'general';
}

function normalizeCountry(field: string, value: unknown): string {
  const text = requireText(field, value);
  const code = COUNTRY_ALIASES[canonicalizeValue(text)] ?? text.toUpperCase();
  if (!/^[A-Z]{2}$/.test(code)) {
    throw new SDKValidationError(`${field} must be an ISO 3166-1 alpha-2 code or a known country name (got ${JSON.stringify(value)})`);
  }
  return code;
}

export interface ReadinessReport {
  tenant_id: string;
  compliant: boolean;
  score: number;
  audit_chain_valid: boolean;
  audit_entry_count: number;
  overdue_dsars: number;
  findings: Array<{ severity: string; code: string; reference: string; message: string }>;
}

export interface ClientOptions {
  headers?: HeadersInit;
  timeoutMs?: number;
}

const MAX_REQUEST_BODY_BYTES = 32 * 1024 * 1024;

export class KenyaComplianceVaultClient {
  private readonly baseUrl: string;
  private readonly headers: Headers;
  private readonly timeoutMs: number;

  constructor(baseUrl: string = 'http://localhost:8090', options: ClientOptions = {}) {
    if (typeof baseUrl !== 'string' || baseUrl.trim() === '') {
      throw new SDKValidationError('baseUrl is required');
    }
    // JS callers can pass null despite the TS signature; fail with a
    // validation error instead of a TypeError reading .headers.
    const opts: ClientOptions = options ?? {};
    if (typeof opts !== 'object') {
      throw new SDKValidationError('options must be an object');
    }
    let parsed: URL;
    const address = baseUrl.trim();
    if (address.includes('\\') || /%2e/i.test(address) || /\/(\.\.?)(\/|$)/.test(address)) {
      throw new SDKValidationError('baseUrl must not contain backslashes or dot segments');
    }
    if (!/^https?:\/\//i.test(address) || /[\x00-\x20\x7f]/.test(address)) {
      throw new SDKValidationError('baseUrl must be an absolute http:// or https:// URL');
    }
    try {
      parsed = new URL(address);
    } catch {
      throw new SDKValidationError('baseUrl is not a valid URL');
    }
    if ((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || parsed.host === '') {
      throw new SDKValidationError('baseUrl must be an absolute http:// or https:// URL');
    }
    if (parsed.username || parsed.password || address.includes('?') || address.includes('#')) {
      throw new SDKValidationError('baseUrl must not contain credentials, a query, or a fragment');
    }
    this.baseUrl = parsed.href.replace(/\/+$/, '');
    try {
      this.headers = new Headers(opts.headers);
    } catch {
      throw new SDKValidationError('headers must be valid header entries');
    }
    this.headers.set('Accept', 'application/json');
    this.headers.set('Content-Type', 'application/json');
    this.timeoutMs = opts.timeoutMs ?? 15_000;
    if (!Number.isSafeInteger(this.timeoutMs) || this.timeoutMs < 1 || this.timeoutMs > 2_147_483_647) {
      throw new SDKValidationError('timeoutMs must be a positive integer of at most 2147483647');
    }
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
    const inputObj = requireObject('uploadDocument input', input);
    const tenantId = requireText('tenant_id', inputObj.tenant_id);
    const ownerId = requireText('owner_id', inputObj.owner_id);
    const fileName = requireText('file_name', inputObj.file_name);
    const encoded = requireText('content_base64', inputObj.content_base64);
    if (encoded.length >= MAX_REQUEST_BODY_BYTES) {
      throw new SDKValidationError('document cannot fit in the 32 MiB HTTP request limit as base64');
    }
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(encoded) || encoded.length % 4 !== 0) {
      throw new SDKValidationError('content_base64 must be valid standard base64');
    }
    const classification = normalizeChoice(
      'classification',
      (inputObj.classification as string | undefined) ?? 'personal',
      CLASSIFICATIONS,
      CLASSIFICATION_ALIASES,
    );
    return this.request('POST', PREDEFINED_ROUTES['vault.documents'], {
      tenant_id: tenantId,
      owner_id: ownerId,
      file_name: fileName,
      category: normalizeCategory(inputObj.category),
      classification,
      data_base64: encoded,
    });
  }

  async grantConsent(payload: Record<string, unknown>): Promise<Record<string, unknown>> {
    const input = requireObject('consent payload', payload);
    rejectUnknownKeys('consent payload', input, [
      'tenant_id', 'subject_id', 'subject_type', 'is_minor', 'guardian_id', 'guardian_name',
      'guardian_relation', 'purpose', 'lawful_basis', 'policy_version', 'scope', 'expires_in_days',
      'proof_ip', 'proof_user_agent', 'proof_method', 'proof_signature', 'actor_id', 'metadata',
    ]);
    if (input.is_minor !== undefined && typeof input.is_minor !== 'boolean') {
      throw new SDKValidationError('is_minor must be a boolean');
    }
    const normalized: Record<string, unknown> = { ...input };
    if (input.tenant_id !== undefined) normalized.tenant_id = requireText('tenant_id', input.tenant_id);
    normalized.subject_id = requireText('subject_id', input.subject_id);
    normalized.purpose = requireText('purpose', input.purpose);
    normalized.policy_version = requireText('policy_version', input.policy_version);
    if (input.subject_type !== undefined) {
      normalized.subject_type = normalizeChoice('subject_type', input.subject_type as string, SUBJECT_TYPES, { minor: 'child' });
    }
    if (input.is_minor === true || normalized.subject_type === 'child') {
      for (const field of ['guardian_id', 'guardian_name', 'guardian_relation']) {
        normalized[field] = requireText(field, input[field]);
      }
    }
    if (input.lawful_basis !== undefined) {
      normalized.lawful_basis = normalizeChoice('lawful_basis', input.lawful_basis as string, LAWFUL_BASES);
    }
    if (input.proof_method !== undefined) {
      normalized.proof_method = normalizeChoice('proof_method', input.proof_method as string, PROOF_METHODS);
    }
    return this.request('POST', PREDEFINED_ROUTES['consent.grant'], normalized);
  }

  async checkConsent(tenantId: string, subjectId: string, purpose: string): Promise<{ valid: boolean }> {
    const qs = new URLSearchParams({
      tenant_id: requireText('tenant_id', tenantId),
      subject_id: requireText('subject_id', subjectId),
      purpose: requireText('purpose', purpose),
    }).toString();
    return this.request('GET', `${PREDEFINED_ROUTES['consent.check']}?${qs}`);
  }

  async createEnvelope(payload: Record<string, unknown>): Promise<Record<string, unknown>> {
    const input = requireObject('envelope payload', payload);
    const normalized: Record<string, unknown> = { ...input };
    rejectUnknownKeys('envelope payload', input, [
      'tenant_id', 'document_id', 'title', 'document_type', 'routing_mode', 'signers',
      'fields', 'expires_days', 'created_by', 'metadata',
    ]);
    const rawDocType = requireText('document_type', input.document_type);
    const docType = canonicalizeValue(rawDocType);
    if (Object.hasOwn(DOCUMENT_TYPE_ALIASES, docType)) normalized.document_type = DOCUMENT_TYPE_ALIASES[docType];
    else normalized.document_type = docType;
    const excludedLabel = kicaExcludedLabel(docType);
    if (excludedLabel) {
      throw new SDKValidationError(`KICA §83B prohibits e-signatures on document_type=${JSON.stringify(rawDocType)} (matched excluded type ${JSON.stringify(excludedLabel)})`);
    }
    normalized.document_id = requireText('document_id', input.document_id);
    normalized.title = requireText('title', input.title);
    normalized.routing_mode = normalizeChoice(
      'routing_mode', (input.routing_mode as string | undefined) ?? 'sequential', ROUTING_MODES, ROUTING_ALIASES,
    );
    if (!Array.isArray(input.signers) || input.signers.length < 1 || input.signers.length > 10) {
      throw new SDKValidationError('signers must contain between 1 and 10 entries');
    }
    normalized.signers = input.signers.map((raw, i) => {
      const signer = requireObject(`signers[${i}]`, raw);
      const out: Record<string, unknown> = { ...signer };
      out.name = requireText(`signers[${i}].name`, signer.name);
      const email = requireText(`signers[${i}].email`, signer.email);
      if (!looksLikeEmail(email)) throw new SDKValidationError(`signers[${i}].email ${JSON.stringify(email)} is not a valid email`);
      out.email = email;
      if (signer.verification_method !== undefined) {
        out.verification_method = normalizeChoice(
          `signers[${i}].verification_method`, signer.verification_method as string, VERIFICATION_METHODS, VERIFICATION_ALIASES,
        );
      }
      return out;
    });
    if (input.fields !== undefined) {
      if (!Array.isArray(input.fields)) throw new SDKValidationError('fields must be an array');
      normalized.fields = input.fields.map((raw, i) => {
        const field = requireObject(`fields[${i}]`, raw);
        const out: Record<string, unknown> = { ...field };
        out.type = normalizeChoice(`fields[${i}].type`, field.type as string, FIELD_TYPES, FIELD_TYPE_ALIASES);
        out.signer_id = requireText(`fields[${i}].signer_id`, field.signer_id);
        return out;
      });
    }
    return this.request('POST', PREDEFINED_ROUTES['esign.envelopes'], normalized);
  }

  async sendEnvelope(tenantId: string, envelopeId: string, actorId: string = 'api'): Promise<Record<string, unknown>> {
    const tenant = requireText('tenant_id', tenantId);
    const id = envelopeSegment(envelopeId);
    return this.request(
      'POST',
      `${PREDEFINED_ROUTES['esign.envelopes']}/${id}/send?tenant_id=${encodeURIComponent(tenant)}`,
      { tenant_id: tenant, actor_id: requireText('actor_id', actorId) },
    );
  }

  async signEnvelope(envelopeId: string, payload: Record<string, unknown>): Promise<Record<string, unknown>> {
    const id = envelopeSegment(envelopeId);
    const input = requireObject('sign payload', payload);
    const normalized: Record<string, unknown> = { ...input };
    normalized.signer_id = requireText('signer_id', input.signer_id);
    return this.request('POST', `${PREDEFINED_ROUTES['esign.envelopes']}/${id}/sign`, normalized);
  }

  async verifySeal(tenantId: string, envelopeId: string): Promise<Record<string, unknown>> {
    const tenant = requireText('tenant_id', tenantId);
    const id = envelopeSegment(envelopeId);
    return this.request(
      'GET',
      `${PREDEFINED_ROUTES['esign.envelopes']}/${id}/verify?tenant_id=${encodeURIComponent(tenant)}`,
    );
  }

  async submitDsar(payload: Record<string, unknown>): Promise<Record<string, unknown>> {
    const input = requireObject('DSAR payload', payload);
    rejectUnknownKeys('DSAR payload', input, ['tenant_id', 'subject_id', 'right_type', 'details', 'actor_id']);
    const out: Record<string, unknown> = { ...input };
    out.tenant_id = requireText('tenant_id', input.tenant_id);
    out.subject_id = requireText('subject_id', input.subject_id);
    out.right_type = normalizeChoice('right_type', input.right_type as string, DSAR_RIGHTS, DSAR_RIGHT_ALIASES);
    return this.request('POST', PREDEFINED_ROUTES['dsar.submit'], out);
  }

  async reportBreach(payload: Record<string, unknown>): Promise<Record<string, unknown>> {
    const input = requireObject('breach payload', payload);
    rejectUnknownKeys('breach payload', input, [
      'tenant_id', 'reported_by_role', 'title', 'description', 'data_categories', 'sensitive_data',
      'affected_count', 'risk_level', 'discovered_at', 'mitigation_measures', 'actor_id',
    ]);
    const out: Record<string, unknown> = { ...input };
    out.tenant_id = requireText('tenant_id', input.tenant_id);
    out.title = requireText('title', input.title);
    out.description = requireText('description', input.description);
    if (input.risk_level !== undefined) {
      out.risk_level = normalizeChoice('risk_level', input.risk_level as string, RISK_LEVELS, RISK_LEVEL_ALIASES);
    }
    if (input.reported_by_role !== undefined) {
      out.reported_by_role = normalizeChoice('reported_by_role', input.reported_by_role as string, BREACH_ROLES, BREACH_ROLE_ALIASES);
    }
    if (input.affected_count !== undefined) {
      const count = input.affected_count;
      if (typeof count !== 'number' || !Number.isInteger(count) || count < 0) {
        throw new SDKValidationError('affected_count must be a non-negative integer');
      }
    }
    return this.request('POST', PREDEFINED_ROUTES['breach.report'], out);
  }

  async evaluateTransfer(payload: Record<string, unknown>): Promise<Record<string, unknown>> {
    const input = requireObject('transfer payload', payload);
    rejectUnknownKeys('transfer payload', input, [
      'tenant_id', 'source_country', 'destination_country', 'recipient_name', 'subject_id',
      'data_categories', 'sensitive_data', 'mechanism', 'consent_id', 'dpia_id',
      'safeguards_reference', 'purpose', 'actor_id',
    ]);
    const out: Record<string, unknown> = { ...input };
    out.tenant_id = requireText('tenant_id', input.tenant_id);
    out.destination_country = normalizeCountry('destination_country', input.destination_country);
    if (input.source_country !== undefined && input.source_country !== null) {
      out.source_country = normalizeCountry('source_country', input.source_country);
    }
    if (out.destination_country !== 'KE') {
      out.recipient_name = requireText('recipient_name', input.recipient_name);
    }
    if (input.mechanism !== undefined && input.mechanism !== null) {
      out.mechanism = normalizeChoice('mechanism', input.mechanism as string, TRANSFER_MECHANISMS, TRANSFER_MECHANISM_ALIASES);
    }
    return this.request('POST', PREDEFINED_ROUTES['transfer.evaluate'], out);
  }

  async readinessCheck(tenantId: string): Promise<ReadinessReport> {
    return this.request('GET', `${PREDEFINED_ROUTES['vault.readiness']}?tenant_id=${encodeURIComponent(requireText('tenant_id', tenantId))}`);
  }

  async verifyAuditChain(tenantId: string): Promise<Record<string, unknown>> {
    return this.request('GET', `${PREDEFINED_ROUTES['audit.verify']}?tenant_id=${encodeURIComponent(requireText('tenant_id', tenantId))}`);
  }

  async runVerification(tenantId: string = 'ts-verify'): Promise<Record<string, unknown>> {
    return this.request('POST', PREDEFINED_ROUTES['vault.verify.run'], { tenant_id: requireText('tenant_id', tenantId) });
  }

  private async request<T = Record<string, unknown>>(method: string, path: string, body?: unknown): Promise<T> {
    const init: RequestInit = {
      method,
      headers: this.headers,
      redirect: 'error',
    };
    if (body !== undefined) {
      const json = JSON.stringify(body);
      if (typeof json !== 'string') {
        throw new SDKValidationError('request body must be JSON serializable');
      }
      if (json.length > MAX_REQUEST_BODY_BYTES ||
          (json.length > MAX_REQUEST_BODY_BYTES / 3 && new TextEncoder().encode(json).length > MAX_REQUEST_BODY_BYTES)) {
        throw new SDKValidationError('JSON exceeds the 32 MiB HTTP request limit');
      }
      init.body = json;
    }
    if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function') {
      init.signal = AbortSignal.timeout(this.timeoutMs);
    }
    let res: Response;
    const endpoint = path.split('?', 1)[0];
    try {
      res = await fetch(`${this.baseUrl}${path}`, init);
    } catch (err) {
      throw new Error(`${method} ${endpoint} failed: ${err instanceof Error ? err.message : String(err)}`);
    }
    if (!res.ok) {
      throw new Error(`${method} ${endpoint} failed (${res.status}): ${await res.text()}`);
    }
    if (res.status === 204) {
      return {} as T;
    }
    try {
      return (await res.json()) as T;
    } catch {
      throw new Error(`${method} ${endpoint} failed (${res.status}): response is not valid JSON`);
    }
  }
}
