// Package routes defines built-in endpoint constants, predefined route packs,
// and Levenshtein path typo suggestions for Kenya Compliance Vault.
package routes

import (
	"fmt"
	"net/http"
	"path"
	"strings"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/values"
)

var routeCategoryAliases = map[string]string{
	"e_sign": "esign", "e sign": "esign", "signature": "esign", "vaults": "vault",
	"dsars": "dsar", "breaches": "breach", "transfers": "transfer",
	"retention_policies": "retention", "audits": "audit", "all_routes": "all",
}

// Built-in HTTP route path constants exposed by api.Server.
const (
	PathHealth              = "/health"
	PathRoutes              = "/v1/routes"
	PathComplianceReadiness = "/v1/compliance/readiness"
	PathDocuments           = "/v1/documents"
	PathEnvelopes           = "/v1/envelopes"
	PathSignuDocWebhook     = "/v1/webhooks/signudoc"
	PathConsents            = "/v1/consents"
	PathConsentsCheck       = "/v1/consents/check"
	PathDSAR                = "/v1/dsar"
	PathDSARPortability     = "/v1/dsar/portability"
	PathBreaches            = "/v1/breaches"
	PathTransfersEvaluate   = "/v1/transfers/evaluate"
	PathTransfers           = "/v1/transfers"
	PathRetentionPolicies   = "/v1/retention/policies"
	PathRetentionDue        = "/v1/retention/due"
	PathLicenses            = "/v1/licenses"
	PathLicensesExpiring    = "/v1/licenses/expiring"
	PathAudit               = "/v1/audit"
	PathAuditVerify         = "/v1/audit/verify"
	PathRedact              = "/v1/redact"
	PathVerifyRun           = "/v1/verify/run"
	PathUI                  = "/ui/"
)

// RouteSpec describes a single Kenya Compliance Vault HTTP route.
type RouteSpec struct {
	ID          string `json:"id"`
	Category    string `json:"category"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	Statutory   string `json:"statutory,omitempty"`
	Description string `json:"description"`
}

// NormalizePrefix normalizes an HTTP mount prefix (e.g. "api/compliance/" -> "/api/compliance", "/" -> "").
func NormalizePrefix(prefix string) string {
	p := strings.TrimSpace(prefix)
	if p == "" || p == "/" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return strings.TrimRight(p, "/")
}

// ValidatePrefix rejects mount prefixes that Go's ServeMux would either panic
// on (unbalanced wildcards) or silently interpret as something other than a
// literal path prefix.
func ValidatePrefix(prefix string) error {
	p := NormalizePrefix(prefix)
	if p == "" {
		return nil
	}
	if path.Clean(p) != p || strings.ContainsAny(p, "{}?*%#\\ \t\n\r") {
		return fmt.Errorf("invalid mount prefix %q: use a literal path such as /api/compliance", prefix)
	}
	return nil
}

// SuggestClosestPath returns the closest candidate path to target using edit distance
// so 404 responses guide callers who mistyped a route.
func SuggestClosestPath(target string, candidates []string) string {
	best := ""
	bestDist := 1 << 30
	cleanTarget := strings.ToLower(strings.TrimSpace(target))
	for _, c := range candidates {
		d := levenshtein(cleanTarget, strings.ToLower(c))
		if d < bestDist {
			bestDist = d
			best = c
		}
	}
	if best == "" || bestDist > max(6, len(cleanTarget)/2) {
		return ""
	}
	return best
}

func levenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	if len(ra) == 0 {
		return len(rb)
	}
	if len(rb) == 0 {
		return len(ra)
	}
	prev := make([]int, len(rb)+1)
	curr := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		curr[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			curr[j] = min(curr[j-1]+1, min(prev[j]+1, prev[j-1]+cost))
		}
		prev, curr = curr, prev
	}
	return prev[len(rb)]
}

// ResolvePredefined filters predefined routes by category ("all", "vault", "esign",
// "consent", "dsar", "breach", "transfer", "retention", "audit").
func ResolvePredefined(category string) ([]RouteSpec, error) {
	if strings.TrimSpace(category) == "" {
		return AllRoutes(), nil
	}
	cat, err := values.OneOfAliases("route category", category, routeCategoryAliases,
		"all", "vault", "esign", "consent", "dsar", "breach", "transfer", "retention", "audit")
	if err != nil {
		return nil, err
	}
	all := AllRoutes()
	if cat == "all" {
		return all, nil
	}
	var out []RouteSpec
	for _, r := range all {
		if r.Category == cat {
			out = append(out, r)
		}
	}
	return out, nil
}

// AllRoutes returns the full predefined catalog of Kenya Compliance Vault HTTP routes.
func AllRoutes() []RouteSpec {
	return []RouteSpec{
		{ID: "vault.health", Category: "vault", Method: http.MethodGet, Path: PathHealth, Description: "Service and store health status"},
		{ID: "vault.routes", Category: "vault", Method: http.MethodGet, Path: PathRoutes, Description: "List all predefined compliance routes"},
		{ID: "vault.readiness", Category: "vault", Method: http.MethodGet, Path: PathComplianceReadiness, Statutory: "DPA 2019 / ODPC", Description: "Run overall ODPC compliance readiness check"},
		{ID: "vault.documents.upload", Category: "vault", Method: http.MethodPost, Path: PathDocuments, Statutory: "DPA §41", Description: "Encrypt and store a compliance document"},
		{ID: "vault.documents.list", Category: "vault", Method: http.MethodGet, Path: PathDocuments, Statutory: "DPA §41", Description: "List vaulted document metadata"},
		{ID: "vault.redact", Category: "vault", Method: http.MethodPost, Path: PathRedact, Statutory: "DPA §25", Description: "Scrub Kenya PII/PHI from JSON or text"},
		{ID: "vault.verify.run", Category: "vault", Method: http.MethodPost, Path: PathVerifyRun, Description: "Run compliance verification suite"},

		{ID: "esign.envelopes.create", Category: "esign", Method: http.MethodPost, Path: PathEnvelopes, Statutory: "KICA §§83B/83P", Description: "Create a SignuDoc-compatible signing envelope"},
		{ID: "esign.envelopes.list", Category: "esign", Method: http.MethodGet, Path: PathEnvelopes, Statutory: "KICA §83P", Description: "List signing envelopes"},
		{ID: "esign.signudoc.webhook", Category: "esign", Method: http.MethodPost, Path: PathSignuDocWebhook, Statutory: "KICA §83P", Description: "Ingest HMAC-SHA256 verified SignuDoc webhooks"},

		{ID: "consent.grant", Category: "consent", Method: http.MethodPost, Path: PathConsents, Statutory: "DPA §§32–33", Description: "Record explicit adult or guardian-verified minor consent"},
		{ID: "consent.list", Category: "consent", Method: http.MethodGet, Path: PathConsents, Statutory: "DPA §32", Description: "List consent records"},
		{ID: "consent.check", Category: "consent", Method: http.MethodGet, Path: PathConsentsCheck, Statutory: "DPA §32", Description: "Verify active consent for subject and purpose"},

		{ID: "dsar.submit", Category: "dsar", Method: http.MethodPost, Path: PathDSAR, Statutory: "DPA §§26–36", Description: "Submit a Data Subject Access Request"},
		{ID: "dsar.list", Category: "dsar", Method: http.MethodGet, Path: PathDSAR, Statutory: "DPA §§26–36", Description: "List DSARs"},
		{ID: "dsar.portability", Category: "dsar", Method: http.MethodGet, Path: PathDSARPortability, Statutory: "DPA §26", Description: "Generate machine-readable data portability export"},

		{ID: "breach.report", Category: "breach", Method: http.MethodPost, Path: PathBreaches, Statutory: "DPA §43", Description: "Report a breach and compute 48h/72h SLAs"},
		{ID: "breach.list", Category: "breach", Method: http.MethodGet, Path: PathBreaches, Statutory: "DPA §43", Description: "List breach incidents"},

		{ID: "transfer.evaluate", Category: "transfer", Method: http.MethodPost, Path: PathTransfersEvaluate, Statutory: "DPA §§48–49", Description: "Evaluate cross-border transfer legality"},
		{ID: "transfer.list", Category: "transfer", Method: http.MethodGet, Path: PathTransfers, Statutory: "DPA §§48–49", Description: "List evaluated cross-border transfers"},

		{ID: "retention.policy.create", Category: "retention", Method: http.MethodPost, Path: PathRetentionPolicies, Statutory: "DPA §25 / Reg. 35", Description: "Create a data retention schedule"},
		{ID: "retention.due", Category: "retention", Method: http.MethodGet, Path: PathRetentionDue, Statutory: "DPA §25 / Reg. 35", Description: "List documents past retention schedule"},
		{ID: "retention.licenses.create", Category: "retention", Method: http.MethodPost, Path: PathLicenses, Statutory: "ODPC / Facility Licensing", Description: "Register a facility, caregiver, or ODPC licence"},
		{ID: "retention.licenses.expiring", Category: "retention", Method: http.MethodGet, Path: PathLicensesExpiring, Statutory: "ODPC / Facility Licensing", Description: "List expired or expiring regulatory licences"},

		{ID: "audit.list", Category: "audit", Method: http.MethodGet, Path: PathAudit, Statutory: "DPA §41", Description: "List PII-redacted hash-chained audit logs"},
		{ID: "audit.verify", Category: "audit", Method: http.MethodGet, Path: PathAuditVerify, Statutory: "DPA §41", Description: "Verify cryptographic integrity of audit chain"},
	}
}
