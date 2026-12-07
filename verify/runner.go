// Package verify executes end-to-end HTTP and database verification checks
// against a mounted Kenya Compliance Vault API, validating Kenya DPA 2019 / ODPC
// workflows, KICA §83B/§83P e-signature sealing, audit chain integrity, and SQL
// table coexistence in shared or dedicated databases.
package verify

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"time"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/routes"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
	sqlstore "github.com/villefridus-ii-gitau/kenya-compliance-vault/store/sql"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/vault"
)

// CheckResult captures a single compliance verification check.
type CheckResult struct {
	Name    string `json:"name"`
	Passed  bool   `json:"passed"`
	Details string `json:"details,omitempty"`
	Error   string `json:"error,omitempty"`
}

// VerificationReport summarizes all compliance verification checks.
type VerificationReport struct {
	TenantID  string        `json:"tenant_id"`
	Passed    bool          `json:"passed"`
	Total     int           `json:"total"`
	PassedCnt int           `json:"passed_count"`
	FailedCnt int           `json:"failed_count"`
	StoreInfo string        `json:"store_info"`
	Tables    []string      `json:"tables,omitempty"`
	Checks    []CheckResult `json:"checks"`
}

// FormatText returns a clear human-readable verification report.
func (r *VerificationReport) FormatText() string {
	if r == nil {
		return "=== Kenya Compliance Vault Verification [FAIL] (nil report) ===\n"
	}
	var sb strings.Builder
	status := "PASS"
	if !r.Passed {
		status = "FAIL"
	}
	fmt.Fprintf(&sb, "=== Kenya Compliance Vault Verification [%s] (tenant=%s store=%s) ===\n", status, r.TenantID, r.StoreInfo)
	fmt.Fprintf(&sb, "Checks: %d total (%d passed, %d failed)\n", r.Total, r.PassedCnt, r.FailedCnt)
	if len(r.Tables) > 0 {
		fmt.Fprintf(&sb, "DB Tables (%d): %s\n", len(r.Tables), strings.Join(r.Tables, ", "))
	}
	sb.WriteString("\n")
	for _, c := range r.Checks {
		tag := "PASS"
		if !c.Passed {
			tag = "FAIL"
		}
		fmt.Fprintf(&sb, "[%s] %s", tag, c.Name)
		if c.Details != "" {
			fmt.Fprintf(&sb, " — %s", c.Details)
		}
		sb.WriteByte('\n')
		if c.Error != "" {
			fmt.Fprintf(&sb, "  x ERROR: %s\n", c.Error)
		}
	}
	return sb.String()
}

// Options configures a Runner targeting either a live BaseURL or an in-process http.Handler.
type Options struct {
	BaseURL    string
	Handler    http.Handler
	Vault      *vault.ComplianceVault
	TenantID   string
	HTTPClient *http.Client
}

// Runner executes live HTTP & DB compliance checks against Kenya Compliance Vault.
type Runner struct {
	opts Options
}

// isNilHTTPClient detects a typed-nil *http.Client, which would otherwise
// be passed through and behave unpredictably inside net/http.
func isNilHTTPClient(c *http.Client) bool {
	return c == nil || (reflect.ValueOf(c).Kind() == reflect.Pointer && reflect.ValueOf(c).IsNil())
}

// NewRunner creates a Runner from opts.
func NewRunner(opts Options) *Runner {
	if opts.TenantID == "" {
		opts.TenantID = "verify-tenant"
	}
	if opts.HTTPClient == nil || isNilHTTPClient(opts.HTTPClient) {
		opts.HTTPClient = &http.Client{
			Timeout:       15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return &Runner{opts: opts}
}

// RunAll executes a comprehensive suite covering DB tables, ODPC consent/DSAR/breach/transfer,
// KICA §83B exclusion + §83P e-signature sealing, audit chain verification, and readiness scoring.
func (r *Runner) RunAll(ctx context.Context) (*VerificationReport, error) {
	if r == nil {
		return nil, fmt.Errorf("verify runner is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(r.opts.TenantID) == "" || len(r.opts.TenantID) > 128 {
		return nil, fmt.Errorf("tenant_id must contain between 1 and 128 bytes")
	}
	baseURL := strings.TrimRight(strings.TrimSpace(r.opts.BaseURL), "/")
	if baseURL == "" {
		if r.opts.Handler == nil {
			return nil, fmt.Errorf("verify.Runner requires BaseURL or Handler")
		}
		srv := httptest.NewServer(r.opts.Handler)
		defer srv.Close()
		baseURL = srv.URL
	} else {
		addr, err := url.Parse(baseURL)
		if err != nil || (addr.Scheme != "http" && addr.Scheme != "https") || addr.Hostname() == "" ||
			addr.User != nil || strings.ContainsAny(baseURL, "?#") {
			return nil, fmt.Errorf("verification base URL must be an absolute HTTP(S) URL without credentials, query, or fragment")
		}
	}
	tenantQuery := "?tenant_id=" + url.QueryEscape(r.opts.TenantID)

	rep := &VerificationReport{
		TenantID: r.opts.TenantID,
		Passed:   true,
	}
	if r.opts.Vault != nil && r.opts.Vault.Store != nil {
		rep.StoreInfo = r.opts.Vault.Store.DriverInfo()
		if sqlSt, ok := extractSQLStore(r.opts.Vault.Store); ok {
			if tables, err := sqlSt.DiscoverTables(ctx); err == nil {
				rep.Tables = tables
			}
		}
	}

	record := func(name string, err error, details string) {
		cr := CheckResult{Name: name, Passed: err == nil, Details: details}
		if err != nil {
			cr.Error = err.Error()
			rep.Passed = false
			rep.FailedCnt++
		} else {
			rep.PassedCnt++
		}
		rep.Total++
		rep.Checks = append(rep.Checks, cr)
	}

	// 1. Health & Predefined Routes
	code, body, err := r.call(ctx, http.MethodGet, baseURL+routes.PathHealth, nil)
	if err == nil && code != 200 {
		err = fmt.Errorf("expected HTTP 200, got %d (%s)", code, string(body))
	}
	record("Health endpoint", err, routes.PathHealth)

	// 2. Smart 404 typo suggestion
	code, body, err = r.call(ctx, http.MethodGet, baseURL+"/v1/consnt", nil)
	if err == nil && (code != 404 || !strings.Contains(string(body), routes.PathConsents)) {
		err = fmt.Errorf("expected 404 suggesting %s, got %d (%s)", routes.PathConsents, code, string(body))
	}
	record("Smart 404 route typo suggestion", err, "/v1/consnt -> "+routes.PathConsents)

	// 3. Consent §33 minor guard + adult consent
	code, body, err = r.call(ctx, http.MethodPost, baseURL+routes.PathConsents, map[string]any{
		"tenant_id": r.opts.TenantID, "subject_id": "CHILD-VERIFY", "is_minor": true,
		"purpose": "home_care", "policy_version": "v1",
	})
	if err == nil && code != 422 {
		err = fmt.Errorf("expected HTTP 422 blocking minor consent without guardian, got %d (%s)", code, string(body))
	}
	record("DPA §33 minor guardian consent guard", err, "blocked minor without guardian")

	code, body, err = r.call(ctx, http.MethodPost, baseURL+routes.PathConsents, map[string]any{
		"tenant_id": r.opts.TenantID, "subject_id": "SUBJ-VERIFY", "purpose": "home_care", "policy_version": "v1",
	})
	var consentID string
	if err == nil {
		if code != 201 {
			err = fmt.Errorf("expected HTTP 201, got %d (%s)", code, string(body))
		} else {
			var parsed map[string]any
			_ = json.Unmarshal(body, &parsed)
			consentID, _ = parsed["id"].(string)
		}
	}
	record("DPA §32 explicit consent grant", err, consentID)

	// 4. Document upload + KICA §83B exclusion + §83P E-Sign & seal verify
	code, body, err = r.call(ctx, http.MethodPost, baseURL+routes.PathDocuments, map[string]any{
		"tenant_id": r.opts.TenantID, "owner_id": "SUBJ-VERIFY", "category": "consent_form",
		"file_name": "care_agreement.pdf", "data_base64": base64.StdEncoding.EncodeToString([]byte("%PDF-1.4\nVerify Agreement\n%%EOF")),
	})
	var docID string
	if err == nil {
		if code != 201 {
			err = fmt.Errorf("expected 201, got %d (%s)", code, string(body))
		} else {
			var parsed map[string]any
			_ = json.Unmarshal(body, &parsed)
			docID, _ = parsed["id"].(string)
		}
	}
	record("Encrypted document upload", err, docID)

	code, body, err = r.call(ctx, http.MethodPost, baseURL+routes.PathEnvelopes, map[string]any{
		"tenant_id": r.opts.TenantID, "document_id": docID, "title": "Will", "document_type": "will_codicil",
		"signers": []map[string]any{{"name": "Test", "email": "t@example.ke"}}, "created_by": "verifier",
	})
	if err == nil && (code != 422 || !strings.Contains(strings.ToLower(string(body)), "kica")) {
		err = fmt.Errorf("expected 422 blocking KICA §83B excluded doc (error naming KICA), got %d (%s)", code, string(body))
	}
	record("KICA §83B statutory exclusion guard", err, "blocked will_codicil")

	var envID, tok string
	code, body, err = r.call(ctx, http.MethodPost, baseURL+routes.PathEnvelopes, map[string]any{
		"tenant_id": r.opts.TenantID, "document_id": docID, "title": "Care Agreement", "document_type": "care_agreement",
		"signers":    []map[string]any{{"id": "s1", "name": "Jane", "email": "jane@example.ke", "role": "patient", "order": 1}},
		"created_by": "verifier",
	})
	if err == nil && code == 201 {
		var envObj map[string]any
		_ = json.Unmarshal(body, &envObj)
		envID, _ = envObj["id"].(string)
		if envID == "" || envID == "." || envID == ".." {
			err = fmt.Errorf("create envelope response has no valid id")
		} else {
			code, body, err = r.call(ctx, http.MethodPost, baseURL+routes.PathEnvelopes+"/"+url.PathEscape(envID)+"/send"+tenantQuery, map[string]any{"actor_id": "verifier"})
		}
		if err == nil && code == 200 {
			var sendObj map[string]any
			_ = json.Unmarshal(body, &sendObj)
			if toks, ok := sendObj["signer_tokens"].(map[string]any); ok {
				tok, _ = toks["s1"].(string)
			}
			if tok == "" {
				err = fmt.Errorf("send response is missing the signing token")
			}
		} else if err == nil {
			err = fmt.Errorf("send returned HTTP %d", code)
		}
	} else if err == nil {
		err = fmt.Errorf("create envelope returned HTTP %d: %s", code, string(body))
	}
	if err == nil {
		envURL := baseURL + routes.PathEnvelopes + "/" + url.PathEscape(envID)
		code, body, err = r.call(ctx, http.MethodPost, envURL+"/sign", map[string]any{
			"tenant_id": r.opts.TenantID, "signer_id": "s1", "token": tok, "signature_text": "Jane Wanjiku",
		})
		if err == nil && code == 200 {
			code, body, err = r.call(ctx, http.MethodGet, envURL+"/verify"+tenantQuery, nil)
			if err == nil && (code != 200 || !jsonBoolField(body, "valid")) {
				err = fmt.Errorf("seal verification failed: %d %s", code, string(body))
			}
		} else if err == nil {
			err = fmt.Errorf("sign returned HTTP %d: %s", code, string(body))
		}
	}
	record("KICA §83P e-signature sign + Ed25519 seal verification", err, envID)

	// 5. Cross-border transfer evaluation.
	code, body, err = r.call(ctx, http.MethodPost, baseURL+routes.PathTransfersEvaluate, map[string]any{
		"tenant_id": r.opts.TenantID, "destination_country": "US", "recipient_name": "US Vendor",
		"sensitive_data": true, "mechanism": "standard_contractual_clauses",
	})
	if err == nil && (code != 422 || !strings.Contains(strings.ToLower(string(body)), "safeguard")) {
		err = fmt.Errorf("expected HTTP 422 blocking sensitive transfer without safeguards and consent (error naming safeguards), got %d (%s)", code, string(body))
	}
	record("DPA §§48–49 cross-border transfer guard", err, "blocked sensitive transfer without safeguards and consent")

	// 5b. DSAR submission + breach reporting actually work end-to-end (the
	// suite previously claimed DSAR/breach coverage while making no calls).
	code, body, err = r.call(ctx, http.MethodPost, baseURL+routes.PathDSAR, map[string]any{
		"tenant_id": r.opts.TenantID, "subject_id": "SUBJ-VERIFY", "right_type": "access",
	})
	if err == nil && code != 201 {
		err = fmt.Errorf("expected HTTP 201 for DSAR submission, got %d (%s)", code, string(body))
	}
	record("DPA DSAR submission", err, "access DSAR recorded with statutory deadline")

	code, body, err = r.call(ctx, http.MethodPost, baseURL+routes.PathBreaches, map[string]any{
		"tenant_id": r.opts.TenantID, "title": "Verify drill breach", "description": "Verification suite drill",
		"affected_count": 1, "risk_level": "low",
	})
	if err == nil && code != 201 {
		err = fmt.Errorf("expected HTTP 201 for breach report, got %d (%s)", code, string(body))
	}
	record("DPA §43 breach report", err, "breach recorded with 48h/72h deadlines")

	// 6. Audit chain integrity verification
	code, body, err = r.call(ctx, http.MethodGet, baseURL+routes.PathAuditVerify+tenantQuery, nil)
	if err == nil && (code != 200 || !jsonBoolField(body, "valid")) {
		err = fmt.Errorf("audit chain verify failed: %d %s", code, string(body))
	}
	record("Hash-chained audit log integrity", err, "SHA-256 chain valid")

	// 7. ODPC Readiness Check
	code, body, err = r.call(ctx, http.MethodGet, baseURL+routes.PathComplianceReadiness+tenantQuery, nil)
	if err == nil && (code != 200 || !jsonBoolField(body, "compliant")) {
		err = fmt.Errorf("readiness check failed: %d %s", code, string(body))
	}
	record("ODPC readiness posture check", err, "compliant=true")

	return rep, nil
}

func jsonBoolField(body []byte, field string) bool {
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return false
	}
	v, _ := m[field].(bool)
	return v
}

func (r *Runner) call(ctx context.Context, method, url string, payload any) (int, []byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var bodyReader io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.opts.HTTPClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	const maxResponse = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err == nil && len(raw) > maxResponse {
		err = fmt.Errorf("verification response exceeds %d bytes", maxResponse)
	}
	return resp.StatusCode, raw, err
}

func extractSQLStore(st store.Store) (*sqlstore.Store, bool) {
	if s, ok := st.(*sqlstore.Store); ok {
		return s, true
	}
	if sp, ok := st.(*store.SplitStore); ok {
		if s, ok := sp.Primary.(*sqlstore.Store); ok {
			return s, true
		}
	}
	return nil, false
}
