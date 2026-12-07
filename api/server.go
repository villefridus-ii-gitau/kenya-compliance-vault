// Package api exposes Kenya Compliance Vault over HTTP/JSON alongside the
// embedded ODPC & SignuDoc Studio UI and one-line Mount onto any host *http.ServeMux.
package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/decision"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/esign"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/odpc"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/redaction"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/routes"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/storage"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/ui"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/values"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/vault"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/verify"
)

// MountOptions configures mounting the Kenya Compliance Vault API onto a host *http.ServeMux.
type MountOptions struct {
	Prefix string // Optional URL prefix such as "/api/compliance"
	// RequireIdentity requires a valid WithIdentity context for protected requests.
	// Health, the route catalog, the UI and HMAC webhooks remain accessible.
	RequireIdentity bool

	// DecisionEngine, when set, gates cross-border transfer evaluation with a
	// fail-closed decision result attached to the response.
	DecisionEngine *decision.Engine
	// ResolveTransferEvidence loads verified attestations for the scoped request.
	// Request references are lookup keys. The host validates the referenced records.
	ResolveTransferEvidence TransferEvidenceResolver
	// OutboxStore enables SignuDoc follow-ups. It must be the vault's primary
	// transactional store so jobs and envelope updates commit together.
	OutboxStore store.OutboxStore
	// Tokenizer, when set, adds reversible tokenization to the /v1/redact endpoint.
	Tokenizer *redaction.Tokenizer
}

// TransferEvidenceResolver supplies trusted evidence for a cross-border transfer.
type TransferEvidenceResolver func(context.Context, odpc.EvaluateTransferRequest) ([]decision.Attestation, error)

// MaxRequestBodyBytes caps every API request body (JSON, multipart and
// webhooks) to protect the process from memory exhaustion via oversized input.
const MaxRequestBodyBytes int64 = 32 << 20 // 32 MiB

// boundedBody caps a request body at limit bytes, returning
// *http.MaxBytesError past the cap. It deliberately avoids
// http.MaxBytesReader: the stdlib implementation on affected toolchains
// (GO-2026-6859) races on response headers when the limit trips.
type boundedBody struct {
	r         io.Reader
	limit     int64
	remaining int64
}

func newBoundedBody(r io.Reader, limit int64) *boundedBody {
	return &boundedBody{r: r, limit: limit, remaining: limit}
}

func (b *boundedBody) Read(p []byte) (int, error) {
	if b.remaining <= 0 {
		var probe [1]byte
		n, err := b.r.Read(probe[:])
		if n > 0 {
			b.remaining = -1
			return 0, &http.MaxBytesError{Limit: b.limit}
		}
		if err != nil {
			return 0, err
		}
		return 0, io.ErrNoProgress
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.r.Read(p)
	b.remaining -= int64(n)
	return n, err
}

func (b *boundedBody) Close() error {
	if c, ok := b.r.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

func isTooLarge(err error) bool {
	var maxErr *http.MaxBytesError
	return errors.As(err, &maxErr)
}

func writeDecodeError(w http.ResponseWriter, err error) {
	if isTooLarge(err) {
		writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	writeError(w, http.StatusBadRequest, err.Error())
}

// decodeJSON decodes a size-limited JSON body and writes a 400/413 response on failure.
// Trailing data is rejected so a body such as `{"a":1}{"a":2}` cannot be used to
// smuggle a second, silently ignored request past callers.
// Unknown or misspelled field names are also rejected: silently ignoring a
// typo such as "subject_typ":"child" would default the value and could bypass
// a statutory guard (e.g. the DPA §33 guardian check).
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	return decodeBody(w, r, dst, false)
}

func decodeOptionalJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	return decodeBody(w, r, dst, true)
}

// decodeJSONForbidding is decodeJSON plus rejection of server-assigned fields
// (such as "id" or "status") that a create request must not supply.
func decodeJSONForbidding(w http.ResponseWriter, r *http.Request, dst any, forbidden ...string) bool {
	return decodeBody(w, r, dst, false, forbidden...)
}

func decodeBody(w http.ResponseWriter, r *http.Request, dst any, optional bool, forbidden ...string) bool {
	if ct := strings.TrimSpace(r.Header.Get("Content-Type")); ct != "" {
		media, _, err := mime.ParseMediaType(ct)
		if err == nil && media != "" && media != "application/json" {
			writeError(w, http.StatusBadRequest, "Content-Type must be application/json")
			return false
		}
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, MaxRequestBodyBytes+1))
	if err != nil {
		writeDecodeError(w, err)
		return false
	}
	if int64(len(raw)) > MaxRequestBodyBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return false
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		if optional {
			return true
		}
		writeError(w, http.StatusBadRequest, "request body is required (expected a JSON object)")
		return false
	}
	if string(trimmed) == "null" {
		if optional {
			return true
		}
		writeError(w, http.StatusBadRequest, "request body must be a JSON object, not null")
		return false
	}
	if dup := findDuplicateJSONKey(raw); dup != "" {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("duplicate JSON field %q", dup))
		return false
	}
	for _, field := range forbidden {
		if bodyHasTopLevelField(raw, field) {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("field %q is assigned by the server", field))
			return false
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		msg := err.Error()
		if field, ok := strings.CutPrefix(msg, "json: unknown field "); ok {
			name := strings.Trim(strings.TrimSpace(field), `"`)
			if sug := values.Closest(name, structJSONFieldNames(dst)); sug != "" {
				msg += fmt.Sprintf(" — did you mean %q?", sug)
			}
		}
		writeError(w, http.StatusBadRequest, msg)
		return false
	}
	if dec.More() {
		writeError(w, http.StatusBadRequest, "unexpected trailing JSON data")
		return false
	}
	return true
}

// findDuplicateJSONKey scans a JSON document for an object key repeated at
// the same level (which the standard decoder would silently last-win).
func findDuplicateJSONKey(raw []byte) string {
	dec := json.NewDecoder(bytes.NewReader(raw))
	return scanJSONValue(dec)
}

func scanJSONValue(dec *json.Decoder) string {
	tok, err := dec.Token()
	if err != nil {
		return ""
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return ""
	}
	switch delim {
	case '{':
		seen := make(map[string]bool)
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return ""
			}
			key, _ := keyTok.(string)
			if seen[key] {
				return key
			}
			seen[key] = true
			if dup := scanJSONValue(dec); dup != "" {
				return dup
			}
		}
		_, _ = dec.Token()
	case '[':
		for dec.More() {
			if dup := scanJSONValue(dec); dup != "" {
				return dup
			}
		}
		_, _ = dec.Token()
	}
	return ""
}

// bodyHasTopLevelField reports whether raw (a JSON object) contains the
// field at the top level, case-insensitively to match Go's decoder.
func bodyHasTopLevelField(raw []byte, field string) bool {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return false
	}
	for key := range obj {
		if strings.EqualFold(key, field) {
			return true
		}
	}
	return false
}

// structJSONFieldNames lists the JSON field names accepted by dst's type,
// including embedded structs, for did-you-mean suggestions.
func structJSONFieldNames(dst any) []string {
	typ := reflect.TypeOf(dst)
	for typ != nil && typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	if typ == nil || typ.Kind() != reflect.Struct {
		return nil
	}
	var out []string
	var walk func(reflect.Type)
	walk = func(st reflect.Type) {
		for st.Kind() == reflect.Pointer {
			st = st.Elem()
		}
		if st.Kind() != reflect.Struct {
			return
		}
		for i := 0; i < st.NumField(); i++ {
			f := st.Field(i)
			tag := f.Tag.Get("json")
			name, _, _ := strings.Cut(tag, ",")
			if name == "-" {
				continue
			}
			if f.Anonymous && name == "" {
				walk(f.Type)
				continue
			}
			if name != "" {
				out = append(out, name)
			} else {
				out = append(out, f.Name)
			}
		}
	}
	walk(typ)
	return out
}

// Server exposes all Kenya Compliance Vault endpoints over HTTP.
type Server struct {
	Vault            *vault.ComplianceVault
	mux              *http.ServeMux
	requireIdentity  bool
	uiHTML           string
	decisions        *decision.Engine
	transferEvidence TransferEvidenceResolver
	webhookOutbox    bool
	tokenizer        *redaction.Tokenizer
}

// NewServer constructs an HTTP Server bound to v. A nil v is tolerated at
// construction time: the returned server answers every request with 503
// ("compliance vault server is not configured") instead of panicking.
func NewServer(v *vault.ComplianceVault) *Server {
	s := &Server{
		Vault:  v,
		mux:    http.NewServeMux(),
		uiHTML: ui.IndexHTML,
	}
	s.registerRoutes()
	return s
}

// Mount attaches the Kenya Compliance Vault HTTP server onto mux under opts.Prefix.
func Mount(mux *http.ServeMux, v *vault.ComplianceVault, opts MountOptions) (*Server, error) {
	if mux == nil || v == nil {
		return nil, fmt.Errorf("mux and vault are required")
	}
	if err := routes.ValidatePrefix(opts.Prefix); err != nil {
		return nil, err
	}
	srv := NewServer(v)
	srv.requireIdentity = opts.RequireIdentity
	srv.decisions = opts.DecisionEngine
	srv.transferEvidence = opts.ResolveTransferEvidence
	if opts.OutboxStore != nil {
		primary, err := store.TransactionalOutbox(v.Store)
		if err != nil {
			return nil, err
		}
		if !reflect.ValueOf(primary).Comparable() || primary != opts.OutboxStore {
			return nil, fmt.Errorf("the webhook outbox must be the vault's primary transactional store")
		}
		srv.webhookOutbox = true
	}
	srv.tokenizer = opts.Tokenizer
	prefix := routes.NormalizePrefix(opts.Prefix)
	var handler http.Handler = srv
	if prefix != "" {
		handler = http.StripPrefix(prefix, srv)
		srv.uiHTML = strings.Replace(ui.IndexHTML, `data-api-prefix=""`, `data-api-prefix="`+html.EscapeString(prefix)+`"`, 1)
	}
	if err := registerMount(mux, prefix+"/", handler); err != nil {
		return nil, err
	}
	return srv, nil
}

func registerMount(mux *http.ServeMux, pattern string, handler http.Handler) (err error) {
	defer func() {
		if conflict := recover(); conflict != nil {
			err = fmt.Errorf("registering vault mount %q: %v", pattern, conflict)
		}
	}()
	mux.Handle(pattern, handler)
	return nil
}

// ServeHTTP dispatches HTTP requests to the registered compliance endpoints.
// All request bodies are size-limited before any handler reads them.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if s == nil || s.Vault == nil || s.mux == nil {
		writeError(w, http.StatusServiceUnavailable, "compliance vault server is not configured")
		return
	}
	if s.requireIdentity {
		switch r.URL.EscapedPath() {
		case "/", routes.PathHealth, routes.PathRoutes, routes.PathUI, routes.PathSignuDocWebhook:
		default:
			trusted, _ := r.Context().Value(identityKey{}).(identity)
			if !trusted.valid() {
				writeError(w, http.StatusUnauthorized, "authenticated tenant and actor are required")
				return
			}
		}
	}
	if r.ContentLength > MaxRequestBodyBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	if r.Body == nil {
		r.Body = http.NoBody
	}
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = newBoundedBody(r.Body, MaxRequestBodyBytes)
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc(routes.PathHealth, s.handleHealth)
	s.mux.HandleFunc(routes.PathRoutes, s.handleRoutes)
	s.mux.HandleFunc(routes.PathComplianceReadiness, s.handleReadiness)

	s.mux.HandleFunc(routes.PathDocuments, s.handleDocuments)
	s.mux.HandleFunc(routes.PathDocuments+"/", s.handleDocumentItem)

	s.mux.HandleFunc(routes.PathEnvelopes, s.handleEnvelopes)
	s.mux.HandleFunc(routes.PathEnvelopes+"/", s.handleEnvelopeItem)
	s.mux.HandleFunc(routes.PathSignuDocWebhook, s.handleSignuDocWebhook)

	s.mux.HandleFunc(routes.PathConsents, s.handleConsents)
	s.mux.HandleFunc(routes.PathConsentsCheck, s.handleConsentCheck)
	s.mux.HandleFunc(routes.PathConsents+"/", s.handleConsentItem)

	s.mux.HandleFunc(routes.PathDSAR, s.handleDSARs)
	s.mux.HandleFunc(routes.PathDSARPortability, s.handleDSARPortability)
	s.mux.HandleFunc(routes.PathDSAR+"/", s.handleDSARItem)

	s.mux.HandleFunc(routes.PathBreaches, s.handleBreaches)
	s.mux.HandleFunc(routes.PathBreaches+"/", s.handleBreachItem)

	s.mux.HandleFunc(routes.PathTransfersEvaluate, s.handleTransferEvaluate)
	s.mux.HandleFunc(routes.PathTransfers, s.handleTransfersList)

	s.mux.HandleFunc(routes.PathRetentionPolicies, s.handleRetentionPolicies)
	s.mux.HandleFunc(routes.PathRetentionDue, s.handleRetentionDue)

	s.mux.HandleFunc(routes.PathLicenses, s.handleLicenses)
	s.mux.HandleFunc(routes.PathLicensesExpiring, s.handleLicensesExpiring)

	s.mux.HandleFunc(routes.PathAudit, s.handleAuditList)
	s.mux.HandleFunc(routes.PathAuditVerify, s.handleAuditVerify)

	s.mux.HandleFunc(routes.PathRedact, s.handleRedact)
	s.mux.HandleFunc(routes.PathVerifyRun, s.handleVerifyRun)

	s.mux.HandleFunc(routes.PathUI, s.handleUI)
	s.mux.HandleFunc("/", s.handleFallback)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if !readOnly(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"service": "kenya-compliance-vault",
		"store":   s.Vault.Store.DriverInfo(),
	})
}

func (s *Server) handleRoutes(w http.ResponseWriter, r *http.Request) {
	if !s.queryGuard(w, r, "category") {
		return
	}
	if !readOnly(w, r) {
		return
	}
	if r.URL.Query().Has("category") && strings.TrimSpace(r.URL.Query().Get("category")) == "" {
		writeError(w, http.StatusBadRequest, "category must not be empty (use all)")
		return
	}
	cat := r.URL.Query().Get("category")
	list, err := routes.ResolvePredefined(cat)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"routes": list})
}

func (s *Server) handleReadiness(w http.ResponseWriter, r *http.Request) {
	if !s.queryGuard(w, r, "tenant_id") {
		return
	}
	if !readOnly(w, r) {
		return
	}
	var tenantID string
	if !s.scope(w, r, &tenantID, nil) {
		return
	}
	rep, err := s.Vault.Readiness.Check(r.Context(), tenantID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleDocuments(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if !s.queryGuard(w, r, "tenant_id", "actor_id", "limit", "offset", "owner_id", "category") {
			return
		}
		f, ok := s.listFilter(w, r)
		if !ok {
			return
		}
		f.SubjectID = r.URL.Query().Get("owner_id")
		f.Category = r.URL.Query().Get("category")
		docs, err := s.Vault.Store.ListDocuments(r.Context(), f)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"documents": docs})

	case http.MethodPost:
		ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		var req vault.UploadDocumentRequest
		if ct == "multipart/form-data" {
			// The body limit also bounds the in-memory multipart file, so
			// plaintext uploads do not have to be spooled to a temp directory.
			if err := r.ParseMultipartForm(MaxRequestBodyBytes); err != nil {
				writeDecodeError(w, err)
				return
			}
			defer r.MultipartForm.RemoveAll()
			f, hdr, err := r.FormFile("file")
			if err != nil {
				writeError(w, http.StatusBadRequest, "missing multipart 'file'")
				return
			}
			defer f.Close()
			// The request body is already capped, but bound the file part too so
			// a multipart parser cannot hand us an unexpectedly large reader.
			data, err := io.ReadAll(io.LimitReader(f, MaxRequestBodyBytes+1))
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			if int64(len(data)) > MaxRequestBodyBytes {
				writeError(w, http.StatusRequestEntityTooLarge, "uploaded file too large")
				return
			}
			req.Data = data
			req.FileName = hdr.Filename
			req.TenantID = r.PostForm.Get("tenant_id")
			req.OwnerID = r.PostForm.Get("owner_id")
			req.Category = r.PostForm.Get("category")
			req.ActorID = r.PostForm.Get("actor_id")
			req.ContentType = hdr.Header.Get("Content-Type")
			req.Classification = store.DataClassification(r.PostForm.Get("classification"))
		} else {
			var body struct {
				vault.UploadDocumentRequest
				DataBase64 string `json:"data_base64"`
				Content    string `json:"content"`
			}
			if !decodeJSON(w, r, &body) {
				return
			}
			req = body.UploadDocumentRequest
			if body.DataBase64 != "" && body.Content != "" {
				writeError(w, http.StatusBadRequest, "supply either data_base64 or content, not both")
				return
			}
			if body.DataBase64 != "" {
				dec, err := base64.StdEncoding.DecodeString(body.DataBase64)
				if err != nil {
					writeError(w, http.StatusBadRequest, "invalid data_base64: "+err.Error())
					return
				}
				req.Data = dec
			} else if body.Content != "" {
				req.Data = []byte(body.Content)
			}
		}

		if !s.scope(w, r, &req.TenantID, &req.ActorID) {
			return
		}
		doc, err := s.Vault.UploadDocument(r.Context(), req)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, doc)

	default:
		writeError(w, http.StatusMethodNotAllowed, "GET or POST required")
	}
}

func (s *Server) handleDocumentItem(w http.ResponseWriter, r *http.Request) {
	parts := itemPath(r, routes.PathDocuments)
	if len(parts) == 0 || parts[0] == "" {
		// Trailing slash on the collection URL behaves like the collection.
		s.handleDocuments(w, r)
		return
	}
	id := parts[0]
	if len(parts) == 1 {
		if !readOnly(w, r) {
			return
		}
		var tenantID, actorID string
		if !s.scope(w, r, &tenantID, &actorID) {
			return
		}
		doc, data, err := s.Vault.DownloadDocument(r.Context(), tenantID, id, actorID)
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, store.ErrNotFound) || errors.Is(err, storage.ErrBlobNotFound) {
				status = http.StatusNotFound
			} else if errors.Is(err, storage.ErrBlobTampered) {
				status = http.StatusConflict
			}
			writeError(w, status, err.Error())
			return
		}
		writeDocument(w, r, doc, data)
		return
	}

	if len(parts) == 2 {
		if !postOnly(w, r) {
			return
		}
		var body struct {
			TenantID string `json:"tenant_id"`
			Reason   string `json:"reason"`
			ActorID  string `json:"actor_id"`
		}
		if !decodeOptionalJSON(w, r, &body) {
			return
		}
		if !s.scope(w, r, &body.TenantID, &body.ActorID) {
			return
		}
		switch parts[1] {
		case "legal-hold":
			doc, err := s.Vault.Retention.PlaceLegalHold(r.Context(), body.TenantID, id, body.Reason, body.ActorID)
			if err != nil {
				status := http.StatusInternalServerError
				switch {
				case errors.Is(err, store.ErrNotFound):
					status = http.StatusNotFound
				case errors.Is(err, odpc.ErrDisposalStarted), errors.Is(err, store.ErrConflict):
					status = http.StatusConflict
				}
				writeError(w, status, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, doc)
			return
		case "dispose":
			doc, err := s.Vault.Retention.DisposeDocument(r.Context(), body.TenantID, id, body.ActorID)
			if err != nil {
				status := http.StatusBadRequest
				if errors.Is(err, odpc.ErrLegalHoldActive) || errors.Is(err, odpc.ErrRetentionActive) ||
					errors.Is(err, odpc.ErrDisposalRequiresApplication) || errors.Is(err, store.ErrConflict) {
					status = http.StatusConflict
				}
				writeError(w, status, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, doc)
			return
		}
	}
	writeError(w, http.StatusNotFound, "unknown document operation")
}

// Stream the base64 response so large downloads do not allocate a second
// document-sized buffer just to serialize JSON.
func writeDocument(w http.ResponseWriter, r *http.Request, doc *store.Document, data []byte) {
	metadata, err := json.Marshal(doc)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	const prefix = `{"document":`
	const dataKey = `,"data_base64":"`
	const suffix = "\"}\n"
	size := len(prefix) + len(metadata) + len(dataKey) + base64.StdEncoding.EncodedLen(len(data)) + len(suffix)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(size))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	buf := bufio.NewWriterSize(w, min(size, 32<<10))
	_, _ = buf.WriteString(prefix)
	_, _ = buf.Write(metadata)
	_, _ = buf.WriteString(dataKey)
	encoder := base64.NewEncoder(base64.StdEncoding, buf)
	if _, err := encoder.Write(data); err != nil {
		return
	}
	if err := encoder.Close(); err != nil {
		return
	}
	_, _ = buf.WriteString(suffix)
	_ = buf.Flush()
}

func (s *Server) handleEnvelopes(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if !s.queryGuard(w, r, "tenant_id", "actor_id", "limit", "offset", "status") {
			return
		}
		f, ok := s.listFilter(w, r)
		if !ok {
			return
		}
		status, ok := canonicalQueryValue(w, r, "status", string(store.EnvelopeDraft), string(store.EnvelopeSent), string(store.EnvelopeInProgress), string(store.EnvelopeCompleted), string(store.EnvelopeDeclined), string(store.EnvelopeVoided), string(store.EnvelopeExpired))
		if !ok {
			return
		}
		f.Status = status
		list, err := s.Vault.ESign.List(r.Context(), f)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		for i, env := range list {
			list[i] = publicEnvelope(env)
		}
		writeJSON(w, http.StatusOK, map[string]any{"envelopes": list})
	case http.MethodPost:
		var req esign.CreateEnvelopeRequest
		if !decodeJSON(w, r, &req) {
			return
		}
		if !s.scope(w, r, &req.TenantID, &req.CreatedBy) {
			return
		}
		env, err := s.Vault.ESign.CreateEnvelope(r.Context(), req)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, esign.ErrKICAExcludedDocument) {
				status = http.StatusUnprocessableEntity
			}
			writeError(w, status, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, publicEnvelope(env))
	default:
		writeError(w, http.StatusMethodNotAllowed, "GET or POST required")
	}
}

func (s *Server) handleEnvelopeItem(w http.ResponseWriter, r *http.Request) {
	parts := itemPath(r, routes.PathEnvelopes)
	if len(parts) == 0 || parts[0] == "" {
		s.handleEnvelopes(w, r)
		return
	}
	id := parts[0]
	if len(parts) == 1 {
		if !readOnly(w, r) {
			return
		}
		var tenantID string
		if !s.scope(w, r, &tenantID, nil) {
			return
		}
		env, err := s.Vault.ESign.Get(r.Context(), tenantID, id)
		if err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, publicEnvelope(env))
		return
	}

	if len(parts) == 2 {
		switch parts[1] {
		case "send":
			if !postOnly(w, r) {
				return
			}
			var body struct {
				TenantID string `json:"tenant_id"`
				ActorID  string `json:"actor_id"`
			}
			if !decodeOptionalJSON(w, r, &body) {
				return
			}
			if !s.scope(w, r, &body.TenantID, &body.ActorID) {
				return
			}
			res, err := s.Vault.ESign.SendEnvelope(r.Context(), body.TenantID, id, body.ActorID)
			if err != nil {
				writeSigningError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, esign.SendResult{Envelope: publicEnvelope(res.Envelope), SignerTokens: res.SignerTokens})
			return

		case "sign":
			if !postOnly(w, r) {
				return
			}
			var req esign.SignRequest
			if !decodeJSON(w, r, &req) {
				return
			}
			req.EnvelopeID = id
			if !s.scope(w, r, &req.TenantID, nil) {
				return
			}
			req.IPAddress, _, _ = net.SplitHostPort(r.RemoteAddr)
			req.UserAgent = r.UserAgent()
			env, err := s.Vault.ESign.Sign(r.Context(), req)
			if err != nil {
				writeSigningError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, publicEnvelope(env))
			return

		case "decline":
			if !postOnly(w, r) {
				return
			}
			var body struct {
				TenantID string `json:"tenant_id"`
				SignerID string `json:"signer_id"`
				Token    string `json:"token"`
				Reason   string `json:"reason"`
			}
			if !decodeJSON(w, r, &body) {
				return
			}
			if !s.scope(w, r, &body.TenantID, nil) {
				return
			}
			env, err := s.Vault.ESign.Decline(r.Context(), body.TenantID, id, body.SignerID, body.Token, body.Reason)
			if err != nil {
				writeSigningError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, publicEnvelope(env))
			return

		case "certificate":
			var tenantID string
			if !readOnly(w, r) || !s.scope(w, r, &tenantID, nil) {
				return
			}
			cert, err := s.Vault.ESign.GetCertificate(r.Context(), tenantID, id)
			if err != nil {
				writeError(w, http.StatusNotFound, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, cert)
			return

		case "verify":
			var tenantID string
			if !readOnly(w, r) || !s.scope(w, r, &tenantID, nil) {
				return
			}
			ver, err := s.Vault.ESign.VerifySeal(r.Context(), tenantID, id)
			if err != nil {
				writeError(w, http.StatusNotFound, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, ver)
			return
		}
	}
	writeError(w, http.StatusNotFound, "unknown envelope operation")
}

func publicEnvelope(env *store.Envelope) *store.Envelope {
	result := *env
	result.Signers = append([]store.Signer(nil), env.Signers...)
	for i := range result.Signers {
		result.Signers[i].TokenHash = ""
	}
	return &result
}

func writeSigningError(w http.ResponseWriter, err error) {
	status := http.StatusUnprocessableEntity
	switch {
	case errors.Is(err, store.ErrConflict):
		status = http.StatusConflict
	case errors.Is(err, store.ErrNotFound):
		status = http.StatusNotFound
	case errors.Is(err, esign.ErrInvalidSigningToken), errors.Is(err, esign.ErrSignerVerificationFailed):
		status = http.StatusUnauthorized
	case errors.Is(err, esign.ErrSignerVerificationUnavailable):
		status = http.StatusServiceUnavailable
	}
	writeError(w, status, err.Error())
}

func (s *Server) handleSignuDocWebhook(w http.ResponseWriter, r *http.Request) {
	if !postOnly(w, r) {
		return
	}
	body, err := io.ReadAll(newBoundedBody(r.Body, esign.MaxWebhookBytes))
	if err != nil {
		writeDecodeError(w, err)
		return
	}
	var env *store.Envelope
	var jobID string
	if s.webhookOutbox {
		env, jobID, err = s.Vault.SignuDoc.VerifyAndEnqueueWebhookDelivery(r.Context(), r.Header, body)
	} else {
		env, err = s.Vault.SignuDoc.VerifyAndIngestWebhookDelivery(r.Context(), r.Header, body)
	}
	if err != nil {
		status := http.StatusUnprocessableEntity
		switch {
		case errors.Is(err, esign.ErrInvalidWebhookSignature):
			status = http.StatusUnauthorized
		case errors.Is(err, esign.ErrWebhookNotConfigured):
			status = http.StatusServiceUnavailable
		case errors.Is(err, store.ErrConflict):
			status = http.StatusConflict
		case errors.Is(err, esign.ErrWebhookPersistence), errors.Is(err, store.ErrTransactionalOutboxRequired):
			writeError(w, http.StatusServiceUnavailable, "webhook could not be persisted")
			return
		}
		writeError(w, status, err.Error())
		return
	}
	if env == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	response := map[string]any{"id": env.ID, "status": env.Status}
	if jobID != "" {
		response["outbox_job_id"] = jobID
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) handleConsents(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if !s.queryGuard(w, r, "tenant_id", "actor_id", "limit", "offset", "subject_id", "purpose", "status") {
			return
		}
		f, ok := s.listFilter(w, r)
		if !ok {
			return
		}
		status, ok := canonicalQueryValue(w, r, "status", string(store.ConsentGranted), string(store.ConsentWithdrawn), string(store.ConsentExpired))
		if !ok {
			return
		}
		f.SubjectID = r.URL.Query().Get("subject_id")
		f.Purpose = r.URL.Query().Get("purpose")
		f.Status = status
		list, err := s.Vault.Consent.List(r.Context(), f)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"consents": list})
	case http.MethodPost:
		var req odpc.GrantConsentRequest
		if !decodeJSON(w, r, &req) {
			return
		}
		if !s.scope(w, r, &req.TenantID, &req.ActorID) {
			return
		}
		rec, err := s.Vault.Consent.Grant(r.Context(), req)
		if err != nil {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, rec)
	default:
		writeError(w, http.StatusMethodNotAllowed, "GET or POST required")
	}
}

func (s *Server) handleConsentCheck(w http.ResponseWriter, r *http.Request) {
	if !s.queryGuard(w, r, "tenant_id", "subject_id", "purpose") {
		return
	}
	if !readOnly(w, r) {
		return
	}
	var tenantID string
	if !s.scope(w, r, &tenantID, nil) {
		return
	}
	q := r.URL.Query()
	subjectID, purpose := q.Get("subject_id"), q.Get("purpose")
	if strings.TrimSpace(subjectID) == "" || strings.TrimSpace(purpose) == "" {
		writeError(w, http.StatusBadRequest, "subject_id and purpose are required")
		return
	}
	ok, rec, err := s.Vault.Consent.HasValidConsent(r.Context(), tenantID, subjectID, purpose)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"valid": ok, "consent": rec})
}

func (s *Server) handleConsentItem(w http.ResponseWriter, r *http.Request) {
	parts := itemPath(r, routes.PathConsents)
	if len(parts) == 0 {
		s.handleConsents(w, r)
		return
	}
	if len(parts) == 2 && parts[1] == "withdraw" {
		if !postOnly(w, r) {
			return
		}
		var body struct {
			TenantID string `json:"tenant_id"`
			ActorID  string `json:"actor_id"`
		}
		if !decodeOptionalJSON(w, r, &body) {
			return
		}
		if !s.scope(w, r, &body.TenantID, &body.ActorID) {
			return
		}
		rec, err := s.Vault.Consent.Withdraw(r.Context(), body.TenantID, parts[0], body.ActorID)
		if err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, rec)
		return
	}
	writeError(w, http.StatusNotFound, "unknown consent operation")
}

func (s *Server) handleDSARs(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if !s.queryGuard(w, r, "tenant_id", "actor_id", "limit", "offset", "subject_id", "status") {
			return
		}
		f, ok := s.listFilter(w, r)
		if !ok {
			return
		}
		status, ok := canonicalQueryValue(w, r, "status", string(store.DSARReceived), string(store.DSARInReview), string(store.DSARCompleted), string(store.DSARRejected))
		if !ok {
			return
		}
		f.SubjectID = r.URL.Query().Get("subject_id")
		f.Status = status
		list, err := s.Vault.DSAR.List(r.Context(), f)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"dsars": list})
	case http.MethodPost:
		var req odpc.SubmitDSARRequest
		if !decodeJSON(w, r, &req) {
			return
		}
		if !s.scope(w, r, &req.TenantID, &req.ActorID) {
			return
		}
		rec, err := s.Vault.DSAR.Submit(r.Context(), req)
		if err != nil {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, rec)
	default:
		writeError(w, http.StatusMethodNotAllowed, "GET or POST required")
	}
}

func (s *Server) handleDSARPortability(w http.ResponseWriter, r *http.Request) {
	if !s.queryGuard(w, r, "tenant_id", "subject_id") {
		return
	}
	if !readOnly(w, r) {
		return
	}
	var tenantID string
	if !s.scope(w, r, &tenantID, nil) {
		return
	}
	subjectID := r.URL.Query().Get("subject_id")
	if strings.TrimSpace(subjectID) == "" {
		writeError(w, http.StatusBadRequest, "subject_id is required")
		return
	}
	pkg, err := s.Vault.DSAR.BuildPortabilityExport(r.Context(), tenantID, subjectID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, pkg)
}

func (s *Server) handleDSARItem(w http.ResponseWriter, r *http.Request) {
	parts := itemPath(r, routes.PathDSAR)
	if len(parts) == 0 {
		s.handleDSARs(w, r)
		return
	}
	if len(parts) == 2 && parts[1] == "complete" {
		if !postOnly(w, r) {
			return
		}
		var body struct {
			TenantID      string         `json:"tenant_id"`
			Summary       string         `json:"summary"`
			ExportPayload map[string]any `json:"export_payload"`
			ActorID       string         `json:"actor_id"`
		}
		if !decodeOptionalJSON(w, r, &body) {
			return
		}
		if !s.scope(w, r, &body.TenantID, &body.ActorID) {
			return
		}
		rec, err := s.Vault.DSAR.Complete(r.Context(), body.TenantID, parts[0], body.Summary, body.ExportPayload, body.ActorID)
		if err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, rec)
		return
	}
	writeError(w, http.StatusNotFound, "unknown DSAR operation")
}

func (s *Server) handleBreaches(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if !s.queryGuard(w, r, "tenant_id", "actor_id", "limit", "offset", "status") {
			return
		}
		f, ok := s.listFilter(w, r)
		if !ok {
			return
		}
		status, ok := canonicalQueryValue(w, r, "status", "open", "assessed", "odpc_notified", "resolved")
		if !ok {
			return
		}
		f.Status = status
		list, err := s.Vault.Breach.List(r.Context(), f)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"breaches": list})
	case http.MethodPost:
		var req odpc.ReportBreachRequest
		if !decodeJSON(w, r, &req) {
			return
		}
		if !s.scope(w, r, &req.TenantID, &req.ActorID) {
			return
		}
		inc, err := s.Vault.Breach.Report(r.Context(), req)
		if err != nil {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, inc)
	default:
		writeError(w, http.StatusMethodNotAllowed, "GET or POST required")
	}
}

func (s *Server) handleBreachItem(w http.ResponseWriter, r *http.Request) {
	parts := itemPath(r, routes.PathBreaches)
	if len(parts) == 0 {
		s.handleBreaches(w, r)
		return
	}
	if len(parts) != 2 {
		writeError(w, http.StatusNotFound, "unknown breach operation")
		return
	}
	id := parts[0]
	switch parts[1] {
	case "notify-odpc":
		if !postOnly(w, r) {
			return
		}
		var body struct {
			TenantID string `json:"tenant_id"`
			ActorID  string `json:"actor_id"`
		}
		if !decodeOptionalJSON(w, r, &body) {
			return
		}
		if !s.scope(w, r, &body.TenantID, &body.ActorID) {
			return
		}
		inc, err := s.Vault.Breach.NotifyODPC(r.Context(), body.TenantID, id, body.ActorID)
		if err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, inc)
	case "odpc-notice":
		var tenantID string
		if !readOnly(w, r) || !s.scope(w, r, &tenantID, nil) {
			return
		}
		notice, err := s.Vault.Breach.GenerateODPCNotice(r.Context(), tenantID, id)
		if err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, notice)
	default:
		writeError(w, http.StatusNotFound, "unknown breach operation")
	}
}

func (s *Server) handleTransferEvaluate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req odpc.EvaluateTransferRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if !s.scope(w, r, &req.TenantID, &req.ActorID) {
		return
	}
	var verdict *decision.Result
	if s.decisions != nil {
		var evidence []decision.Attestation
		if s.transferEvidence != nil {
			var err error
			evidence, err = s.transferEvidence(r.Context(), req)
			if err != nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{
					"error": "transfer evidence is unavailable", "code": "EVIDENCE_UNAVAILABLE",
				})
				return
			}
		}
		result := s.decisions.Decide(r.Context(), decision.Input{
			TenantID: req.TenantID, SubjectID: req.SubjectID,
			Operation: "transfer.evaluate", Evidence: evidence,
		})
		verdict = &result
		if !result.Passed() {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
				"error": "transfer decision denied", "decision": verdict,
			})
			return
		}
	}

	tr, err := s.Vault.Transfer.EvaluateAndRecord(r.Context(), req)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, odpc.ErrCrossBorderTransferBlocked) {
			status = http.StatusUnprocessableEntity
		}
		response := map[string]any{"error": err.Error(), "transfer": tr}
		if verdict != nil {
			response["decision"] = verdict
		}
		writeJSON(w, status, response)
		return
	}
	if s.decisions == nil {
		writeJSON(w, http.StatusOK, tr)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"transfer": tr, "decision": verdict})
}

func (s *Server) handleTransfersList(w http.ResponseWriter, r *http.Request) {
	if !s.queryGuard(w, r, "tenant_id", "actor_id", "limit", "offset") {
		return
	}
	if !readOnly(w, r) {
		return
	}
	f, ok := s.listFilter(w, r)
	if !ok {
		return
	}
	list, err := s.Vault.Transfer.List(r.Context(), f)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"transfers": list})
}

func (s *Server) handleRetentionPolicies(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if !s.queryGuard(w, r, "tenant_id", "actor_id", "limit", "offset", "category") {
			return
		}
		f, ok := s.listFilter(w, r)
		if !ok {
			return
		}
		f.Category = r.URL.Query().Get("category")
		list, err := s.Vault.Store.ListRetentionPolicies(r.Context(), f)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"policies": list})
	case http.MethodPost:
		var pol store.RetentionPolicy
		if !decodeJSONForbidding(w, r, &pol, "id", "active", "created_at") {
			return
		}
		if !s.scope(w, r, &pol.TenantID, nil) {
			return
		}
		if pol.ID != "" {
			writeError(w, http.StatusBadRequest, "retention policy id is assigned by the server")
			return
		}
		created, err := s.Vault.Retention.RegisterPolicy(r.Context(), &pol)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, created)
	default:
		writeError(w, http.StatusMethodNotAllowed, "GET or POST required")
	}
}

func (s *Server) handleRetentionDue(w http.ResponseWriter, r *http.Request) {
	if !s.queryGuard(w, r, "tenant_id") {
		return
	}
	if !readOnly(w, r) {
		return
	}
	var tenantID string
	if !s.scope(w, r, &tenantID, nil) {
		return
	}
	due, err := s.Vault.Retention.ListDueForDisposal(r.Context(), tenantID, time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"due_documents": due})
}

func (s *Server) handleLicenses(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if !s.queryGuard(w, r, "tenant_id", "actor_id", "limit", "offset", "entity_id", "status") {
			return
		}
		f, ok := s.listFilter(w, r)
		if !ok {
			return
		}
		status, ok := canonicalQueryValue(w, r, "status", "active", "expiring_soon", "expired", "revoked")
		if !ok {
			return
		}
		f.EntityID = r.URL.Query().Get("entity_id")
		f.Status = status
		list, err := s.Vault.Store.ListLicenses(r.Context(), f)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"licenses": list})
	case http.MethodPost:
		var lic store.ComplianceLicense
		if !decodeJSONForbidding(w, r, &lic, "id", "status") {
			return
		}
		if !s.scope(w, r, &lic.TenantID, nil) {
			return
		}
		if lic.ID != "" {
			writeError(w, http.StatusBadRequest, "licence id is assigned by the server")
			return
		}
		created, err := s.Vault.Retention.RegisterLicense(r.Context(), &lic)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, created)
	default:
		writeError(w, http.StatusMethodNotAllowed, "GET or POST required")
	}
}

func (s *Server) handleLicensesExpiring(w http.ResponseWriter, r *http.Request) {
	if !s.queryGuard(w, r, "tenant_id", "days") {
		return
	}
	if !readOnly(w, r) {
		return
	}
	var tenantID string
	if !s.scope(w, r, &tenantID, nil) {
		return
	}
	var days int
	if raw := strings.TrimSpace(r.URL.Query().Get("days")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 0 || parsed > odpc.MaxRetentionDays {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("days must be an integer between 0 and %d", odpc.MaxRetentionDays))
			return
		}
		days = parsed
	}
	list, err := s.Vault.Retention.ListExpiringLicenses(r.Context(), tenantID, days, time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []*store.ComplianceLicense{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"expiring_licenses": list})
}

func (s *Server) handleAuditList(w http.ResponseWriter, r *http.Request) {
	if !s.queryGuard(w, r, "tenant_id", "actor_id", "limit", "offset") {
		return
	}
	if !readOnly(w, r) {
		return
	}
	f, ok := s.listFilter(w, r)
	if !ok {
		return
	}
	list, err := s.Vault.Audit.List(r.Context(), f)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": list})
}

func (s *Server) handleAuditVerify(w http.ResponseWriter, r *http.Request) {
	if !s.queryGuard(w, r, "tenant_id") {
		return
	}
	if !readOnly(w, r) {
		return
	}
	var tenantID string
	if !s.scope(w, r, &tenantID, nil) {
		return
	}
	ver, err := s.Vault.Audit.VerifyChain(r.Context(), tenantID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ver)
}

func (s *Server) handleRedact(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var body struct {
		Payload     json.RawMessage `json:"payload"`
		Text        string          `json:"text"`
		Tokenize    bool            `json:"tokenize"`
		Restore     bool            `json:"restore"`
		Handle      string          `json:"handle"`
		TenantID    string          `json:"tenant_id"`
		ActorID     string          `json:"actor_id"`
		OperationID string          `json:"operation_id"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if body.Tokenize || body.Restore {
		trusted, _ := r.Context().Value(identityKey{}).(identity)
		if !trusted.valid() {
			writeError(w, http.StatusUnauthorized, "authenticated tenant and actor are required")
			return
		}
		if s.tokenizer == nil {
			writeError(w, http.StatusServiceUnavailable, "reversible tokenization is not configured")
			return
		}
		tenantID, actorID := body.TenantID, ""
		if !s.scope(w, r, &tenantID, &actorID) {
			return
		}
		scope := redaction.TokenScope{TenantID: tenantID, ActorID: actorID, OperationID: strings.TrimSpace(body.OperationID)}
		if body.Tokenize && body.Restore {
			writeError(w, http.StatusBadRequest, "tokenize and restore are mutually exclusive")
			return
		}
		if body.Tokenize {
			result, err := s.tokenizer.Tokenize(scope, body.Text)
			if err != nil {
				writeTokenizationError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"tokenized_text": result.Text, "handle": result.ID, "tokens": result.Tokens,
			})
			return
		}
		restored, err := s.tokenizer.RestoreHandle(body.Handle, scope, body.Text)
		if err != nil {
			writeTokenizationError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"restored_text": restored})
		return
	}
	if (len(body.Payload) == 0 || string(body.Payload) == "null") && body.Text == "" {
		writeError(w, http.StatusBadRequest, "payload or text is required")
		return
	}
	resp := map[string]any{}
	if len(body.Payload) > 0 && string(body.Payload) != "null" {
		var payload any
		if err := json.Unmarshal(body.Payload, &payload); err != nil {
			writeError(w, http.StatusBadRequest, "payload must be valid JSON")
			return
		}
		resp["redacted_payload"] = redaction.RedactValue(payload)
	}
	if body.Text != "" {
		resp["redacted_text"] = redaction.RedactString(body.Text)
	}
	writeJSON(w, http.StatusOK, resp)
}

func writeTokenizationError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, redaction.ErrTokenNotFound), errors.Is(err, redaction.ErrTokenScopeMismatch), errors.Is(err, redaction.ErrTokenExpired):
		writeError(w, http.StatusForbidden, "token handle is unavailable")
	case errors.Is(err, redaction.ErrTokenTextTooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, err.Error())
	case errors.Is(err, redaction.ErrTokenizerFull):
		writeError(w, http.StatusTooManyRequests, err.Error())
	default:
		writeError(w, http.StatusUnprocessableEntity, err.Error())
	}
}

func (s *Server) handleVerifyRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var body struct {
		TenantID string `json:"tenant_id"`
	}
	if !decodeOptionalJSON(w, r, &body) {
		return
	}
	// Default only when tenant_id is exactly absent; a whitespace or
	// over-long tenant is a caller mistake and must be a 400, not a 500.
	if body.TenantID == "" {
		body.TenantID = "verify-tenant"
	}
	if !s.scope(w, r, &body.TenantID, nil) {
		return
	}
	scratch, err := vault.NewContext(r.Context(), vault.Config{})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer scratch.Close()
	runner := verify.NewRunner(verify.Options{
		Handler:  NewServer(scratch),
		Vault:    scratch,
		TenantID: body.TenantID,
	})
	rep, err := runner.RunAll(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	if !readOnly(w, r) {
		return
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, s.uiHTML)
}

func (s *Server) handleFallback(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/" || r.URL.Path == routes.PathUI {
		s.handleUI(w, r)
		return
	}
	// A trailing slash on a collection URL ("/v1/documents/") should behave
	// like the collection itself, not as an empty item ID or a 404.
	if strings.HasSuffix(r.URL.Path, "/") {
		trimmed := strings.TrimSuffix(r.URL.Path, "/")
		if trimmed != "" {
			clone := r.Clone(r.Context())
			u := *r.URL
			u.Path = trimmed
			u.RawPath = ""
			clone.URL = &u
			s.mux.ServeHTTP(w, clone)
			return
		}
	}
	all := routes.AllRoutes()
	candidates := make([]string, 0, len(all))
	for _, rt := range all {
		candidates = append(candidates, rt.Path)
	}
	resp := map[string]any{
		"error":                     fmt.Sprintf("route not found: %s %s", r.Method, r.URL.Path),
		"available_routes_endpoint": routes.PathRoutes,
	}
	if sug := routes.SuggestClosestPath(r.URL.Path, candidates); sug != "" {
		resp["suggestion"] = sug
	}
	writeJSON(w, http.StatusNotFound, resp)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	if status == http.StatusInternalServerError {
		msg = http.StatusText(status)
	}
	writeJSON(w, status, map[string]any{"error": msg})
}
