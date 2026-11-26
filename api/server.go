// Package api exposes Kenya Compliance Vault over HTTP/JSON alongside the
// embedded ODPC & SignuDoc Studio UI and one-line Mount onto any host *http.ServeMux.
package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/kenya-compliance-vault/kenya-compliance-vault/esign"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/odpc"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/redaction"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/routes"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/storage"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/store"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/ui"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/vault"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/verify"
)

// MountOptions configures mounting the Kenya Compliance Vault API onto a host *http.ServeMux.
type MountOptions struct {
	Prefix string // Optional URL prefix such as "/api/compliance"
}

// MaxRequestBodyBytes caps every API request body (JSON, multipart and
// webhooks) to protect the process from memory exhaustion via oversized input.
const MaxRequestBodyBytes int64 = 32 << 20 // 32 MiB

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
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		writeDecodeError(w, err)
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeError(w, http.StatusBadRequest, "unexpected trailing JSON data")
		return false
	}
	return true
}

// decodeJSONLenient is for handlers that historically ignored malformed bodies;
// oversized bodies are still rejected with 413.
func decodeJSONLenient(w http.ResponseWriter, r *http.Request, dst any) bool {
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		if isTooLarge(err) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return false
		}
		return true
	}
	return true
}

// Server exposes all Kenya Compliance Vault endpoints over HTTP.
type Server struct {
	Vault *vault.ComplianceVault
	mux   *http.ServeMux
}

// NewServer constructs an HTTP Server bound to v.
func NewServer(v *vault.ComplianceVault) *Server {
	s := &Server{
		Vault: v,
		mux:   http.NewServeMux(),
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
	prefix := routes.NormalizePrefix(opts.Prefix)
	if prefix == "" {
		mux.Handle("/", srv)
	} else {
		mux.Handle(prefix+"/", http.StripPrefix(prefix, srv))
	}
	return srv, nil
}

// ServeHTTP dispatches HTTP requests to the registered compliance endpoints.
// All request bodies are size-limited before any handler reads them.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.Vault == nil {
		writeError(w, http.StatusServiceUnavailable, "compliance vault server is not configured")
		return
	}
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = http.MaxBytesReader(w, r.Body, MaxRequestBodyBytes)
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

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"service": "kenya-compliance-vault",
		"store":   s.Vault.Store.DriverInfo(),
	})
}

func (s *Server) handleRoutes(w http.ResponseWriter, r *http.Request) {
	cat := r.URL.Query().Get("category")
	list, err := routes.ResolvePredefined(cat)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"routes": list})
}

func (s *Server) handleReadiness(w http.ResponseWriter, r *http.Request) {
	tenantID := strings.TrimSpace(r.URL.Query().Get("tenant_id"))
	rep, err := s.Vault.Readiness.Check(r.Context(), tenantID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleDocuments(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		docs, err := s.Vault.Store.ListDocuments(r.Context(), store.Filter{
			TenantID:  r.URL.Query().Get("tenant_id"),
			SubjectID: r.URL.Query().Get("owner_id"),
			Category:  r.URL.Query().Get("category"),
		})
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"documents": docs})

	case http.MethodPost:
		ct := r.Header.Get("Content-Type")
		var req vault.UploadDocumentRequest
		if strings.HasPrefix(ct, "multipart/form-data") {
			if err := r.ParseMultipartForm(16 << 20); err != nil {
				writeDecodeError(w, err)
				return
			}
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
			req.TenantID = r.FormValue("tenant_id")
			req.OwnerID = r.FormValue("owner_id")
			req.Category = r.FormValue("category")
			req.Classification = store.DataClassification(r.FormValue("classification"))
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
	rest := strings.TrimPrefix(r.URL.Path, routes.PathDocuments+"/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeError(w, http.StatusBadRequest, "document id required")
		return
	}
	id := parts[0]
	tenantID := r.URL.Query().Get("tenant_id")

	if len(parts) == 1 && r.Method == http.MethodGet {
		doc, data, err := s.Vault.DownloadDocument(r.Context(), tenantID, id, r.URL.Query().Get("actor_id"))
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
		writeJSON(w, http.StatusOK, map[string]any{
			"document":    doc,
			"data_base64": base64.StdEncoding.EncodeToString(data),
		})
		return
	}

	if len(parts) == 2 && r.Method == http.MethodPost {
		var body struct {
			TenantID string `json:"tenant_id"`
			Reason   string `json:"reason"`
			ActorID  string `json:"actor_id"`
		}
		if !decodeJSONLenient(w, r, &body) {
			return
		}
		if body.TenantID != "" {
			tenantID = body.TenantID
		}
		switch parts[1] {
		case "legal-hold":
			doc, err := s.Vault.Retention.PlaceLegalHold(r.Context(), tenantID, id, body.Reason, body.ActorID)
			if err != nil {
				writeError(w, http.StatusNotFound, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, doc)
			return
		case "dispose":
			doc, err := s.Vault.Retention.DisposeDocument(r.Context(), tenantID, id, body.ActorID)
			if err != nil {
				status := http.StatusBadRequest
				if errors.Is(err, odpc.ErrLegalHoldActive) {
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

func (s *Server) handleEnvelopes(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list, err := s.Vault.ESign.List(r.Context(), store.Filter{
			TenantID: r.URL.Query().Get("tenant_id"),
			Status:   r.URL.Query().Get("status"),
		})
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"envelopes": list})
	case http.MethodPost:
		var req esign.CreateEnvelopeRequest
		if !decodeJSON(w, r, &req) {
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
		writeJSON(w, http.StatusCreated, env)
	default:
		writeError(w, http.StatusMethodNotAllowed, "GET or POST required")
	}
}

func (s *Server) handleEnvelopeItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, routes.PathEnvelopes+"/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeError(w, http.StatusBadRequest, "envelope id required")
		return
	}
	id := parts[0]
	tenantID := r.URL.Query().Get("tenant_id")

	if len(parts) == 1 && r.Method == http.MethodGet {
		env, err := s.Vault.ESign.Get(r.Context(), tenantID, id)
		if err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, env)
		return
	}

	if len(parts) == 2 {
		switch parts[1] {
		case "send":
			if r.Method != http.MethodPost {
				writeError(w, http.StatusMethodNotAllowed, "POST required")
				return
			}
			var body struct {
				TenantID string `json:"tenant_id"`
				ActorID  string `json:"actor_id"`
			}
			if !decodeJSONLenient(w, r, &body) {
				return
			}
			if body.TenantID != "" {
				tenantID = body.TenantID
			}
			res, err := s.Vault.ESign.SendEnvelope(r.Context(), tenantID, id, body.ActorID)
			if err != nil {
				writeError(w, http.StatusUnprocessableEntity, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, res)
			return

		case "sign":
			if r.Method != http.MethodPost {
				writeError(w, http.StatusMethodNotAllowed, "POST required")
				return
			}
			var req esign.SignRequest
			if !decodeJSON(w, r, &req) {
				return
			}
			req.EnvelopeID = id
			if req.TenantID == "" {
				req.TenantID = tenantID
			}
			env, err := s.Vault.ESign.Sign(r.Context(), req)
			if err != nil {
				status := http.StatusUnprocessableEntity
				if errors.Is(err, esign.ErrInvalidSigningToken) {
					status = http.StatusUnauthorized
				}
				writeError(w, status, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, env)
			return

		case "decline":
			if r.Method != http.MethodPost {
				writeError(w, http.StatusMethodNotAllowed, "POST required")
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
			env, err := s.Vault.ESign.Decline(r.Context(), body.TenantID, id, body.SignerID, body.Token, body.Reason)
			if err != nil {
				writeError(w, http.StatusUnprocessableEntity, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, env)
			return

		case "certificate":
			cert, err := s.Vault.ESign.GetCertificate(r.Context(), tenantID, id)
			if err != nil {
				writeError(w, http.StatusNotFound, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, cert)
			return

		case "verify":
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

func (s *Server) handleSignuDocWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeDecodeError(w, err)
		return
	}
	sig := r.Header.Get("X-SignuDoc-Signature")
	if sig == "" {
		sig = r.Header.Get("X-Webhook-Signature")
	}
	env, err := s.Vault.SignuDoc.VerifyAndIngestWebhook(r.Context(), sig, body)
	if err != nil {
		status := http.StatusUnprocessableEntity
		switch {
		case errors.Is(err, esign.ErrInvalidWebhookSignature):
			status = http.StatusUnauthorized
		case errors.Is(err, esign.ErrWebhookNotConfigured):
			status = http.StatusServiceUnavailable
		}
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, env)
}

func (s *Server) handleConsents(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list, err := s.Vault.Consent.List(r.Context(), store.Filter{
			TenantID:  r.URL.Query().Get("tenant_id"),
			SubjectID: r.URL.Query().Get("subject_id"),
			Purpose:   r.URL.Query().Get("purpose"),
			Status:    r.URL.Query().Get("status"),
		})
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
	q := r.URL.Query()
	ok, rec, err := s.Vault.Consent.HasValidConsent(r.Context(), q.Get("tenant_id"), q.Get("subject_id"), q.Get("purpose"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"valid": ok, "consent": rec})
}

func (s *Server) handleConsentItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, routes.PathConsents+"/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 2 && parts[1] == "withdraw" && r.Method == http.MethodPost {
		var body struct {
			TenantID string `json:"tenant_id"`
			ActorID  string `json:"actor_id"`
		}
		if !decodeJSONLenient(w, r, &body) {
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
	case http.MethodGet:
		list, err := s.Vault.DSAR.List(r.Context(), store.Filter{
			TenantID:  r.URL.Query().Get("tenant_id"),
			SubjectID: r.URL.Query().Get("subject_id"),
			Status:    r.URL.Query().Get("status"),
		})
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
	q := r.URL.Query()
	pkg, err := s.Vault.DSAR.BuildPortabilityExport(r.Context(), q.Get("tenant_id"), q.Get("subject_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, pkg)
}

func (s *Server) handleDSARItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, routes.PathDSAR+"/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 2 && parts[1] == "complete" && r.Method == http.MethodPost {
		var body struct {
			TenantID      string         `json:"tenant_id"`
			Summary       string         `json:"summary"`
			ExportPayload map[string]any `json:"export_payload"`
			ActorID       string         `json:"actor_id"`
		}
		if !decodeJSONLenient(w, r, &body) {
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
	case http.MethodGet:
		list, err := s.Vault.Breach.List(r.Context(), store.Filter{
			TenantID: r.URL.Query().Get("tenant_id"),
			Status:   r.URL.Query().Get("status"),
		})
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
	rest := strings.TrimPrefix(r.URL.Path, routes.PathBreaches+"/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) != 2 {
		writeError(w, http.StatusNotFound, "unknown breach operation")
		return
	}
	id := parts[0]
	tenantID := r.URL.Query().Get("tenant_id")
	switch parts[1] {
	case "notify-odpc":
		var body struct {
			TenantID string `json:"tenant_id"`
			ActorID  string `json:"actor_id"`
		}
		if !decodeJSONLenient(w, r, &body) {
			return
		}
		if body.TenantID != "" {
			tenantID = body.TenantID
		}
		inc, err := s.Vault.Breach.NotifyODPC(r.Context(), tenantID, id, body.ActorID)
		if err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, inc)
	case "odpc-notice":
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
	tr, err := s.Vault.Transfer.EvaluateAndRecord(r.Context(), req)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, odpc.ErrCrossBorderTransferBlocked) {
			status = http.StatusUnprocessableEntity
		}
		writeJSON(w, status, map[string]any{"error": err.Error(), "transfer": tr})
		return
	}
	writeJSON(w, http.StatusOK, tr)
}

func (s *Server) handleTransfersList(w http.ResponseWriter, r *http.Request) {
	list, err := s.Vault.Transfer.List(r.Context(), store.Filter{TenantID: r.URL.Query().Get("tenant_id")})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"transfers": list})
}

func (s *Server) handleRetentionPolicies(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list, err := s.Vault.Store.ListRetentionPolicies(r.Context(), store.Filter{TenantID: r.URL.Query().Get("tenant_id")})
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"policies": list})
	case http.MethodPost:
		var pol store.RetentionPolicy
		if !decodeJSON(w, r, &pol) {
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
	due, err := s.Vault.Retention.ListDueForDisposal(r.Context(), r.URL.Query().Get("tenant_id"), time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"due_documents": due})
}

func (s *Server) handleLicenses(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list, err := s.Vault.Store.ListLicenses(r.Context(), store.Filter{TenantID: r.URL.Query().Get("tenant_id")})
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"licenses": list})
	case http.MethodPost:
		var lic store.ComplianceLicense
		if !decodeJSON(w, r, &lic) {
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
	var days int
	if raw := strings.TrimSpace(r.URL.Query().Get("days")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 0 {
			writeError(w, http.StatusBadRequest, "days must be a non-negative integer")
			return
		}
		days = parsed
	}
	list, err := s.Vault.Retention.ListExpiringLicenses(r.Context(), r.URL.Query().Get("tenant_id"), days, time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"expiring_licenses": list})
}

func (s *Server) handleAuditList(w http.ResponseWriter, r *http.Request) {
	list, err := s.Vault.Audit.List(r.Context(), store.Filter{TenantID: r.URL.Query().Get("tenant_id")})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": list})
}

func (s *Server) handleAuditVerify(w http.ResponseWriter, r *http.Request) {
	ver, err := s.Vault.Audit.VerifyChain(r.Context(), r.URL.Query().Get("tenant_id"))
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
		Payload json.RawMessage `json:"payload"`
		Text    string          `json:"text"`
	}
	if !decodeJSON(w, r, &body) {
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

func (s *Server) handleVerifyRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var body struct {
		TenantID string `json:"tenant_id"`
	}
	if !decodeJSONLenient(w, r, &body) {
		return
	}
	runner := verify.NewRunner(verify.Options{
		Handler:  s,
		Vault:    s.Vault,
		TenantID: body.TenantID,
	})
	rep, err := runner.RunAll(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleUI(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(ui.IndexHTML))
}

func (s *Server) handleFallback(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/" || strings.HasPrefix(r.URL.Path, routes.PathUI) {
		s.handleUI(w, r)
		return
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
	writeJSON(w, status, map[string]any{"error": msg})
}
