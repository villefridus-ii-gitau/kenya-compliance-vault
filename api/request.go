package api

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/values"
)

type identityKey struct{}

type identity struct {
	tenantID, actorID string
}

// WithIdentity binds a request to the tenant and actor authenticated by the host.
// Call it from middleware after authorizing the caller for the requested operation.
func WithIdentity(ctx context.Context, tenantID, actorID string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	// Trim so a padded host-supplied identity (" tenant\n" from an env var)
	// lands in the same tenant namespace as the trimmed value SDKs send.
	return context.WithValue(ctx, identityKey{}, identity{tenantID: strings.TrimSpace(tenantID), actorID: strings.TrimSpace(actorID)})
}

func (i identity) valid() bool {
	return strings.TrimSpace(i.tenantID) != "" && len(i.tenantID) <= 128 && strings.TrimSpace(i.actorID) != ""
}

func (s *Server) scope(w http.ResponseWriter, r *http.Request, tenantID *string, actorID *string) bool {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid query parameters")
		return false
	}
	if len(query["tenant_id"]) > 1 {
		writeError(w, http.StatusBadRequest, "only one tenant_id is allowed")
		return false
	}
	*tenantID = strings.TrimSpace(*tenantID)
	qTenant := strings.TrimSpace(query.Get("tenant_id"))
	trusted, bound := r.Context().Value(identityKey{}).(identity)
	if bound {
		if !trusted.valid() {
			writeError(w, http.StatusUnauthorized, "authenticated tenant and actor are required")
			return false
		}
		if (*tenantID != "" && *tenantID != trusted.tenantID) || (qTenant != "" && qTenant != trusted.tenantID) {
			writeError(w, http.StatusForbidden, "tenant does not match authenticated identity")
			return false
		}
		*tenantID = trusted.tenantID
		if actorID != nil {
			*actorID = trusted.actorID
		}
	} else {
		if s.requireIdentity {
			writeError(w, http.StatusUnauthorized, "authenticated tenant and actor are required")
			return false
		}
		if *tenantID != "" && qTenant != "" && *tenantID != qTenant {
			writeError(w, http.StatusBadRequest, "conflicting tenant_id values")
			return false
		}
		if *tenantID == "" {
			*tenantID = qTenant
		}
		if actorID != nil && *actorID == "" {
			*actorID = query.Get("actor_id")
		}
	}
	if strings.TrimSpace(*tenantID) == "" || len(*tenantID) > 128 {
		writeError(w, http.StatusBadRequest, "tenant_id must contain between 1 and 128 bytes")
		return false
	}
	return true
}

func (s *Server) listFilter(w http.ResponseWriter, r *http.Request) (store.Filter, bool) {
	f := store.Filter{Limit: 100}
	if !s.scope(w, r, &f.TenantID, nil) {
		return f, false
	}
	q := r.URL.Query()
	if len(q["limit"]) > 1 || len(q["offset"]) > 1 {
		writeError(w, http.StatusBadRequest, "only one limit/offset is allowed")
		return f, false
	}
	if q.Has("limit") {
		limit, err := strconv.Atoi(q.Get("limit"))
		if err != nil || limit < 1 || limit > 500 {
			writeError(w, http.StatusBadRequest, "limit must be an integer between 1 and 500")
			return f, false
		}
		f.Limit = limit
	}
	if q.Has("offset") {
		offset, err := strconv.Atoi(q.Get("offset"))
		if err != nil || offset < 0 {
			writeError(w, http.StatusBadRequest, "offset must be a non-negative integer")
			return f, false
		}
		f.Offset = offset
	}
	return f, true
}

func itemPath(r *http.Request, prefix string) []string {
	suffix, ok := strings.CutPrefix(r.URL.EscapedPath(), prefix+"/")
	if !ok || suffix == "" {
		return nil
	}
	parts := strings.Split(strings.TrimSuffix(suffix, "/"), "/")
	for i, part := range parts {
		value, err := url.PathUnescape(part)
		if err != nil {
			return nil
		}
		parts[i] = value
	}
	return parts
}

func readOnly(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "GET or HEAD required")
		return false
	}
	return true
}

func postOnly(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return false
	}
	return true
}

// queryGuard rejects unknown or duplicated query parameters on list-style
// endpoints. A typo such as ?statuss=granted would otherwise silently drop
// the filter and return an unfiltered (over-broad) result set.
func (s *Server) queryGuard(w http.ResponseWriter, r *http.Request, allowed ...string) bool {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid query parameters")
		return false
	}
	set := make(map[string]bool, len(allowed))
	for _, name := range allowed {
		set[name] = true
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !set[k] {
			msg := "unknown query parameter " + strconv.Quote(k)
			if sug := values.Closest(k, allowed); sug != "" {
				msg += fmt.Sprintf(" — did you mean %q?", sug)
			}
			writeError(w, http.StatusBadRequest, msg)
			return false
		}
		if len(q[k]) > 1 {
			writeError(w, http.StatusBadRequest, "only one "+k+" is allowed")
			return false
		}
	}
	return true
}

// canonicalQueryValue normalizes a query enum (typically status) tolerating
// case/whitespace/aliases and rejecting typos with a suggestion instead of
// silently returning an empty list. It returns ("", true) when absent.
func canonicalQueryValue(w http.ResponseWriter, r *http.Request, param string, allowed ...string) (string, bool) {
	raw := strings.TrimSpace(r.URL.Query().Get(param))
	if raw == "" {
		return "", true
	}
	resolved, err := values.OneOf(param, raw, allowed...)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return "", false
	}
	return resolved, true
}
