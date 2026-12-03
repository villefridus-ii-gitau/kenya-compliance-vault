package api_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/api"
)

// TestEveryCatalogEndpointResponds walks the published route catalog and
// asserts that every declared endpoint is mounted and never panics or returns
// 500 on an empty-store request. Individual behaviour is covered elsewhere.
func TestEveryCatalogEndpointResponds(t *testing.T) {
	mux, _, _, closeFn := wiredServer(t)
	defer closeFn()

	code, body := doJSON(t, mux, http.MethodGet, "/v1/routes", nil)
	if code != http.StatusOK {
		t.Fatalf("route catalog: %d %+v", code, body)
	}
	raw, err := json.Marshal(body["routes"])
	if err != nil {
		t.Fatal(err)
	}
	var routes []struct {
		ID     string `json:"id"`
		Method string `json:"method"`
		Path   string `json:"path"`
	}
	if err := json.Unmarshal(raw, &routes); err != nil {
		t.Fatal(err)
	}
	if len(routes) < 20 {
		t.Fatalf("expected the full route catalog, got %d routes", len(routes))
	}

	for _, route := range routes {
		t.Run(route.ID, func(t *testing.T) {
			target := route.Path
			if !strings.HasPrefix(target, "/") {
				target = "/" + target
			}
			if route.Method == http.MethodGet || route.Method == http.MethodHead {
				target += "?tenant_id=gck"
			}
			var payload []byte
			if route.Method == http.MethodPost {
				payload = []byte(`{}`)
			}
			req := httptest.NewRequest(route.Method, target, bytes.NewReader(payload))
			if len(payload) > 0 {
				req.Header.Set("Content-Type", "application/json")
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code == http.StatusNotFound || rec.Code >= http.StatusInternalServerError {
				t.Fatalf("%s %s: status=%d body=%s", route.Method, target, rec.Code, rec.Body.String())
			}
		})
	}
}

func TestRedactEndpointRejectsConflictingModes(t *testing.T) {
	mux, _, _, closeFn := wiredServer(t)
	defer closeFn()
	code, _ := doJSON(t, withTestIdentity(mux, "admin"), http.MethodPost, "/v1/redact", map[string]any{
		"tenant_id": "gck", "actor_id": "admin", "operation_id": "op",
		"text": "0712345678", "tokenize": true, "restore": true,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for conflicting modes, got %d", code)
	}
}

func TestRedactEndpointTokenizesTextWithoutPII(t *testing.T) {
	mux, _, _, closeFn := wiredServer(t)
	defer closeFn()
	code, out := doJSON(t, withTestIdentity(mux, "admin"), http.MethodPost, "/v1/redact", map[string]any{
		"tenant_id": "gck", "actor_id": "admin", "operation_id": "op",
		"text": "nothing sensitive here", "tokenize": true,
	})
	if code != http.StatusOK || out["tokenized_text"] != "nothing sensitive here" || out["handle"] != "" {
		t.Fatalf("unexpected tokenize result: %d %+v", code, out)
	}
}

func TestRedactEndpointRejectsUnknownHandleAndUnavailableTokenizer(t *testing.T) {
	mux, v, _, closeFn := wiredServer(t)
	defer closeFn()
	body := map[string]any{
		"tenant_id": "gck", "actor_id": "admin", "operation_id": "op",
		"text": "[PII_abc]", "restore": true, "handle": "missing",
	}
	code, _ := doJSON(t, withTestIdentity(mux, "admin"), http.MethodPost, "/v1/redact", body)
	if code != http.StatusForbidden {
		t.Fatalf("unknown handle should be forbidden, got %d", code)
	}
	code, _ = doJSON(t, withTestIdentity(api.NewServer(v), "admin"), http.MethodPost, "/v1/redact", body)
	if code != http.StatusServiceUnavailable {
		t.Fatalf("unavailable tokenizer: %d", code)
	}
}
