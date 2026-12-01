package route

import (
	"encoding/json"
	"testing"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"

	"zte/zx279133sec"
)

func TestZXSecRoutes(t *testing.T) {
	r := router(false, "secret-token", "", Cors{})

	// Unauthorized request must be rejected.
	reqUnauth := httptest.NewRequest(http.MethodGet, "/zxsec", nil)
	recUnauth := httptest.NewRecorder()
	r.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("GET /zxsec without auth status = %d, want 401", recUnauth.Code)
	}

	// Authorized GET /zxsec returns valid JSON snapshot.
	req := httptest.NewRequest(http.MethodGet, "/zxsec", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /zxsec status = %d, want 200", rec.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("GET /zxsec invalid JSON: %v (body=%s)", err, rec.Body.String())
	}

	// Authorized POST /zxsec/reset invokes ResetTelemetryHook and returns 200 JSON.
	resetCalled := false
	prevReset := zx279133sec.ResetTelemetryHook
	zx279133sec.ResetTelemetryHook = func() { resetCalled = true }
	defer func() { zx279133sec.ResetTelemetryHook = prevReset }()

	reqReset := httptest.NewRequest(http.MethodPost, "/zxsec/reset", nil)
	reqReset.Header.Set("Authorization", "Bearer secret-token")
	recReset := httptest.NewRecorder()
	r.ServeHTTP(recReset, reqReset)
	if recReset.Code != http.StatusOK {
		t.Fatalf("POST /zxsec/reset status = %d, want 200", recReset.Code)
	}
	if !resetCalled {
		t.Fatalf("POST /zxsec/reset did not invoke ResetTelemetryHook")
	}
}
