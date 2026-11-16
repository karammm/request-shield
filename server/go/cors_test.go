package shield

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCORS(t *testing.T) {
	h := CORS(CORSOptions{AllowedOrigins: []string{origin}, AllowCredentials: true})(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))

	pre := httptest.NewRequest("OPTIONS", "/api/x", nil)
	pre.Header.Set("Origin", origin)
	pre.Header.Set("Access-Control-Request-Method", "POST")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, pre)
	if rec.Code != 204 {
		t.Fatalf("preflight status %d", rec.Code)
	}
	for _, want := range RequestHeaders {
		if !strings.Contains(rec.Header().Get("Access-Control-Allow-Headers"), want) {
			t.Fatalf("allow-headers missing %s: %q", want, rec.Header().Get("Access-Control-Allow-Headers"))
		}
	}
	if rec.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatal("credentials not allowed")
	}

	get := httptest.NewRequest("GET", "/api/x", nil)
	get.Header.Set("Origin", origin)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, get)
	if rec.Header().Get("Access-Control-Allow-Origin") != origin || !strings.Contains(rec.Header().Get("Access-Control-Expose-Headers"), HeaderError) {
		t.Fatalf("simple response headers wrong: %v", rec.Header())
	}

	evil := httptest.NewRequest("GET", "/api/x", nil)
	evil.Header.Set("Origin", "https://evil.example.com")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, evil)
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("disallowed origin got CORS headers")
	}
}
