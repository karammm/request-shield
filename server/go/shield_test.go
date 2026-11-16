package shield

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

const origin = "https://app.example.com"

type testClient struct {
	key       *ecdsa.PrivateKey
	sessionID string
}

func newServer(t *testing.T, cfg Config) *httptest.Server {
	t.Helper()
	if cfg.AllowedOrigins == nil {
		cfg.AllowedOrigins = []string{origin}
	}
	if cfg.VerifyAttestation == nil {
		cfg.AllowNoAttestation = true
	}
	sh, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/shield/register", sh.RegisterHandler())
	mux.Handle("/api/", sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_, _ = w.Write(b)
	})))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func register(t *testing.T, srv *httptest.Server, attestation string) (*testClient, int) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pt, _ := key.PublicKey.Bytes() // 0x04 || X || Y
	body, _ := json.Marshal(RegisterRequest{
		PublicKey:   JWK{Kty: "EC", Crv: "P-256", X: b64(pt[1:33]), Y: b64(pt[33:])},
		Attestation: attestation,
	})
	req, _ := http.NewRequest("POST", srv.URL+"/shield/register", strings.NewReader(string(body)))
	req.Header.Set("Origin", origin)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out struct{ SessionID string }
	_ = json.NewDecoder(res.Body).Decode(&out)
	return &testClient{key: key, sessionID: out.SessionID}, res.StatusCode
}

func (c *testClient) signed(t *testing.T, method, url, path, body string, ts time.Time) *http.Request {
	t.Helper()
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	tsStr := strconv.FormatInt(ts.UnixMilli(), 10)
	bh := sha256.Sum256([]byte(body))
	digest := sha256.Sum256([]byte(CanonicalString(method, path, tsStr, b64(nonce), b64(bh[:]))))
	r, s, _ := ecdsa.Sign(rand.Reader, c.key, digest[:])
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])

	req, _ := http.NewRequest(method, url+path, strings.NewReader(body))
	req.Header.Set(HeaderSession, c.sessionID)
	req.Header.Set(HeaderTimestamp, tsStr)
	req.Header.Set(HeaderNonce, b64(nonce))
	req.Header.Set(HeaderSignature, b64(sig))
	return req
}

func do(t *testing.T, req *http.Request) (int, string) {
	t.Helper()
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	_, _ = io.ReadAll(res.Body)
	return res.StatusCode, res.Header.Get(HeaderError)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func TestNewRequiresAttestation(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("expected error without VerifyAttestation")
	}
}

func TestHappyPathAndAttacks(t *testing.T) {
	srv := newServer(t, Config{})
	c, status := register(t, srv, "")
	if status != 200 || c.sessionID == "" {
		t.Fatalf("register: %d", status)
	}

	req := c.signed(t, "POST", srv.URL, "/api/echo?x=1", `{"a":1}`, time.Now())
	replay := req.Clone(context.Background())
	replay.Body = io.NopCloser(strings.NewReader(`{"a":1}`))
	if code, e := do(t, req); code != 200 {
		t.Fatalf("valid request: %d %s", code, e)
	}

	cases := []struct {
		name string
		req  func() *http.Request
		want string
	}{
		{"replay", func() *http.Request { return replay }, ErrReplay},
		{"no headers", func() *http.Request {
			r, _ := http.NewRequest("GET", srv.URL+"/api/echo", nil)
			return r
		}, ErrMissing},
		{"tampered body", func() *http.Request {
			r := c.signed(t, "POST", srv.URL, "/api/echo", `{"a":1}`, time.Now())
			r.Body = io.NopCloser(strings.NewReader(`{"a":2}`))
			r.ContentLength = 7
			return r
		}, ErrSignature},
		{"tampered path", func() *http.Request {
			r := c.signed(t, "GET", srv.URL, "/api/echo?id=1", "", time.Now())
			r.URL.RawQuery = "id=2"
			return r
		}, ErrSignature},
		{"tampered method", func() *http.Request {
			r := c.signed(t, "GET", srv.URL, "/api/echo", "", time.Now())
			r.Method = "DELETE"
			return r
		}, ErrSignature},
		{"stale timestamp", func() *http.Request {
			return c.signed(t, "GET", srv.URL, "/api/echo", "", time.Now().Add(-5*time.Minute))
		}, ErrSkew},
		{"unknown session", func() *http.Request {
			r := c.signed(t, "GET", srv.URL, "/api/echo", "", time.Now())
			r.Header.Set(HeaderSession, "nope")
			return r
		}, ErrSession},
		{"other user agent", func() *http.Request {
			r := c.signed(t, "GET", srv.URL, "/api/echo", "", time.Now())
			r.Header.Set("User-Agent", "curl/8.7.1")
			return r
		}, ErrSession},
		{"someone else's key", func() *http.Request {
			other := &testClient{sessionID: c.sessionID}
			other.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			return other.signed(t, "GET", srv.URL, "/api/echo", "", time.Now())
		}, ErrSignature},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, e := do(t, tc.req())
			if code != 401 || e != tc.want {
				t.Fatalf("got %d %q, want 401 %q", code, e, tc.want)
			}
		})
	}
}

func TestRegisterRejectsBadOriginAndAttestation(t *testing.T) {
	srv := newServer(t, Config{
		VerifyAttestation: func(_ context.Context, _ *http.Request, req *RegisterRequest) error {
			if req.Attestation != "good" {
				return errors.New("bad token")
			}
			return nil
		},
	})
	if _, status := register(t, srv, "bad"); status != 403 {
		t.Fatalf("bad attestation: %d", status)
	}
	if _, status := register(t, srv, "good"); status != 200 {
		t.Fatalf("good attestation: %d", status)
	}

	// No Origin header, like curl.
	req, _ := http.NewRequest("POST", srv.URL+"/shield/register",
		strings.NewReader(`{"publicKey":{"kty":"EC","crv":"P-256","x":"","y":""},"attestation":"good"}`))
	if code, e := do(t, req); code != 403 || e != ErrOrigin {
		t.Fatalf("no origin: %d %s", code, e)
	}
}

func TestSessionExpiry(t *testing.T) {
	now := time.Now()
	clock := func() time.Time { return now }
	srv := newServer(t, Config{SessionTTL: time.Hour, Now: func() time.Time { return clock() }})
	c, _ := register(t, srv, "")
	now = now.Add(2 * time.Hour)
	if code, e := do(t, c.signed(t, "GET", srv.URL, "/api/echo", "", now)); code != 401 || e != ErrSession {
		t.Fatalf("expired: %d %s", code, e)
	}
}
