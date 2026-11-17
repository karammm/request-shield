// Package shieldtest is a Go client for request-shield, for testing APIs protected by
// shield.Middleware. It registers a key and signs requests exactly like the browser client.
//
//	srv := httptest.NewServer(handler)
//	c := shieldtest.MustRegister(t, srv.URL, shieldtest.WithOrigin("https://app.example.com"))
//	res, err := c.Post("/api/orders", "application/json", strings.NewReader(`{"id":1}`))
//
// It holds the private key in memory, so it is meant for tests and internal tooling, not for
// shipping in public clients.
package shieldtest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	shield "github.com/karammm/request-shield/server/go"
)

type Client struct {
	BaseURL   string
	SessionID string
	HTTP      *http.Client
	origin    string
	userAgent string
	key       *ecdsa.PrivateKey
}

type Option func(*config)

type config struct {
	origin, userAgent, registerPath, attestation, platform string
	httpClient                                             *http.Client
}

// WithOrigin sets the Origin header sent at registration (must be in Config.AllowedOrigins).
func WithOrigin(origin string) Option { return func(c *config) { c.origin = origin } }

// WithUserAgent sets the User-Agent used for registration and every request. Default "shieldtest".
func WithUserAgent(ua string) Option { return func(c *config) { c.userAgent = ua } }

// WithRegisterPath sets the registration path. Default "/shield/register".
func WithRegisterPath(p string) Option { return func(c *config) { c.registerPath = p } }

// WithAttestation sends a bot-check/attestation token at registration.
func WithAttestation(token string) Option { return func(c *config) { c.attestation = token } }

// WithPlatform sets the registration platform. Default "web".
func WithPlatform(p string) Option { return func(c *config) { c.platform = p } }

func WithHTTPClient(h *http.Client) Option { return func(c *config) { c.httpClient = h } }

// Register creates a key pair and registers it with the API at baseURL.
func Register(baseURL string, opts ...Option) (*Client, error) {
	cfg := config{userAgent: "shieldtest", registerPath: "/shield/register", platform: "web", httpClient: http.DefaultClient}
	for _, o := range opts {
		o(&cfg)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	pt, err := key.PublicKey.Bytes()
	if err != nil {
		return nil, err
	}
	b64 := base64.RawURLEncoding.EncodeToString
	body, _ := json.Marshal(shield.RegisterRequest{
		PublicKey:   shield.JWK{Kty: "EC", Crv: "P-256", X: b64(pt[1:33]), Y: b64(pt[33:])},
		Attestation: cfg.attestation,
		Platform:    cfg.platform,
	})
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(baseURL, "/")+cfg.registerPath, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", cfg.userAgent)
	if cfg.origin != "" {
		req.Header.Set("Origin", cfg.origin)
	}
	res, err := cfg.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(res.Body)
		return nil, fmt.Errorf("shieldtest: registration failed: %d %s %s", res.StatusCode, res.Header.Get(shield.HeaderError), msg)
	}
	var out struct {
		SessionID string `json:"sessionId"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), SessionID: out.SessionID, HTTP: cfg.httpClient, origin: cfg.origin, userAgent: cfg.userAgent, key: key}, nil
}

// MustRegister is Register that fails the test on error.
func MustRegister(t testing.TB, baseURL string, opts ...Option) *Client {
	t.Helper()
	c, err := Register(baseURL, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Sign adds the shield headers to req. The body is read and restored.
func (c *Client) Sign(req *http.Request) error {
	var body []byte
	if req.Body != nil {
		var err error
		if body, err = io.ReadAll(req.Body); err != nil {
			return err
		}
		req.Body.Close()
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.ContentLength = int64(len(body))
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	b64 := base64.RawURLEncoding.EncodeToString
	ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
	bodyHash := sha256.Sum256(body)
	digest := sha256.Sum256([]byte(shield.CanonicalString(req.Method, req.URL.RequestURI(), ts, b64(nonce), b64(bodyHash[:]))))
	r, s, err := ecdsa.Sign(rand.Reader, c.key, digest[:])
	if err != nil {
		return err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])

	req.Header.Set(shield.HeaderSession, c.SessionID)
	req.Header.Set(shield.HeaderTimestamp, ts)
	req.Header.Set(shield.HeaderNonce, b64(nonce))
	req.Header.Set(shield.HeaderSignature, b64(sig))
	req.Header.Set("User-Agent", c.userAgent)
	return nil
}

// Do signs and sends req. A relative URL ("/api/x") is resolved against BaseURL.
func (c *Client) Do(req *http.Request) (*http.Response, error) {
	if req.URL.Host == "" {
		full, err := http.NewRequestWithContext(req.Context(), req.Method, c.BaseURL+req.URL.RequestURI(), req.Body)
		if err != nil {
			return nil, err
		}
		full.Header = req.Header
		req = full
	}
	if err := c.Sign(req); err != nil {
		return nil, err
	}
	return c.HTTP.Do(req)
}

// Get sends a signed GET to BaseURL+path.
func (c *Client) Get(path string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodGet, c.BaseURL+path, nil)
	if err != nil {
		return nil, err
	}
	return c.Do(req)
}

// Post sends a signed POST to BaseURL+path.
func (c *Client) Post(path, contentType string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodPost, c.BaseURL+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	return c.Do(req)
}
