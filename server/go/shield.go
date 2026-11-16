// Package shield verifies requests signed by the @request-shield client packages.
//
// Flow:
//  1. The browser generates a non-extractable P-256 key pair (WebCrypto) and POSTs the
//     public key + a bot-check/attestation token to RegisterHandler. The server checks
//     Origin + the token and returns a session ID bound to that public key.
//  2. Every API request carries a signature over method, path+query, timestamp, a
//     one-time nonce and the SHA-256 of the body. Middleware verifies it.
//
// Copying headers into curl/Postman does not work: the nonce is single-use, the
// timestamp expires, and changing anything breaks the signature. The private key
// cannot be exported from the browser, so new requests cannot be minted outside it.
package shield

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	HeaderSession   = "X-Shield-Session"
	HeaderTimestamp = "X-Shield-Timestamp"
	HeaderNonce     = "X-Shield-Nonce"
	HeaderSignature = "X-Shield-Signature"
	HeaderError     = "X-Shield-Error"
)

// RequestHeaders lists the request headers your CORS config must allow.
var RequestHeaders = []string{HeaderSession, HeaderTimestamp, HeaderNonce, HeaderSignature}

// Error codes returned in the X-Shield-Error header and JSON body.
const (
	ErrMissing     = "missing"     // no / malformed shield headers
	ErrSession     = "session"     // unknown, expired, or bound to another client (client re-registers)
	ErrSkew        = "skew"        // timestamp outside window (client re-registers to resync clock)
	ErrSignature   = "signature"   // signature invalid (tampered request or stale key)
	ErrReplay      = "replay"      // nonce already used
	ErrBody        = "body"        // body unreadable / too large
	ErrOrigin      = "origin"      // registration from a disallowed origin
	ErrAttestation = "attestation" // bot check / app attestation failed
	ErrBadRequest  = "bad_request"
)

type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type RegisterRequest struct {
	PublicKey   JWK    `json:"publicKey"`
	Attestation string `json:"attestation"`
	Platform    string `json:"platform"`
}

// AttestationVerifier decides whether a registration comes from your real app.
// Use Turnstile.Verify for web; plug in App Attest / Play Integrity for mobile.
type AttestationVerifier func(ctx context.Context, r *http.Request, req *RegisterRequest) error

type Config struct {
	// Origins allowed to register with platform "web", e.g. "https://app.example.com".
	// Requests with no Origin header (curl, scripts) are rejected for "web".
	AllowedOrigins []string
	// Platforms accepted at registration. Default ["web"]. Origin is only checked for
	// "web"; other platforms (e.g. "ios", "android") must be proven by VerifyAttestation.
	AllowedPlatforms []string
	// Required unless AllowNoAttestation is set. This is what stops scripts from
	// registering their own key, so leave it on in production.
	VerifyAttestation  AttestationVerifier
	AllowNoAttestation bool

	SessionTTL   time.Duration // default 12h
	MaxClockSkew time.Duration // default 60s
	MaxBodyBytes int64         // default 10 MiB
	Store        Store         // default in-memory (use a shared store with multiple instances)

	// Session is bound to the User-Agent it registered with unless disabled.
	DisableUserAgentBinding bool
	// The path+query the client signed. Default: r.RequestURI (raw request line,
	// unaffected by http.StripPrefix). Override if a proxy rewrites paths.
	CanonicalPath func(r *http.Request) string
	// Called on every rejection — hook up logging / metrics here.
	OnReject func(r *http.Request, code string, err error)
	// Clock, for tests.
	Now func() time.Time
}

type Shield struct{ cfg Config }

func New(cfg Config) (*Shield, error) {
	if cfg.VerifyAttestation == nil && !cfg.AllowNoAttestation {
		return nil, errors.New("shield: VerifyAttestation is required (set AllowNoAttestation only for local development)")
	}
	if len(cfg.AllowedPlatforms) == 0 {
		cfg.AllowedPlatforms = []string{"web"}
	}
	if cfg.SessionTTL == 0 {
		cfg.SessionTTL = 12 * time.Hour
	}
	if cfg.MaxClockSkew == 0 {
		cfg.MaxClockSkew = 60 * time.Second
	}
	if cfg.MaxBodyBytes == 0 {
		cfg.MaxBodyBytes = 10 << 20
	}
	if cfg.Store == nil {
		cfg.Store = NewMemoryStore()
	}
	if cfg.CanonicalPath == nil {
		cfg.CanonicalPath = func(r *http.Request) string { return r.RequestURI }
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Shield{cfg: cfg}, nil
}

type ctxKey struct{}

// SessionFromContext returns the verified shield session inside protected handlers.
func SessionFromContext(ctx context.Context) (*Session, bool) {
	s, ok := ctx.Value(ctxKey{}).(*Session)
	return s, ok
}

func (s *Shield) reject(w http.ResponseWriter, r *http.Request, status int, code string, err error) {
	if s.cfg.OnReject != nil {
		s.cfg.OnReject(r, code, err)
	}
	w.Header().Set(HeaderError, code)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": "shield_" + code})
}

// RegisterHandler handles POST {publicKey, attestation, platform} and returns
// {sessionId, expiresAt, serverTime} (unix ms).
func (s *Shield) RegisterHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req RegisterRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
			s.reject(w, r, http.StatusBadRequest, ErrBadRequest, err)
			return
		}
		if req.Platform == "" {
			req.Platform = "web"
		}
		if !slices.Contains(s.cfg.AllowedPlatforms, req.Platform) {
			s.reject(w, r, http.StatusForbidden, ErrBadRequest, fmt.Errorf("platform %q not allowed", req.Platform))
			return
		}
		if req.Platform == "web" && len(s.cfg.AllowedOrigins) > 0 {
			if origin := r.Header.Get("Origin"); !slices.Contains(s.cfg.AllowedOrigins, origin) {
				s.reject(w, r, http.StatusForbidden, ErrOrigin, fmt.Errorf("origin %q not allowed", origin))
				return
			}
		}
		pub, err := publicKeyFromJWK(req.PublicKey)
		if err != nil {
			s.reject(w, r, http.StatusBadRequest, ErrBadRequest, err)
			return
		}
		if s.cfg.VerifyAttestation != nil {
			if err := s.cfg.VerifyAttestation(r.Context(), r, &req); err != nil {
				s.reject(w, r, http.StatusForbidden, ErrAttestation, err)
				return
			}
		}

		now := s.cfg.Now()
		sess := Session{
			ID:        randomID(),
			PublicKey: pub,
			Platform:  req.Platform,
			ExpiresAt: now.Add(s.cfg.SessionTTL),
		}
		if !s.cfg.DisableUserAgentBinding {
			sess.UserAgentHash = hashUA(r.UserAgent())
		}
		if err := s.cfg.Store.SaveSession(r.Context(), sess, s.cfg.SessionTTL); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sessionId":  sess.ID,
			"expiresAt":  sess.ExpiresAt.UnixMilli(),
			"serverTime": now.UnixMilli(),
		})
	})
}

// Middleware rejects any request that is not signed by a registered client.
// CORS preflight (OPTIONS) requests pass through untouched.
func (s *Shield) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}
		sessionID := r.Header.Get(HeaderSession)
		tsRaw := r.Header.Get(HeaderTimestamp)
		nonce := r.Header.Get(HeaderNonce)
		sigRaw := r.Header.Get(HeaderSignature)
		if sessionID == "" || tsRaw == "" || nonce == "" || sigRaw == "" || len(nonce) > 64 {
			s.reject(w, r, http.StatusUnauthorized, ErrMissing, nil)
			return
		}

		ts, err := strconv.ParseInt(tsRaw, 10, 64)
		if err != nil {
			s.reject(w, r, http.StatusUnauthorized, ErrMissing, err)
			return
		}
		now := s.cfg.Now()
		if d := now.Sub(time.UnixMilli(ts)); d > s.cfg.MaxClockSkew || d < -s.cfg.MaxClockSkew {
			s.reject(w, r, http.StatusUnauthorized, ErrSkew, fmt.Errorf("timestamp off by %s", d))
			return
		}

		sess, err := s.cfg.Store.GetSession(r.Context(), sessionID)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if sess == nil || now.After(sess.ExpiresAt) {
			s.reject(w, r, http.StatusUnauthorized, ErrSession, errors.New("unknown or expired session"))
			return
		}
		if sess.UserAgentHash != "" && sess.UserAgentHash != hashUA(r.UserAgent()) {
			s.reject(w, r, http.StatusUnauthorized, ErrSession, errors.New("user-agent mismatch"))
			return
		}

		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.cfg.MaxBodyBytes))
		if err != nil {
			s.reject(w, r, http.StatusRequestEntityTooLarge, ErrBody, err)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))

		sig, err := base64.RawURLEncoding.DecodeString(sigRaw)
		if err != nil || len(sig) != 64 {
			s.reject(w, r, http.StatusUnauthorized, ErrSignature, errors.New("malformed signature"))
			return
		}
		bodyHash := sha256.Sum256(body)
		canonical := CanonicalString(r.Method, s.cfg.CanonicalPath(r), tsRaw, nonce,
			base64.RawURLEncoding.EncodeToString(bodyHash[:]))
		digest := sha256.Sum256([]byte(canonical))
		rr, ss := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(sess.PublicKey, digest[:], rr, ss) {
			s.reject(w, r, http.StatusUnauthorized, ErrSignature, errors.New("bad signature"))
			return
		}

		// Only burn the nonce after the signature checks out, so garbage can't fill the store.
		fresh, err := s.cfg.Store.UseNonce(r.Context(), sess.ID, nonce, 2*s.cfg.MaxClockSkew)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if !fresh {
			s.reject(w, r, http.StatusUnauthorized, ErrReplay, errors.New("nonce reused"))
			return
		}

		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, sess)))
	})
}

// CanonicalString must match canonicalString() in @request-shield/core.
func CanonicalString(method, pathAndQuery, timestamp, nonce, bodyHash string) string {
	return strings.Join([]string{"RS1", strings.ToUpper(method), pathAndQuery, timestamp, nonce, bodyHash}, "\n")
}

func publicKeyFromJWK(j JWK) (*ecdsa.PublicKey, error) {
	if j.Kty != "EC" || j.Crv != "P-256" {
		return nil, errors.New("publicKey must be an EC P-256 JWK")
	}
	x, err1 := base64.RawURLEncoding.DecodeString(j.X)
	y, err2 := base64.RawURLEncoding.DecodeString(j.Y)
	if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
		return nil, errors.New("invalid JWK coordinates")
	}
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
}

func randomID() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashUA(ua string) string {
	h := sha256.Sum256([]byte(ua))
	return hex.EncodeToString(h[:8])
}
