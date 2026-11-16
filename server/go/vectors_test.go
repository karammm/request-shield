package shield

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// Cross-language test vectors shared with the JS packages (tests/vectors.test.mjs).
func TestVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		PublicKey JWK `json:"publicKey"`
		Vectors   []struct {
			Name, Method, PathAndQuery, BodyBase64, Timestamp, Nonce, BodyHash, Canonical, Signature string
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	pub, err := publicKeyFromJWK(file.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryStore()
	_ = store.SaveSession(t.Context(), Session{ID: "vector-session", PublicKey: pub, ExpiresAt: time.Now().Add(100 * 365 * 24 * time.Hour)}, 0)

	for _, v := range file.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			body, _ := base64.StdEncoding.DecodeString(v.BodyBase64)
			h := sha256.Sum256(body)
			if got := base64.RawURLEncoding.EncodeToString(h[:]); got != v.BodyHash {
				t.Fatalf("body hash %s != %s", got, v.BodyHash)
			}
			if got := CanonicalString(v.Method, v.PathAndQuery, v.Timestamp, v.Nonce, v.BodyHash); got != v.Canonical {
				t.Fatalf("canonical mismatch:\n%q\n%q", got, v.Canonical)
			}
			var ts int64
			_ = json.Unmarshal([]byte(v.Timestamp), &ts)
			sh, _ := New(Config{AllowNoAttestation: true, Store: store, DisableUserAgentBinding: true, Now: func() time.Time { return time.UnixMilli(ts) }})
			ok := false
			h2 := sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { ok = true }))
			req := httptest.NewRequest(strings.ToUpper(v.Method), v.PathAndQuery, bytes.NewReader(body))
			req.Header.Set(HeaderSession, "vector-session")
			req.Header.Set(HeaderTimestamp, v.Timestamp)
			req.Header.Set(HeaderNonce, v.Nonce)
			req.Header.Set(HeaderSignature, v.Signature)
			rec := httptest.NewRecorder()
			h2.ServeHTTP(rec, req)
			if !ok {
				t.Fatalf("go middleware rejected: %d %s", rec.Code, rec.Header().Get(HeaderError))
			}
		})
	}
}
