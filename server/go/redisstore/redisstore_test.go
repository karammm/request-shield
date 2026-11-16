package redisstore

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	shield "github.com/karammm/request-shield/server/go"
	"github.com/redis/go-redis/v9"
)

func TestStore(t *testing.T) {
	mr := miniredis.RunT(t)
	st := New(redis.NewClient(&redis.Options{Addr: mr.Addr()}))
	ctx := context.Background()

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	exp := time.Now().Add(time.Hour).Truncate(time.Millisecond)
	in := shield.Session{ID: "abc", PublicKey: &key.PublicKey, Platform: "web", UserAgentHash: "ua", ExpiresAt: exp}
	if err := st.SaveSession(ctx, in, time.Hour); err != nil {
		t.Fatal(err)
	}
	out, err := st.GetSession(ctx, "abc")
	if err != nil || out == nil {
		t.Fatalf("get: %v %v", out, err)
	}
	if !out.PublicKey.Equal(&key.PublicKey) || out.Platform != "web" || out.UserAgentHash != "ua" || !out.ExpiresAt.Equal(exp) {
		t.Fatalf("round trip mismatch: %+v", out)
	}
	if s, err := st.GetSession(ctx, "missing"); s != nil || err != nil {
		t.Fatalf("missing session: %v %v", s, err)
	}
	if ttl := mr.TTL("shield:s:abc"); ttl != time.Hour {
		t.Fatalf("session ttl %v", ttl)
	}

	first, _ := st.UseNonce(ctx, "abc", "n1", time.Minute)
	second, _ := st.UseNonce(ctx, "abc", "n1", time.Minute)
	if !first || second {
		t.Fatalf("nonce: first=%v second=%v", first, second)
	}
	mr.FastForward(2 * time.Minute)
	if again, _ := st.UseNonce(ctx, "abc", "n1", time.Minute); !again {
		t.Fatal("nonce should be reusable after TTL")
	}
	mr.FastForward(2 * time.Hour)
	if s, _ := st.GetSession(ctx, "abc"); s != nil {
		t.Fatal("session should expire")
	}
}

// The store plugged into shield.New, used by two "instances" sharing one Redis.
func TestWithShield(t *testing.T) {
	mr := miniredis.RunT(t)
	st := New(redis.NewClient(&redis.Options{Addr: mr.Addr()}))
	for i := 0; i < 2; i++ {
		if _, err := shield.New(shield.Config{AllowNoAttestation: true, Store: st}); err != nil {
			t.Fatal(err)
		}
	}
}
