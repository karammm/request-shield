// Package redisstore is a Redis-backed shield.Store, so every server instance shares
// sessions and used nonces. It lives in its own module so the core shield module has
// no dependencies.
//
//	rdb := redis.NewClient(&redis.Options{Addr: "localhost:6379"})
//	sh, err := shield.New(shield.Config{Store: redisstore.New(rdb), ...})
package redisstore

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"time"

	shield "github.com/karammm/request-shield/server/go"
	"github.com/redis/go-redis/v9"
)

type Store struct {
	rdb    redis.UniversalClient
	prefix string
}

// New returns a store using keys prefixed with "shield:" (see WithPrefix).
func New(rdb redis.UniversalClient) *Store { return &Store{rdb: rdb, prefix: "shield:"} }

// WithPrefix returns a copy of the store that uses a different key prefix.
func (s *Store) WithPrefix(prefix string) *Store { return &Store{rdb: s.rdb, prefix: prefix} }

type record struct {
	PublicKey     []byte `json:"pk"` // uncompressed P-256 point
	Platform      string `json:"platform"`
	UserAgentHash string `json:"ua,omitempty"`
	ExpiresAt     int64  `json:"exp"` // unix ms
}

func (s *Store) SaveSession(ctx context.Context, sess shield.Session, ttl time.Duration) error {
	pk, err := sess.PublicKey.Bytes()
	if err != nil {
		return err
	}
	b, err := json.Marshal(record{PublicKey: pk, Platform: sess.Platform, UserAgentHash: sess.UserAgentHash, ExpiresAt: sess.ExpiresAt.UnixMilli()})
	if err != nil {
		return err
	}
	return s.rdb.Set(ctx, s.prefix+"s:"+sess.ID, b, ttl).Err()
}

func (s *Store) GetSession(ctx context.Context, id string) (*shield.Session, error) {
	b, err := s.rdb.Get(ctx, s.prefix+"s:"+id).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r record
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), r.PublicKey)
	if err != nil {
		return nil, err
	}
	return &shield.Session{ID: id, PublicKey: pub, Platform: r.Platform, UserAgentHash: r.UserAgentHash, ExpiresAt: time.UnixMilli(r.ExpiresAt)}, nil
}

func (s *Store) UseNonce(ctx context.Context, sessionID, nonce string, ttl time.Duration) (bool, error) {
	return s.rdb.SetNX(ctx, s.prefix+"n:"+sessionID+":"+nonce, 1, ttl).Result()
}

var _ shield.Store = (*Store)(nil)
