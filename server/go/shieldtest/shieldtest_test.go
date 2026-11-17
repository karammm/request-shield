package shieldtest_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	shield "github.com/karammm/request-shield/server/go"
	"github.com/karammm/request-shield/server/go/shieldtest"
)

func TestClient(t *testing.T) {
	sh, _ := shield.New(shield.Config{AllowedOrigins: []string{"https://app.test"}, AllowNoAttestation: true})
	mux := http.NewServeMux()
	mux.Handle("/shield/register", sh.RegisterHandler())
	mux.Handle("/api/", sh.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Write(append([]byte(r.URL.RawQuery+"|"), b...))
	})))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	if _, err := shieldtest.Register(srv.URL); err == nil {
		t.Fatal("registration without the allowed Origin should fail")
	}
	c := shieldtest.MustRegister(t, srv.URL, shieldtest.WithOrigin("https://app.test"))

	res, err := c.Post("/api/x?a=1%20b", "application/json", strings.NewReader(`{"ok":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(res.Body); res.StatusCode != 200 || string(b) != `a=1%20b|{"ok":true}` {
		t.Fatalf("got %d %q", res.StatusCode, b)
	}
	res, _ = c.Get("/api/y")
	if res.StatusCode != 200 {
		t.Fatalf("GET %d", res.StatusCode)
	}
}
