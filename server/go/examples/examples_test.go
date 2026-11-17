// One test suite, run against every router example.
package examples_test

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	shield "github.com/karammm/request-shield/server/go"
	chiexample "github.com/karammm/request-shield/server/go/examples/chi"
	echoexample "github.com/karammm/request-shield/server/go/examples/echo"
	ginexample "github.com/karammm/request-shield/server/go/examples/gin"
	"github.com/karammm/request-shield/server/go/shieldtest"
)

const origin = "https://app.test"

func TestRouters(t *testing.T) {
	routers := map[string]func(*shield.Shield, []string) http.Handler{
		"chi": chiexample.New, "echo": echoexample.New, "gin": ginexample.New,
	}
	for name, newRouter := range routers {
		t.Run(name, func(t *testing.T) {
			sh, err := shield.New(shield.Config{AllowedOrigins: []string{origin}, AllowNoAttestation: true})
			if err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(newRouter(sh, []string{origin}))
			defer srv.Close()
			c := shieldtest.MustRegister(t, srv.URL, shieldtest.WithOrigin(origin))

			// Signed GET with a query string.
			res, err := c.Get("/api/hello?name=ada%20l")
			expectJSON(t, res, err, `{"hello":"ada l"}`)

			// Signed JSON body, bound by the router's own binder after the middleware.
			res, err = c.Post("/api/orders", "application/json", strings.NewReader(`{"item":"book","qty":2}`))
			expectJSON(t, res, err, `{"item":"book","qty":2}`)

			// Signed multipart upload, parsed by the router's own FormFile.
			var buf bytes.Buffer
			mw := multipart.NewWriter(&buf)
			_ = mw.WriteField("caption", "hi")
			fw, _ := mw.CreateFormFile("file", "photo.png")
			_, _ = fw.Write(bytes.Repeat([]byte{0xAB}, 1000))
			_ = mw.Close()
			res, err = c.Post("/api/upload", mw.FormDataContentType(), &buf)
			expectJSON(t, res, err, `{"caption":"hi","filename":"photo.png","size":1000}`)

			// Unsigned request is rejected before reaching the handler.
			res, _ = http.Get(srv.URL + "/api/hello")
			if res.StatusCode != 401 || res.Header.Get(shield.HeaderError) != shield.ErrMissing {
				t.Fatalf("unsigned: %d %q", res.StatusCode, res.Header.Get(shield.HeaderError))
			}

			// Replaying a signed request is rejected.
			req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/hello", nil)
			if err := c.Sign(req); err != nil {
				t.Fatal(err)
			}
			first, _ := http.DefaultClient.Do(req.Clone(req.Context()))
			again, _ := http.DefaultClient.Do(req.Clone(req.Context()))
			if first.StatusCode != 200 || again.StatusCode != 401 || again.Header.Get(shield.HeaderError) != shield.ErrReplay {
				t.Fatalf("replay: first %d, again %d %q", first.StatusCode, again.StatusCode, again.Header.Get(shield.HeaderError))
			}

			// CORS preflight answered with the shield headers allowed.
			pre, _ := http.NewRequest(http.MethodOptions, srv.URL+"/api/orders", nil)
			pre.Header.Set("Origin", origin)
			pre.Header.Set("Access-Control-Request-Method", "POST")
			pres, _ := http.DefaultClient.Do(pre)
			if pres.StatusCode != 204 || !strings.Contains(pres.Header.Get("Access-Control-Allow-Headers"), shield.HeaderSignature) {
				t.Fatalf("preflight: %d %v", pres.StatusCode, pres.Header)
			}
		})
	}
}

func expectJSON(t *testing.T, res *http.Response, err error, want string) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	var got, exp any
	_ = json.Unmarshal(b, &got)
	_ = json.Unmarshal([]byte(want), &exp)
	gb, _ := json.Marshal(got)
	eb, _ := json.Marshal(exp)
	if res.StatusCode != 200 || !bytes.Equal(gb, eb) {
		t.Fatalf("got %d %s, want %s", res.StatusCode, b, want)
	}
}
