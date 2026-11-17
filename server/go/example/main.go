// Example API protected by request-shield.
//
//	SHIELD_DEV=1 ALLOWED_ORIGINS=http://localhost:4200,http://localhost:5173 go run ./example
//	TURNSTILE_SECRET=... ALLOWED_ORIGINS=https://app.example.com go run ./example
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"strings"

	shield "github.com/karammm/request-shield/server/go"
)

func main() {
	origins := strings.Split(env("ALLOWED_ORIGINS", "http://localhost:4200,http://localhost:5173"), ",")

	cfg := shield.Config{
		AllowedOrigins: origins,
		OnReject: func(r *http.Request, code string, err error) {
			log.Printf("shield reject %s %s: %s (%v)", r.Method, r.URL.Path, code, err)
		},
	}
	if secret := os.Getenv("TURNSTILE_SECRET"); secret != "" {
		cfg.VerifyAttestation = (&shield.Turnstile{Secret: secret}).Verify
	} else if os.Getenv("SHIELD_DEV") == "1" {
		log.Println("WARNING: SHIELD_DEV=1 — registration has no bot check")
		cfg.AllowNoAttestation = true
	} else {
		log.Fatal("set TURNSTILE_SECRET (or SHIELD_DEV=1 for local dev)")
	}
	sh, err := shield.New(cfg)
	if err != nil {
		log.Fatal(err)
	}

	api := http.NewServeMux()
	api.HandleFunc("GET /api/hello", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"message": "hello from a verified client", "query": r.URL.Query()})
	})
	api.HandleFunc("POST /api/echo", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		writeJSON(w, map[string]any{"received": json.RawMessage(body)})
	})

	api.HandleFunc("POST /api/upload", func(w http.ResponseWriter, r *http.Request) {
		// The shield middleware already verified the signature over the whole multipart body
		// and restored r.Body, so standard multipart parsing works.
		if err := r.ParseMultipartForm(10 << 20); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		files := map[string]any{}
		for name, headers := range r.MultipartForm.File {
			fh := headers[0]
			f, err := fh.Open()
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			b, _ := io.ReadAll(f)
			f.Close()
			sum := sha256.Sum256(b)
			files[name] = map[string]any{"filename": fh.Filename, "type": fh.Header.Get("Content-Type"), "size": len(b), "sha256": hex.EncodeToString(sum[:])}
		}
		writeJSON(w, map[string]any{"fields": r.MultipartForm.Value, "files": files})
	})

	root := http.NewServeMux()
	root.Handle("/shield/register", sh.RegisterHandler())
	root.Handle("/api/", sh.Middleware(api))

	addr := ":" + env("PORT", "8787")
	log.Printf("listening on %s (origins %v)", addr, origins)
	log.Fatal(http.ListenAndServe(addr, shield.CORS(shield.CORSOptions{AllowedOrigins: origins})(root)))
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
