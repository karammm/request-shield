// Example API protected by request-shield.
//
//	SHIELD_DEV=1 ALLOWED_ORIGINS=http://localhost:4200,http://localhost:5173 go run ./example
//	TURNSTILE_SECRET=... ALLOWED_ORIGINS=https://app.example.com go run ./example
package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"slices"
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

	root := http.NewServeMux()
	root.Handle("/shield/register", sh.RegisterHandler())
	root.Handle("/api/", sh.Middleware(api))

	addr := ":" + env("PORT", "8787")
	log.Printf("listening on %s (origins %v)", addr, origins)
	log.Fatal(http.ListenAndServe(addr, cors(origins, root)))
}

func cors(origins []string, next http.Handler) http.Handler {
	allowHeaders := strings.Join(append([]string{"Content-Type", "Authorization"}, shield.RequestHeaders...), ", ")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); slices.Contains(origins, o) {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Headers", allowHeaders)
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Expose-Headers", shield.HeaderError)
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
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
