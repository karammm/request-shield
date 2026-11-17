// Package chiexample shows request-shield with chi.
package chiexample

import (
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"
	shield "github.com/karammm/request-shield/server/go"
)

func New(sh *shield.Shield, origins []string) http.Handler {
	r := chi.NewRouter()
	r.Use(shield.CORS(shield.CORSOptions{AllowedOrigins: origins}))
	r.Method(http.MethodPost, "/shield/register", sh.RegisterHandler())

	r.Route("/api", func(r chi.Router) {
		r.Use(sh.Middleware) // chi takes standard net/http middleware as-is
		r.Get("/hello", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, map[string]string{"hello": r.URL.Query().Get("name")})
		})
		r.Post("/orders", func(w http.ResponseWriter, r *http.Request) {
			var order struct {
				Item string `json:"item"`
				Qty  int    `json:"qty"`
			}
			if err := json.NewDecoder(r.Body).Decode(&order); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			writeJSON(w, map[string]any{"item": order.Item, "qty": order.Qty})
		})
		r.Post("/upload", func(w http.ResponseWriter, r *http.Request) {
			f, h, err := r.FormFile("file")
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			f.Close()
			writeJSON(w, map[string]any{"caption": r.FormValue("caption"), "filename": h.Filename, "size": h.Size})
		})
	})
	return r
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
