package shield

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// CORSOptions configures CORS. The shield headers are always allowed (requests) and
// X-Shield-Error is always exposed (responses), so the client can recover automatically.
type CORSOptions struct {
	AllowedOrigins   []string
	AllowHeaders     []string      // extra request headers; default Content-Type, Authorization
	AllowMethods     []string      // default GET, POST, PUT, PATCH, DELETE, OPTIONS
	ExposeHeaders    []string      // extra response headers to expose
	AllowCredentials bool          // send cookies
	MaxAge           time.Duration // preflight cache; default 10m
}

// CORS returns middleware that handles preflight requests and sets CORS headers for allowed origins.
//
//	handler := shield.CORS(shield.CORSOptions{AllowedOrigins: origins})(mux)
func CORS(opts CORSOptions) func(http.Handler) http.Handler {
	if opts.AllowHeaders == nil {
		opts.AllowHeaders = []string{"Content-Type", "Authorization"}
	}
	if opts.AllowMethods == nil {
		opts.AllowMethods = []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
	}
	if opts.MaxAge == 0 {
		opts.MaxAge = 10 * time.Minute
	}
	allowHeaders := strings.Join(append(slices.Clone(opts.AllowHeaders), RequestHeaders...), ", ")
	exposeHeaders := strings.Join(append([]string{HeaderError}, opts.ExposeHeaders...), ", ")
	allowMethods := strings.Join(opts.AllowMethods, ", ")
	maxAge := strconv.Itoa(int(opts.MaxAge.Seconds()))

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")
			allowed := origin != "" && slices.Contains(opts.AllowedOrigins, origin)
			if origin != "" {
				w.Header().Add("Vary", "Origin")
			}
			if allowed {
				h := w.Header()
				h.Set("Access-Control-Allow-Origin", origin)
				h.Set("Access-Control-Expose-Headers", exposeHeaders)
				if opts.AllowCredentials {
					h.Set("Access-Control-Allow-Credentials", "true")
				}
			}
			if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
				if allowed {
					h := w.Header()
					h.Set("Access-Control-Allow-Methods", allowMethods)
					h.Set("Access-Control-Allow-Headers", allowHeaders)
					h.Set("Access-Control-Max-Age", maxAge)
				}
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
