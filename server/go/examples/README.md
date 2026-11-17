# Go framework examples

Copy-paste examples of request-shield with popular Go routers. Each one is tested (`go test ./...`)
using [`shieldtest`](../shieldtest), which signs requests exactly like the browser client.

| Router | How the middleware is attached |
|---|---|
| [chi](chi/chi.go) | `r.Use(sh.Middleware)`: chi uses standard `net/http` middleware |
| [echo](echo/echo.go) | `echo.WrapMiddleware(sh.Middleware)` |
| [gin](gin/gin.go) | a 10-line adapter, `Shield(sh)` (gin has no built-in wrapper) |

The shield middleware restores the request body after verifying it, so the router's own JSON binding and
multipart parsing work as usual.

This folder is its own Go module, so the core `server/go` module doesn't depend on any router.
