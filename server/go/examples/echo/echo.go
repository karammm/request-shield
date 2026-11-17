// Package echoexample shows request-shield with echo v5.
package echoexample

import (
	"net/http"

	shield "github.com/karammm/request-shield/server/go"
	"github.com/labstack/echo/v5"
)

func New(sh *shield.Shield, origins []string) http.Handler {
	e := echo.New()
	e.Use(echo.WrapMiddleware(shield.CORS(shield.CORSOptions{AllowedOrigins: origins})))
	e.POST("/shield/register", echo.WrapHandler(sh.RegisterHandler()))

	api := e.Group("/api", echo.WrapMiddleware(sh.Middleware))
	api.GET("/hello", func(c *echo.Context) error {
		return c.JSON(http.StatusOK, map[string]string{"hello": c.QueryParam("name")})
	})
	api.POST("/orders", func(c *echo.Context) error {
		var order struct {
			Item string `json:"item"`
			Qty  int    `json:"qty"`
		}
		if err := c.Bind(&order); err != nil {
			return err
		}
		return c.JSON(http.StatusOK, map[string]any{"item": order.Item, "qty": order.Qty})
	})
	api.POST("/upload", func(c *echo.Context) error {
		h, err := c.FormFile("file")
		if err != nil {
			return err
		}
		return c.JSON(http.StatusOK, map[string]any{"caption": c.FormValue("caption"), "filename": h.Filename, "size": h.Size})
	})
	return e
}
