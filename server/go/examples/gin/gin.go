// Package ginexample shows request-shield with gin.
package ginexample

import (
	"net/http"

	"github.com/gin-gonic/gin"
	shield "github.com/karammm/request-shield/server/go"
)

// Shield adapts shield.Middleware to gin. Copy it into your project.
func Shield(sh *shield.Shield) gin.HandlerFunc {
	return func(c *gin.Context) {
		passed := false
		sh.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			passed = true
			c.Request = r // carries the verified session in its context and the restored body
		})).ServeHTTP(c.Writer, c.Request)
		if !passed {
			c.Abort() // the middleware already wrote the 401 response
			return
		}
		c.Next()
	}
}

func New(sh *shield.Shield, origins []string) http.Handler {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	cors := shield.CORS(shield.CORSOptions{AllowedOrigins: origins})
	r.Use(func(c *gin.Context) { // CORS through the same net/http wrapper pattern
		passed := false
		cors(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) { passed = true; c.Request = req })).ServeHTTP(c.Writer, c.Request)
		if !passed {
			c.Abort()
			return
		}
		c.Next()
	})
	r.POST("/shield/register", gin.WrapH(sh.RegisterHandler()))

	api := r.Group("/api", Shield(sh))
	api.GET("/hello", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"hello": c.Query("name")})
	})
	api.POST("/orders", func(c *gin.Context) {
		var order struct {
			Item string `json:"item"`
			Qty  int    `json:"qty"`
		}
		if err := c.ShouldBindJSON(&order); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"item": order.Item, "qty": order.Qty})
	})
	api.POST("/upload", func(c *gin.Context) {
		h, err := c.FormFile("file")
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"caption": c.PostForm("caption"), "filename": h.Filename, "size": h.Size})
	})
	return r
}
