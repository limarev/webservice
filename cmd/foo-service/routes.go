package main

import (
	"net/http"

	"github.com/justinas/alice"
)

func (app *application) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /foo", app.postFoo)
	mux.HandleFunc("POST /bar", app.postBar)
	mux.HandleFunc("GET /auth/login", app.auth.Login)
	mux.HandleFunc("GET /auth/callback", app.auth.Callback)

	standardMiddleware := alice.New(app.recoverPanic, app.logRequest, secureHeaders)
	return standardMiddleware.Then(mux)
}
