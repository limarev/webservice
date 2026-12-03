package main

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
)

func (app *application) postFoo(w http.ResponseWriter, r *http.Request) {
	app.postStub(w, r, "foo")
}

func (app *application) postBar(w http.ResponseWriter, r *http.Request) {
	app.postStub(w, r, "bar")
}

func (app *application) postStub(w http.ResponseWriter, r *http.Request, name string) {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	defer r.Body.Close()

	var payload map[string]json.RawMessage
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&payload); err != nil {
		var maxBytesError *http.MaxBytesError
		if errors.As(err, &maxBytesError) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "body must be a JSON object", http.StatusBadRequest)
		return
	}
	if payload == nil {
		http.Error(w, "body must be a JSON object", http.StatusBadRequest)
		return
	}

	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		var maxBytesError *http.MaxBytesError
		if errors.As(err, &maxBytesError) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "body must contain one JSON object", http.StatusBadRequest)
		return
	}

	// TODO: validate the route-specific request and invoke application logic.
	// Use app.doExternal(r.Context(), ...) for mTLS-authenticated downstream calls.
	app.logger.Info("request accepted by stub", "route", name)
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "accepted"})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
