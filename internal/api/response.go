package api

import (
	"encoding/json"
	"net/http"
)

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func errorResponse(err string) map[string]interface{} {
	return map[string]interface{}{
		"ok":    false,
		"error": err,
	}
}

func errorResponseWithStatus(err string, status int) map[string]interface{} {
	return map[string]interface{}{
		"ok":     false,
		"error":  err,
		"status": status,
	}
}
