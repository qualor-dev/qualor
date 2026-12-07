package api

import (
	"net/http/httptest"
	"testing"
)

func TestVersionEndpointAnswersWithTheVersion(t *testing.T) {
	Version = "1.4.2"
	rec := httptest.NewRecorder()
	Routes().ServeHTTP(rec, httptest.NewRequest("GET", "/version", nil))
	if rec.Body.String() != "1.4.2" {
		t.Fatalf("got %q", rec.Body.String())
	}
}
