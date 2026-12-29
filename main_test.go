package main

import (
	"net/http/httptest"
	"testing"
	"time"
)

func TestTrafficPolicy(t *testing.T) {
	clock := time.Now()
	h := handler(2, func() time.Time { return clock })
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{"GET", "/health", 200}, {"GET", "/unknown", 403}, {"POST", "/balance", 403}, {"GET", "/balance?extra=true", 403},
		{"GET", "/balance", 200}, {"GET", "/balance", 200}, {"GET", "/balance", 429}} {
		out := httptest.NewRecorder()
		h.ServeHTTP(out, httptest.NewRequest(tc.method, tc.path, nil))
		if out.Code != tc.status {
			t.Fatal(tc, out.Code)
		}
	}
	clock = clock.Add(time.Second)
	out := httptest.NewRecorder()
	h.ServeHTTP(out, httptest.NewRequest("GET", "/balance", nil))
	if out.Code != 200 {
		t.Fatal("did not recover")
	}
}
func TestProbe(t *testing.T) {
	backend := httptest.NewServer(handler(10, time.Now))
	defer backend.Close()
	if probe(backend.URL+"/balance") != "200" || probe(backend.URL+"/other") != "403" || probe(backend.URL+"/health") != "unexpected" {
		t.Fatal("misclassified response")
	}
}

func TestEdge(t *testing.T) {
	api := httptest.NewServer(handler(10, time.Now))
	defer api.Close()
	entry := httptest.NewServer(edge(api.URL))
	defer entry.Close()
	if probe(entry.URL+"/balance") != "200" || probe(entry.URL+"/balance?anything=1") != "403" {
		t.Fatal("edge route mismatch")
	}
}
