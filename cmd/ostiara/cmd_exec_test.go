package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ostiara/ostiara/internal/api"
	"github.com/ostiara/ostiara/internal/client"
)

// A broker restart while someone waits for approval doesn't end their request.
func TestWaitingRidesOutARestart(t *testing.T) {
	pollEvery = 5 * time.Millisecond
	defer func() { pollEvery = 2 * time.Second }()
	replies := []int{http.StatusOK, http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusOK, http.StatusOK}
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code := replies[min(n, len(replies)-1)]
		n++
		if code != http.StatusOK {
			w.WriteHeader(code)
			return
		}
		status := api.StatusPending
		if n >= len(replies) {
			status = api.StatusApproved
		}
		json.NewEncoder(w).Encode(api.Session{ID: "abc", Status: status})
	}))
	defer srv.Close()

	sess, err := waitForDecision(context.Background(), client.New(srv.URL, "alice"), "abc")
	if err != nil || sess.Status != api.StatusApproved {
		t.Fatalf("got %v, %v; want approved after the outage", sess.Status, err)
	}

	outageLimit = 0
	defer func() { outageLimit = 2 * time.Minute }()
	n = 1
	if _, err := waitForDecision(context.Background(), client.New(srv.URL, "alice"), "abc"); err == nil {
		t.Fatal("past the outage limit, waiting should stop")
	}
}
