package classify

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWebhook(t *testing.T) {
	var got Input
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer s3cret" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		json.NewDecoder(r.Body).Decode(&got)
		switch got.Command {
		case "bad":
			w.Write([]byte(`{"risky": true, "score": 7}`))
		default:
			w.Write([]byte(`{"risky": true, "score": 0.8, "reason": "drops a table"}`))
		}
	}))
	defer srv.Close()

	w := &Webhook{URL: srv.URL, Token: "s3cret"}
	v, err := w.Classify(context.Background(), Input{Command: "psql", Reason: "INC-1", History: []string{"ls"}})
	if err != nil || !v.Risky || v.Score != 0.8 || v.Reason != "drops a table" {
		t.Fatalf("verdict %+v, %v", v, err)
	}
	if got.Reason != "INC-1" || len(got.History) != 1 {
		t.Fatalf("sent %+v", got)
	}
	if _, err := w.Classify(context.Background(), Input{Command: "bad"}); !errors.Is(err, ErrBadVerdict) {
		t.Fatalf("score out of range: %v", err)
	}
	w.Token = "wrong"
	if _, err := w.Classify(context.Background(), Input{Command: "x"}); err == nil {
		t.Fatal("401 should be an error")
	}
}
