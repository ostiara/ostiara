package classify

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOpenAI(t *testing.T) {
	var sent struct {
		Model    string        `json:"model"`
		Effort   string        `json:"reasoning_effort"`
		Messages []chatMessage `json:"messages"`
	}
	answer := func(content, finish, refusal string) string {
		b, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{
			"message": map[string]string{"content": content, "refusal": refusal}, "finish_reason": finish,
		}}})
		return string(b)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer k" {
			http.Error(w, `{"error":"bad key"}`, http.StatusUnauthorized)
			return
		}
		json.NewDecoder(r.Body).Decode(&sent)
		line := sent.Messages[1].Content
		switch {
		case strings.Contains(line, "fenced"):
			w.Write([]byte(answer("```json\n{\"risky\": true, \"score\": 0.9, \"reason\": \"drops a table\"}\n```", "stop", "")))
		case strings.Contains(line, "refuse"):
			w.Write([]byte(answer("", "stop", "I can't help with that")))
		case strings.Contains(line, "garbage"):
			w.Write([]byte(answer("sure thing", "stop", "")))
		default:
			w.Write([]byte(answer(`{"risky": false, "score": 0.05, "reason": "routine"}`, "stop", "")))
		}
	}))
	defer srv.Close()

	o := &OpenAI{BaseURL: srv.URL + "/v1/", Model: "m", Key: "k"}
	v, err := o.Classify(context.Background(), Input{Command: "ls", Reason: "INC-1"})
	if err != nil || v.Risky || v.Score != 0.05 {
		t.Fatalf("plain: %+v %v", v, err)
	}
	if sent.Model != "m" || sent.Effort != "" || sent.Messages[0].Role != "system" || !strings.Contains(sent.Messages[1].Content, `"reason": "INC-1"`) {
		t.Fatalf("sent %+v", sent)
	}
	o.Effort = "none"
	if v, err := o.Classify(context.Background(), Input{Command: "fenced"}); err != nil || sent.Effort != "none" {
		t.Fatalf("effort: %+v %v %q", v, err, sent.Effort)
	}
	o.Effort = ""
	if v, err := o.Classify(context.Background(), Input{Command: "fenced"}); err != nil || !v.Risky || v.Reason != "drops a table" {
		t.Fatalf("fenced: %+v %v", v, err)
	}
	if v, err := o.Classify(context.Background(), Input{Command: "refuse"}); err != nil || !v.Risky {
		t.Fatalf("a refusal should flag the line: %+v %v", v, err)
	}
	if _, err := o.Classify(context.Background(), Input{Command: "garbage"}); !errors.Is(err, ErrBadVerdict) {
		t.Fatalf("garbage: %v", err)
	}
	o.Key = "wrong"
	if _, err := o.Classify(context.Background(), Input{Command: "ls"}); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("bad key: %v", err)
	}
}
