package notify

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/ostiara/ostiara/internal/api"
)

// fakeSlack answers the Web API methods ostiara uses and serves one Socket Mode connection.
type fakeSlack struct {
	srv   *httptest.Server
	mu    sync.Mutex
	calls []string // "method token body"
	send  []string // envelopes to push once a socket connects
	acks  chan map[string]any
}

func newFakeSlack(t *testing.T) *fakeSlack {
	f := &fakeSlack{acks: make(chan map[string]any, 10)}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		b, _ := json.Marshal(body)
		method := strings.TrimPrefix(r.URL.Path, "/api/")
		f.mu.Lock()
		f.calls = append(f.calls, method+" "+strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")+" "+string(b))
		f.mu.Unlock()
		switch method {
		case "apps.connections.open":
			json.NewEncoder(w).Encode(map[string]any{"ok": true, "url": "ws" + strings.TrimPrefix(f.srv.URL, "http") + "/ws"})
		case "chat.postMessage":
			json.NewEncoder(w).Encode(map[string]any{"ok": true, "channel": "C1", "ts": "111.222"})
		default:
			json.NewEncoder(w).Encode(map[string]any{"ok": true})
		}
	})
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		ws, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		ws.WriteJSON(map[string]any{"type": "hello"})
		f.mu.Lock()
		send := f.send
		f.mu.Unlock()
		for _, e := range send {
			ws.WriteMessage(websocket.TextMessage, []byte(e))
		}
		for {
			var ack map[string]any
			if ws.ReadJSON(&ack) != nil {
				return
			}
			f.acks <- ack
		}
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeSlack) waitCall(t *testing.T, prefix string) string {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		f.mu.Lock()
		for _, c := range f.calls {
			if strings.HasPrefix(c, prefix) {
				f.mu.Unlock()
				return c
			}
		}
		f.mu.Unlock()
	}
	t.Fatalf("no %s call; got %q", prefix, f.calls)
	return ""
}

func TestSlackAppPostsThenUpdates(t *testing.T) {
	f := newFakeSlack(t)
	var remembered string
	app := &SlackApp{BotToken: "xoxb-1", Channel: "C1", API: f.srv.URL + "/api/", Buttons: true,
		Remember: func(id, ref string) { remembered = id + " " + ref }}
	sess := api.Session{ID: "s1", Requester: "alice", CreateSessionRequest: api.CreateSessionRequest{Namespace: "demo", Pod: "web", Command: []string{"sh"}}}
	if err := app.Send(context.Background(), Event{Kind: Requested, Session: sess}); err != nil {
		t.Fatal(err)
	}
	post := f.waitCall(t, "chat.postMessage xoxb-1")
	for _, want := range []string{`"channel":"C1"`, `"action_id":"ostiara_approve"`, `"action_id":"ostiara_deny"`, `"value":"s1"`} {
		if !strings.Contains(post, want) {
			t.Errorf("request message lacks %s: %s", want, post)
		}
	}
	if remembered != "s1 C1/111.222" {
		t.Fatalf("remembered %q", remembered)
	}

	sess.Approver, sess.ChatMessage = "bob", "C1/111.222"
	if err := app.Send(context.Background(), Event{Kind: Approved, Session: sess}); err != nil {
		t.Fatal(err)
	}
	upd := f.waitCall(t, "chat.update")
	if !strings.Contains(upd, `"ts":"111.222"`) || strings.Contains(upd, "ostiara_approve") || !strings.Contains(upd, "bob approved") {
		t.Fatalf("the update should replace the buttons with the outcome: %s", upd)
	}
}

type handler struct {
	mu      sync.Mutex
	actions []string
}

func (h *handler) SlackAction(_ context.Context, u SlackUser, id string, approve bool) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.actions = append(h.actions, u.Key()+" "+id)
	if approve {
		return "Not done: you can't approve your own session"
	}
	return ""
}

func (h *handler) SlackCommand(_ context.Context, u SlackUser, text string) string {
	return "code for " + u.Name + ": " + text
}

func TestSlackSocketMode(t *testing.T) {
	f := newFakeSlack(t)
	f.send = []string{
		`{"type":"slash_commands","envelope_id":"e1","payload":{"command":"/ostiara","text":"link","user_id":"UA","user_name":"alice","team_id":"T1"}}`,
		`{"type":"interactive","envelope_id":"e2","payload":{"type":"block_actions","user":{"id":"UA","username":"alice","team_id":"T1"},"channel":{"id":"C1"},"actions":[{"action_id":"ostiara_approve","value":"s1"}]}}`,
		`{"type":"interactive","envelope_id":"e3","payload":{"type":"block_actions","user":{"id":"UA","team_id":"T1"},"channel":{"id":"C1"},"actions":[{"action_id":"someone_elses","value":"s1"}]}}`,
		`{"type":"events_api","envelope_id":"e4","payload":{}}`,
	}
	app := &SlackApp{BotToken: "xoxb-1", Channel: "C1", API: f.srv.URL + "/api/"}
	h := &handler{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go app.Listen(ctx, "xapp-1", h, slog.New(slog.DiscardHandler))

	got := map[string]map[string]any{}
	for range 4 {
		select {
		case a := <-f.acks:
			got[a["envelope_id"].(string)] = a
		case <-time.After(5 * time.Second):
			t.Fatalf("acks so far: %v", got)
		}
	}
	if p, _ := got["e1"]["payload"].(map[string]any); p["text"] != "code for alice: link" || p["response_type"] != "ephemeral" {
		t.Fatalf("slash command reply: %v", got["e1"])
	}
	f.waitCall(t, "apps.connections.open xapp-1")
	eph := f.waitCall(t, "chat.postEphemeral xoxb-1")
	if !strings.Contains(eph, `"user":"UA"`) || !strings.Contains(eph, "your own session") {
		t.Fatalf("click reply: %s", eph)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.actions) != 1 || h.actions[0] != "T1.UA s1" {
		t.Fatalf("only ostiara's buttons are handled: %q", h.actions)
	}
}
