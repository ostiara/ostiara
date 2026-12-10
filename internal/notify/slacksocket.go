package notify

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// SlackUser is who clicked or typed in Slack, as Slack reports it.
type SlackUser struct {
	Team, ID, Name string
}

// Key identifies the user across workspaces.
func (u SlackUser) Key() string { return u.Team + "." + u.ID }

// SlackHandler decides what a click or a /ostiara command does. Each returns the reply shown
// only to that user, or "" for none.
type SlackHandler interface {
	SlackAction(ctx context.Context, u SlackUser, sessionID string, approve bool) string
	SlackCommand(ctx context.Context, u SlackUser, text string) string
}

// Listen receives button clicks and /ostiara commands over Socket Mode until ctx ends: the
// broker connects out to Slack with the app-level token (xapp-…), so it needs no public
// address. Every replica can listen; Slack sends each click to one of them.
func (s *SlackApp) Listen(ctx context.Context, appToken string, h SlackHandler, log *slog.Logger) {
	for ctx.Err() == nil {
		err := s.listenOnce(ctx, appToken, h, log)
		if ctx.Err() != nil {
			return
		}
		wait := time.Second
		if err != errSlackClosed {
			log.Warn("slack socket mode", "err", err)
			wait = 10 * time.Second
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
	}
}

type envelope struct {
	Type       string          `json:"type"`
	EnvelopeID string          `json:"envelope_id"`
	Payload    json.RawMessage `json:"payload"`
}

func (s *SlackApp) listenOnce(ctx context.Context, appToken string, h SlackHandler, log *slog.Logger) error {
	var open struct {
		URL string `json:"url"`
	}
	if err := s.call(ctx, appToken, "apps.connections.open", map[string]any{}, &open); err != nil {
		return err
	}
	ws, _, err := websocket.DefaultDialer.DialContext(ctx, open.URL, nil)
	if err != nil {
		return err
	}
	defer ws.Close()
	stop := context.AfterFunc(ctx, func() { ws.Close() })
	defer stop()

	var mu sync.Mutex // one writer at a time
	ack := func(id string, payload any) {
		mu.Lock()
		defer mu.Unlock()
		msg := map[string]any{"envelope_id": id}
		if payload != nil {
			msg["payload"] = payload
		}
		ws.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if err := ws.WriteJSON(msg); err != nil {
			log.Warn("slack ack failed", "err", err)
		}
	}
	for {
		var env envelope
		if err := ws.ReadJSON(&env); err != nil {
			return err
		}
		switch env.Type {
		case "hello":
			log.Info("slack approvals connected")
		case "disconnect": // Slack rotates connections; open a new one
			return errSlackClosed
		case "slash_commands":
			var c struct {
				Text     string `json:"text"`
				UserID   string `json:"user_id"`
				UserName string `json:"user_name"`
				TeamID   string `json:"team_id"`
			}
			json.Unmarshal(env.Payload, &c)
			cctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond) // Slack waits 3s for the ack
			reply := h.SlackCommand(cctx, SlackUser{Team: c.TeamID, ID: c.UserID, Name: c.UserName}, c.Text)
			cancel()
			ack(env.EnvelopeID, map[string]any{"response_type": "ephemeral", "text": reply})
		case "interactive":
			ack(env.EnvelopeID, nil)
			var p struct {
				Type string `json:"type"`
				User struct {
					ID, Username string
					TeamID       string `json:"team_id"`
				} `json:"user"`
				Team    struct{ ID string } `json:"team"`
				Channel struct{ ID string } `json:"channel"`
				Actions []struct {
					ActionID string `json:"action_id"`
					Value    string `json:"value"`
				} `json:"actions"`
			}
			if json.Unmarshal(env.Payload, &p) != nil || p.Type != "block_actions" || len(p.Actions) != 1 {
				continue
			}
			a := p.Actions[0]
			if a.ActionID != ActionApprove && a.ActionID != ActionDeny {
				continue
			}
			u := SlackUser{Team: cmpOr(p.User.TeamID, p.Team.ID), ID: p.User.ID, Name: p.User.Username}
			go func() {
				actx, cancel := context.WithTimeout(ctx, 30*time.Second)
				defer cancel()
				if reply := h.SlackAction(actx, u, a.Value, a.ActionID == ActionApprove); reply != "" && p.Channel.ID != "" {
					if err := s.Ephemeral(actx, p.Channel.ID, u.ID, reply); err != nil {
						log.Warn("slack reply failed", "err", err)
					}
				}
			}()
		default:
			if env.EnvelopeID != "" {
				ack(env.EnvelopeID, nil)
			}
		}
	}
}
