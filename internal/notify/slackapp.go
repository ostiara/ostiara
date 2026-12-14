package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// SlackAPI is the default Slack Web API base.
const SlackAPI = "https://slack.com/api/"

// SlackApp posts through a Slack app's bot, so an access request carries Approve and Deny
// buttons and its message is updated once someone decides.
type SlackApp struct {
	BotToken string // xoxb-…
	Channel  string // channel ID, e.g. C0123456789
	API      string // default SlackAPI
	Client   *http.Client
	Buttons  bool // offer Approve and Deny; needs Listen running, or clicks go nowhere

	// Remember is told where a request's message is ("channel/ts"), so a later decision, made
	// on any broker replica, updates it.
	Remember func(sessionID, ref string)
}

func (*SlackApp) Name() string { return "slack-app" }

func (s *SlackApp) Send(ctx context.Context, e Event) error {
	m := summarize(e)
	msg := map[string]any{"text": slackText(m), "blocks": slackBlocks(e, m, s.Buttons)}
	if e.Kind != Requested && e.Kind != Text {
		if ch, ts, ok := strings.Cut(e.Session.ChatMessage, "/"); ok {
			msg["channel"], msg["ts"] = ch, ts
			return s.call(ctx, s.BotToken, "chat.update", msg, nil)
		}
	}
	msg["channel"] = s.Channel
	var out struct {
		Channel string `json:"channel"`
		TS      string `json:"ts"`
	}
	if err := s.call(ctx, s.BotToken, "chat.postMessage", msg, &out); err != nil {
		return err
	}
	if e.Kind == Requested && s.Remember != nil && out.TS != "" {
		s.Remember(e.Session.ID, out.Channel+"/"+out.TS)
	}
	return nil
}

// DM sends a direct message from the bot to a Slack user.
func (s *SlackApp) DM(ctx context.Context, userID, text string) error {
	return s.call(ctx, s.BotToken, "chat.postMessage", map[string]any{"channel": userID, "text": text}, nil)
}

// Ephemeral shows text to one user in a channel, as a reply to their click.
func (s *SlackApp) Ephemeral(ctx context.Context, channel, userID, text string) error {
	return s.call(ctx, s.BotToken, "chat.postEphemeral", map[string]any{"channel": channel, "user": userID, "text": text}, nil)
}

// Button action IDs; the button's value is the session ID.
const (
	ActionApprove = "ostiara_approve"
	ActionDeny    = "ostiara_deny"
)

// slackBlocks lays out a message, with Approve and Deny while the session still needs approvals.
func slackBlocks(e Event, m summary, buttons bool) []map[string]any {
	blocks := []map[string]any{{"type": "section", "text": mrkdwn(slackText(summary{Title: m.Title, Facts: m.Facts}))}}
	if !buttons && m.Footer != "" {
		return append(blocks, map[string]any{"type": "context", "elements": []map[string]any{mrkdwn(slackCode(m.Footer))}})
	}
	if !buttons || e.Kind != Requested && e.Kind != ApprovalAdded {
		return blocks
	}
	id := e.Session.ID
	blocks = append(blocks,
		map[string]any{"type": "actions", "elements": []map[string]any{
			{"type": "button", "action_id": ActionApprove, "value": id, "style": "primary", "text": plain("Approve"),
				"confirm": map[string]any{"title": plain("Approve this access?"), "confirm": plain("Approve"), "deny": plain("Cancel"),
					"text": mrkdwn("Session " + slackCode(id) + " for " + slackEscape(e.Session.Requester) + ". You're approving as your linked Kubernetes user.")}},
			{"type": "button", "action_id": ActionDeny, "value": id, "style": "danger", "text": plain("Deny")},
		}},
		map[string]any{"type": "context", "elements": []map[string]any{mrkdwn("Or " + slackCode(m.Footer) + ". Buttons need your Slack account linked once: " + slackCode("/ostiara link") + ".")}},
	)
	return blocks
}

func mrkdwn(s string) map[string]any { return map[string]any{"type": "mrkdwn", "text": s} }
func plain(s string) map[string]any  { return map[string]any{"type": "plain_text", "text": s} }

// call invokes a Slack Web API method, retrying once when rate limited.
func (s *SlackApp) call(ctx context.Context, token, method string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	base := s.API
	if base == "" {
		base = SlackAPI
	}
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+method, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := httpClient(s.Client).Do(req)
		if err != nil {
			return fmt.Errorf("slack %s: %w", method, errorWithoutURL(err))
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests && attempt == 0 {
			wait, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(max(wait, 1)) * time.Second):
			}
			continue
		}
		var status struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal(data, &status); err != nil {
			return fmt.Errorf("slack %s: %s", method, resp.Status)
		}
		if !status.OK {
			return fmt.Errorf("slack %s: %s", method, cmpOr(status.Error, "not ok"))
		}
		if out != nil {
			return json.Unmarshal(data, out)
		}
		return nil
	}
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

var errSlackClosed = errors.New("slack closed the connection")
