package broker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ostiara/ostiara/internal/api"
	"github.com/ostiara/ostiara/internal/audit"
	"github.com/ostiara/ostiara/internal/notify"
)

// CodeTTL is how long a link code shown in Slack stays valid.
const CodeTTL = 10 * time.Minute

type chat struct {
	links LinkStore
	slack *notify.SlackApp
	ttl   time.Duration // how long a link lasts before it must be renewed
}

// WithChat lets linked Slack accounts approve and deny. Links last ttl.
func (s *Server) WithChat(links LinkStore, slack *notify.SlackApp, ttl time.Duration) *Server {
	s.chat = &chat{links: links, slack: slack, ttl: ttl}
	return s
}

// SetChatMessage remembers where a session's request message is, so decisions update it.
func (s *Server) SetChatMessage(sessionID, ref string) {
	if _, err := s.store.update(sessionID, func(sess *api.Session) error { sess.ChatMessage = ref; return nil }); err != nil {
		s.log.Warn("couldn't remember the chat message", "session", sessionID, "err", err)
	}
}

func via(u notify.SlackUser) string { return "slack " + u.Key() + " (" + u.Name + ")" }

// SlackCommand runs /ostiara link, unlink or whoami.
func (s *Server) SlackCommand(ctx context.Context, u notify.SlackUser, text string) string {
	if s.chat == nil {
		return "Chat approvals aren't turned on for this broker."
	}
	now := time.Now()
	switch strings.ToLower(strings.TrimSpace(text)) {
	case "link":
		code, err := newCode()
		if err != nil {
			return "Couldn't make a code: " + err.Error()
		}
		err = s.chat.links.Change(ctx, func(l *Links) error {
			l.prune(now)
			for k, c := range l.Codes { // one code at a time per user
				if c.User.Key() == u.Key() {
					delete(l.Codes, k)
				}
			}
			l.Codes[hashCode(code)] = pendingCode{User: u, ExpiresAt: now.Add(CodeTTL)}
			return nil
		})
		if err != nil {
			s.log.Error("chat link code", "err", err)
			return "Couldn't save the code; try again, or ask an admin to check the broker's logs."
		}
		return fmt.Sprintf("In a terminal where you use kubectl, run within 10 minutes:\n`ostiara chat link %s`\n"+
			"Your Approve and Deny clicks then count as the Kubernetes user you're signed in as there. "+
			"Keep the code to yourself.", code)
	case "unlink":
		var old ChatLink
		var had bool
		err := s.chat.links.Change(ctx, func(l *Links) error {
			old, had = l.Users[u.Key()]
			delete(l.Users, u.Key())
			return nil
		})
		if err != nil {
			return "Couldn't unlink; try again."
		}
		if !had {
			return "This Slack account isn't linked."
		}
		s.record(audit.Event{Kind: audit.ChatUnlinked, Actor: old.User, Via: via(u)})
		return "Unlinked. Your clicks no longer approve anything."
	case "whoami", "":
		l, err := s.chat.links.Read(ctx)
		if err != nil {
			return "Couldn't read links; try again."
		}
		link, ok := l.Users[u.Key()]
		if !ok || now.After(link.ExpiresAt) {
			return "Not linked. Type `/ostiara link` to approve and deny from Slack."
		}
		return fmt.Sprintf("Linked to Kubernetes user `%s` until %s. `/ostiara unlink` to undo.",
			link.User, link.ExpiresAt.UTC().Format("2006-01-02"))
	}
	return "Try `/ostiara link`, `/ostiara whoami` or `/ostiara unlink`."
}

// SlackAction approves or denies as the Kubernetes user this Slack account is linked to.
func (s *Server) SlackAction(ctx context.Context, u notify.SlackUser, sessionID string, approve bool) string {
	if s.chat == nil {
		return "Chat approvals aren't turned on for this broker."
	}
	l, err := s.chat.links.Read(ctx)
	if err != nil {
		s.log.Error("chat links", "err", err)
		return "Couldn't check your link; try again, or use the ostiara CLI."
	}
	link, ok := l.Users[u.Key()]
	if !ok || time.Now().After(link.ExpiresAt) {
		return "Your Slack account isn't linked to a Kubernetes user (or the link expired). Type `/ostiara link`, then try again."
	}
	_, err = s.decideAs(Identity{Name: link.User, Groups: link.Groups}, sessionID, approve, via(u))
	if err != nil {
		return "Not done: " + err.Error()
	}
	return ""
}

// linkChat completes a link: the caller proves their Kubernetes identity with the code
// Slack showed them.
func (s *Server) linkChat(w http.ResponseWriter, r *http.Request) {
	if s.chat == nil {
		writeError(w, http.StatusNotFound, "chat approvals aren't turned on for this broker")
		return
	}
	id, ok := s.requireIdentity(w, r)
	if !ok {
		return
	}
	var req api.ChatLinkRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad request body")
		return
	}
	now := time.Now()
	var who notify.SlackUser
	link := ChatLink{User: id.Name, Groups: id.Groups, LinkedAt: now, ExpiresAt: now.Add(s.chat.ttl)}
	err := s.chat.links.Change(r.Context(), func(l *Links) error {
		l.prune(now)
		h := hashCode(req.Code)
		c, ok := l.Codes[h]
		if !ok {
			return ErrBadCode
		}
		delete(l.Codes, h)
		who, link.ChatName = c.User, c.User.Name
		l.Users[c.User.Key()] = link
		return nil
	})
	if errors.Is(err, ErrBadCode) {
		s.record(audit.Event{Kind: audit.Refused, Actor: id.Name, Error: "chat link: " + err.Error()})
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	if err != nil {
		s.log.Error("chat link", "err", err)
		writeError(w, http.StatusInternalServerError, "couldn't save the link")
		return
	}
	s.record(audit.Event{Kind: audit.ChatLinked, Actor: id.Name, Via: via(who)})
	if s.chat.slack != nil { // so the Slack account sees it, in case it wasn't them
		msg := fmt.Sprintf("Your Slack account now approves and denies as Kubernetes user `%s`, until %s. "+
			"If that wasn't you, type `/ostiara unlink`.", id.Name, link.ExpiresAt.UTC().Format("2006-01-02"))
		if err := s.chat.slack.DM(r.Context(), who.ID, msg); err != nil {
			s.log.Warn("chat link: couldn't message the Slack user", "err", err)
		}
	}
	writeJSON(w, http.StatusOK, api.ChatLinkResponse{ChatUser: "@" + who.Name + " (" + who.ID + ")", ExpiresAt: link.ExpiresAt})
}

// unlinkChat removes every chat account linked to the caller, from the Kubernetes side: for
// someone who linked an account that turns out not to be theirs.
func (s *Server) unlinkChat(w http.ResponseWriter, r *http.Request) {
	if s.chat == nil {
		writeError(w, http.StatusNotFound, "chat approvals aren't turned on for this broker")
		return
	}
	id, ok := s.requireIdentity(w, r)
	if !ok {
		return
	}
	var removed []string
	err := s.chat.links.Change(r.Context(), func(l *Links) error {
		for k, link := range l.Users {
			if link.User == id.Name {
				removed = append(removed, "slack "+k+" ("+link.ChatName+")")
				delete(l.Users, k)
			}
		}
		return nil
	})
	if err != nil {
		s.log.Error("chat unlink", "err", err)
		writeError(w, http.StatusInternalServerError, "couldn't remove the links")
		return
	}
	for _, v := range removed {
		s.record(audit.Event{Kind: audit.ChatUnlinked, Actor: id.Name, Via: v})
	}
	writeJSON(w, http.StatusOK, api.ChatUnlinkResponse{Removed: removed})
}

// newCode makes a link code like K7QF-29XM, easy to read and type.
func newCode() (string, error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b[:4]) + "-" + string(b[4:]), nil
}

// hashCode is how a code is stored, so reading the ConfigMap doesn't reveal a usable one.
func hashCode(code string) string {
	c := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(code), "-", ""))
	sum := sha256.Sum256([]byte(c))
	return hex.EncodeToString(sum[:16])
}
