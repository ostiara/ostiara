package classify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// Webhook asks an HTTP endpoint you run: it POSTs an Input as JSON and expects a Verdict back.
type Webhook struct {
	URL    string
	Token  string // sent as a bearer token, if set
	Client *http.Client
}

func (w *Webhook) Name() string { return "webhook" }

func (w *Webhook) Classify(ctx context.Context, in Input) (Verdict, error) {
	body, _ := json.Marshal(in)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(body))
	if err != nil {
		return Verdict{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if w.Token != "" {
		req.Header.Set("Authorization", "Bearer "+w.Token)
	}
	client := w.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return Verdict{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Verdict{}, fmt.Errorf("classifier webhook answered %s", resp.Status)
	}
	var v Verdict
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&v); err != nil || !v.valid() {
		return Verdict{}, ErrBadVerdict
	}
	return v, nil
}
