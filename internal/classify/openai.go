package classify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// jsonAnswer asks models without a schema option for the verdict's shape.
const jsonAnswer = `

Answer with only a JSON object and nothing else: {"risky": true or false, "score": a number from 0 to 1, "reason": "one short sentence"}`

// OpenAI uses any endpoint that speaks the OpenAI chat completions API: OpenAI, Azure OpenAI,
// Gemini's OpenAI-compatible endpoint, or a model you host with Ollama or vLLM.
type OpenAI struct {
	BaseURL string // up to /v1, e.g. https://api.openai.com/v1
	Model   string
	Effort  string // sent as reasoning_effort, if set; some older models reject it
	Key     string // sent as a bearer token, if set
	Client  *http.Client
}

func (o *OpenAI) Name() string { return "openai:" + o.Model }

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

func (o *OpenAI) Classify(ctx context.Context, in Input) (Verdict, error) {
	data, _ := json.MarshalIndent(in, "", "  ")
	req := map[string]any{
		"model": o.Model,
		"messages": []chatMessage{
			{Role: "system", Content: systemPrompt + jsonAnswer},
			{Role: "user", Content: "<shell_line>\n" + string(data) + "\n</shell_line>"},
		},
		"response_format": map[string]string{"type": "json_object"},
	}
	if o.Effort != "" {
		req["reasoning_effort"] = o.Effort
	}
	body, _ := json.Marshal(req)
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(o.BaseURL, "/")+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return Verdict{}, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	if o.Key != "" {
		hreq.Header.Set("Authorization", "Bearer "+o.Key)
	}
	client := o.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(hreq)
	if err != nil {
		return Verdict{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return Verdict{}, fmt.Errorf("%s answered %s: %s", o.Name(), resp.Status, firstLine(raw))
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
				Refusal string `json:"refusal"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Choices) == 0 {
		return Verdict{}, ErrBadVerdict
	}
	choice := out.Choices[0]
	if choice.Message.Refusal != "" || choice.FinishReason == "content_filter" {
		// A model that won't look at a line is reason enough for a human to.
		return Verdict{Risky: true, Score: 1, Reason: "the model declined to assess this command"}, nil
	}
	var v Verdict
	if err := json.Unmarshal([]byte(jsonObject(choice.Message.Content)), &v); err != nil || !v.valid() {
		return Verdict{}, fmt.Errorf("%w (finish reason %s)", ErrBadVerdict, choice.FinishReason)
	}
	return v, nil
}

// jsonObject trims what some models put around the JSON, such as a code fence.
func jsonObject(s string) string {
	i, j := strings.Index(s, "{"), strings.LastIndex(s, "}")
	if i < 0 || j < i {
		return s
	}
	return s[i : j+1]
}

func firstLine(b []byte) string {
	s, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
