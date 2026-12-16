//go:build buckets

package classify

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
)

var verdictSchema = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"risky":  map[string]any{"type": "boolean"},
		"score":  map[string]any{"type": "number"},
		"reason": map[string]any{"type": "string"},
	},
	"required":             []string{"risky", "score", "reason"},
	"additionalProperties": false,
}

// Claude classifies with a Claude model through the Anthropic SDK.
type Claude struct {
	messages anthropic.MessageService
	name     string
	model    string
	effort   anthropic.OutputConfigEffort
}

func newClaude(messages anthropic.MessageService, name, model, effort string) *Claude {
	if model == "" {
		model = DefaultModel
	}
	if effort == "" {
		effort = "low"
	}
	return &Claude{messages: messages, name: name + ":" + model, model: model, effort: anthropic.OutputConfigEffort(effort)}
}

// NewClaude uses the Claude API, or a gateway at baseURL. The key comes from ANTHROPIC_API_KEY.
func NewClaude(model, effort, baseURL string) (*Claude, error) {
	opts := []option.RequestOption{option.WithMaxRetries(0)}
	if baseURL != "" {
		opts = append(opts, option.WithBaseURL(baseURL))
	}
	return newClaude(anthropic.NewClient(opts...).Messages, "claude", model, effort), nil
}

func (c *Claude) Name() string { return c.name }

func (c *Claude) Classify(ctx context.Context, in Input) (Verdict, error) {
	data, _ := json.MarshalIndent(in, "", "  ")
	resp, err := c.messages.New(ctx, anthropic.MessageNewParams{
		Model:     anthropic.Model(c.model),
		MaxTokens: 2048,
		System:    []anthropic.TextBlockParam{{Text: systemPrompt, CacheControl: anthropic.NewCacheControlEphemeralParam()}},
		Messages: []anthropic.MessageParam{
			anthropic.NewUserMessage(anthropic.NewTextBlock("<shell_line>\n" + string(data) + "\n</shell_line>")),
		},
		OutputConfig: anthropic.OutputConfigParam{
			Effort: c.effort,
			Format: anthropic.JSONOutputFormatParam{Schema: verdictSchema},
		},
	})
	if err != nil {
		return Verdict{}, err
	}
	if resp.StopReason == anthropic.StopReasonRefusal {
		// A model that won't look at a line is reason enough for a human to.
		return Verdict{Risky: true, Score: 1, Reason: "the model declined to assess this command"}, nil
	}
	var text strings.Builder
	for _, b := range resp.Content {
		if t, ok := b.AsAny().(anthropic.TextBlock); ok {
			text.WriteString(t.Text)
		}
	}
	var v Verdict
	if err := json.Unmarshal([]byte(text.String()), &v); err != nil || !v.valid() {
		return Verdict{}, fmt.Errorf("%w (stop reason %s)", ErrBadVerdict, resp.StopReason)
	}
	return v, nil
}
