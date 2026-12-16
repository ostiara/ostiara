//go:build !buckets

package classify

import (
	"context"
	"errors"
)

// The Claude backends are in the container image's build only, to keep the CLI small.
var errNoClaude = errors.New("this build has no Claude classifier; use the container image, or -classifier=webhook")

func NewClaude(model, effort, baseURL string) (*Claude, error) { return nil, errNoClaude }

func NewVertex(ctx context.Context, project, region, model, effort string) (*Claude, error) {
	return nil, errNoClaude
}

func NewBedrock(ctx context.Context, region, model, effort string) (*Claude, error) {
	return nil, errNoClaude
}

// Claude is only usable in the container image's build.
type Claude struct{}

func (*Claude) Name() string { return "claude" }

func (*Claude) Classify(context.Context, Input) (Verdict, error) { return Verdict{}, errNoClaude }
