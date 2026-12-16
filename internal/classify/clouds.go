//go:build buckets

package classify

import (
	"context"
	"fmt"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/bedrock"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
	"github.com/anthropics/anthropic-sdk-go/v2/vertex"
	"golang.org/x/oauth2/google"
)

// NewVertex uses Claude on Google Vertex AI in your project, with the pod's Google credentials.
func NewVertex(ctx context.Context, project, region, model, effort string) (*Claude, error) {
	creds, err := google.FindDefaultCredentials(ctx, "https://www.googleapis.com/auth/cloud-platform")
	if err != nil {
		return nil, fmt.Errorf("vertex: %w", err)
	}
	c := anthropic.NewClient(option.WithMaxRetries(0), vertex.WithCredentials(ctx, region, project, creds))
	return newClaude(c.Messages, "vertex", model, effort), nil
}

// NewBedrock uses Claude on Amazon Bedrock in your account, with the pod's AWS credentials.
func NewBedrock(ctx context.Context, region, model, effort string) (*Claude, error) {
	c, err := bedrock.NewMantleClient(ctx, bedrock.MantleClientConfig{AWSRegion: region}, option.WithMaxRetries(0))
	if err != nil {
		return nil, fmt.Errorf("bedrock: %w", err)
	}
	if model == "" {
		model = "anthropic." + DefaultModel
	}
	return newClaude(c.Messages, "bedrock", model, effort), nil
}
