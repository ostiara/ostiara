package main

import (
	"context"
	"errors"
	"fmt"
)

// runChat links a chat account to the caller's Kubernetes identity.
func runChat(args []string) error {
	if len(args) != 2 || args[0] != "link" {
		return errors.New("usage: ostiara chat link CODE   (type /ostiara link in Slack for a code)")
	}
	c, err := newClient()
	if err != nil {
		return err
	}
	out, err := c.LinkChat(context.Background(), args[1])
	if err != nil {
		return err
	}
	fmt.Printf("🔗 Slack account %s now approves and denies as you, until %s.\n", out.ChatUser, out.ExpiresAt.Local().Format("2 Jan 2006"))
	fmt.Println("   Not yours? Type /ostiara unlink in Slack, or link your own account again.")
	return nil
}
