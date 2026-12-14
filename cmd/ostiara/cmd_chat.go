package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

const chatUsage = "usage: ostiara chat link CODE   (type /ostiara link in Slack for a code)\n       ostiara chat unlink      (every Slack account linked to you)"

// runChat links or unlinks chat accounts for the caller's Kubernetes identity.
func runChat(args []string) error {
	if len(args) == 0 {
		return errors.New(chatUsage)
	}
	c, err := newClient()
	if err != nil {
		return err
	}
	switch {
	case args[0] == "link" && len(args) == 2:
		out, err := c.LinkChat(context.Background(), args[1])
		if err != nil {
			return err
		}
		fmt.Printf("🔗 Slack account %s now approves and denies as you, until %s.\n", out.ChatUser, out.ExpiresAt.Local().Format("2 Jan 2006"))
		fmt.Println("   Not your account? Run ostiara chat unlink now.")
		return nil
	case args[0] == "unlink" && len(args) == 1:
		out, err := c.UnlinkChat(context.Background())
		if err != nil {
			return err
		}
		if len(out.Removed) == 0 {
			fmt.Println("No Slack account was linked to you.")
			return nil
		}
		fmt.Printf("Unlinked %s. Their clicks no longer approve anything as you.\n", strings.Join(out.Removed, ", "))
		return nil
	}
	return errors.New(chatUsage)
}
