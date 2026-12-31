// Command ostiara is the CLI and the broker in one binary.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/ostiara/ostiara/internal/client"
	"github.com/ostiara/ostiara/internal/kube"
)

const usage = `ostiara - the doorkeeper for your Kubernetes pods

Usage:
  ostiara connect [-n ostiara-system] [-url URL]
      Find the broker through your kubeconfig and remember how to reach it. Run once.
  ostiara exec [-n namespace] [-c container] [-reason text] POD [-- COMMAND...]
      Ask for access to a pod, wait for a teammate's approval, then connect.
  ostiara run [-n namespace] [-c container] POD ACTION
      Run a predefined action (no shell). Some need a teammate's approval, some don't.
  ostiara actions [-n namespace]
      List the actions offered in a namespace.
  ostiara port-forward [-n namespace] [-for 15m] [-reason text] POD [LOCAL:]REMOTE
      Ask to reach one pod port; once approved, localhost:LOCAL forwards to it until the window ends.
  ostiara list [-all]
      Show sessions waiting for approval (-all: every session).
  ostiara approve SESSION_ID
  ostiara deny SESSION_ID
      Decide on a teammate's request. You can't decide on your own.
  ostiara chat link CODE
      Let your Slack account approve and deny as you: get CODE by typing /ostiara link in Slack.
  ostiara chat unlink
      Stop every Slack account linked to you from approving as you.
  ostiara version
  ostiara broker [-addr :8080] [-kubeconfig path] [-tls-cert file -tls-key file] [-audit-log path] [-recordings-dir dir]
      Run the broker service (the only thing allowed to exec into pods).
  ostiara replay [-speed 1] [-o file] SESSION_ID|FILE.cast
      Play back what happened in a recorded session (needs permission to view recordings).
  ostiara doctor [-all] [-strict]
      Show who can still get around ostiara (RBAC, admission policy, platform), as an admin.
  ostiara audit verify FILE
      Check the audit log's hash chain: no line changed, removed or reordered.
  ostiara audit ran [-session ID] FILE
      Show what was typed in each shell next to what it actually ran (needs Tetragon).
  ostiara audit check -k8s FILE -ostiara FILE
      Flag every pod exec/attach/port-forward that no ostiara approval explains.

Environment:
  OSTIARA_BROKER   broker URL (default: what ostiara connect saved, else http://localhost:8080)
  OSTIARA_CA       PEM file with the CA that signed the broker's certificate
  OSTIARA_TLS_SERVER_NAME  name to check the broker's certificate against, if not the URL's host
  OSTIARA_USER     who you are (default $USER). DEV ONLY: not authenticated yet.
  OSTIARA_NO_INTRO set to skip the animated intro on help and version
`

// version is set at build time by the release (-ldflags "-X main.version=...").
var version = "dev"

// exitCode passes the remote command's exit code through to our own exit.
type exitCode int

func (e exitCode) Error() string { return fmt.Sprintf("exit code %d", int(e)) }

func main() {
	err := run(os.Args[1:])
	if err == nil {
		return
	}
	var code exitCode
	if errors.As(err, &code) {
		os.Exit(int(code))
	}
	fmt.Fprintln(os.Stderr, "ostiara:", err)
	os.Exit(1)
}

func run(args []string) error {
	if len(args) == 0 {
		if introWanted(os.Stdout) {
			showIntro("")
			fmt.Print(usage)
			return nil
		}
		fmt.Fprint(os.Stderr, usage)
		return errors.New("missing command")
	}
	command, rest := args[0], args[1:]

	switch command {
	case "connect":
		return runConnect(rest)
	case "exec":
		return runExec(rest)
	case "port-forward":
		return runPortForward(rest)
	case "run":
		return runAction(rest)
	case "actions":
		return listActions(rest)
	case "list":
		return runList(rest)
	case "approve":
		return runDecide(rest, true)
	case "deny":
		return runDecide(rest, false)
	case "chat":
		return runChat(rest)
	case "broker":
		return runBroker(rest)
	case "audit":
		return runAudit(rest)
	case "doctor":
		return runDoctor(rest)
	case "replay":
		return runReplay(rest)
	case "version", "--version":
		showIntro(version)
		fmt.Println("ostiara", version)
		return nil
	case "help", "-h", "--help":
		showIntro("")
		fmt.Print(usage)
		return nil
	default:
		fmt.Fprint(os.Stderr, usage)
		return fmt.Errorf("unknown command %q", command)
	}
}

// newClient builds a broker client from the environment (OSTIARA_BROKER, OSTIARA_CA,
// OSTIARA_TLS_SERVER_NAME, OSTIARA_USER), falling back to what `ostiara connect` saved.
func newClient() (*client.Client, error) {
	saved, err := client.LoadConfig()
	if err != nil {
		return nil, fmt.Errorf("reading ostiara config: %w", err)
	}
	broker := firstOf(os.Getenv("OSTIARA_BROKER"), saved.Broker, "http://localhost:8080")
	user := firstOf(os.Getenv("OSTIARA_USER"), os.Getenv("USER"))
	c := client.New(broker, user)
	switch {
	case os.Getenv("OSTIARA_CA") != "":
		if err := c.TrustCA(os.Getenv("OSTIARA_CA")); err != nil {
			return nil, err
		}
	case saved.CA != "" && os.Getenv("OSTIARA_BROKER") == "":
		if err := c.TrustCAPEM([]byte(saved.CA)); err != nil {
			return nil, fmt.Errorf("saved broker CA: %w", err)
		}
	}
	if name := firstOf(os.Getenv("OSTIARA_TLS_SERVER_NAME"), onlyIf(os.Getenv("OSTIARA_BROKER") == "", saved.ServerName)); name != "" {
		c.ServerName(name)
	}
	token, err := kube.TokenSource("")
	if err != nil {
		c.Token = func(context.Context) (string, error) { return "", err }
	} else {
		c.Token = token
	}
	return c, nil
}

func firstOf(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func onlyIf(ok bool, v string) string {
	if ok {
		return v
	}
	return ""
}
