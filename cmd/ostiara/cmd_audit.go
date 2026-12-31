package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/ostiara/ostiara/internal/audit"
	"github.com/ostiara/ostiara/internal/notify"
)

// errFindings makes `ostiara audit check` exit non-zero, so cron jobs and CI can alert on it.
var errFindings = errors.New("found pod access or protection changes that need review")

// runAudit dispatches `ostiara audit <subcommand>`.
func runAudit(args []string) error {
	switch {
	case len(args) > 0 && args[0] == "check":
		return runAuditCheck(args[1:], os.Stdout)
	case len(args) > 0 && args[0] == "verify":
		return runAuditVerify(args[1:], os.Stdout)
	case len(args) > 0 && args[0] == "ran":
		return runAuditRan(args[1:], os.Stdout)
	}
	return errors.New("usage: ostiara audit check -k8s FILE -ostiara FILE | ostiara audit verify [-k8s FILE] FILE | ostiara audit ran [-session ID] FILE")
}

var errTampered = errors.New("the audit log's chain is broken")

const defaultBrokerUser = "system:serviceaccount:ostiara-system:ostiara-broker"

// runAuditVerify checks the hash chain of an ostiara audit log, and with -k8s the checkpoints the
// broker published to the Kubernetes audit log. Set OSTIARA_AUDIT_KEY if the broker signs its log.
func runAuditVerify(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	k8sPath := fs.String("k8s", "", "Kubernetes API audit log holding the broker's checkpoints (raw, GKE or EKS export)")
	brokerUser := fs.String("broker-user", defaultBrokerUser, "the broker's Kubernetes username")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: ostiara audit verify [-k8s FILE] FILE   (OSTIARA_AUDIT_KEY if the broker signs its log)")
	}
	var checkpoints []audit.Checkpoint
	if *k8sPath != "" {
		k8sLog, err := os.Open(*k8sPath)
		if err != nil {
			return err
		}
		checkpoints, err = audit.Checkpoints(k8sLog, *brokerUser)
		k8sLog.Close()
		if err != nil {
			return err
		}
	}
	f, err := os.Open(fs.Arg(0))
	if err != nil {
		return err
	}
	defer f.Close()
	chains, err := audit.Verify(f, []byte(os.Getenv("OSTIARA_AUDIT_KEY")), checkpoints)
	if err != nil {
		return err
	}
	if len(chains) == 0 {
		return errors.New("no ostiara audit events found")
	}
	broken := false
	for _, c := range chains {
		if c.Elsewhere {
			fmt.Fprintf(out, "ℹ️  chain %s: not in this log; another broker run, checkpointed up to seq %d at %s\n", c.Chain, c.Last, c.PublishedAt.UTC().Format(time.RFC3339))
			continue
		}
		anchor := ""
		switch {
		case *k8sPath == "":
		case c.Anchored == 0:
			anchor = ", no checkpoint found"
		case c.Anchored == c.Last:
			anchor = ", checkpointed to the end"
		default:
			anchor = fmt.Sprintf(", checkpointed up to seq %d", c.Anchored)
		}
		if len(c.Problems) == 0 {
			fmt.Fprintf(out, "✅ chain %s: seq %d to %d, intact%s\n", c.Chain, c.First, c.Last, anchor)
			continue
		}
		broken = true
		fmt.Fprintf(out, "⚠️  chain %s: seq %d to %d, %d problem(s)%s\n", c.Chain, c.First, c.Last, len(c.Problems), anchor)
		for _, p := range c.Problems {
			fmt.Fprintf(out, "     %s\n", p)
		}
	}
	if *k8sPath == "" {
		fmt.Fprintln(out, "Each chain is one broker run. Pass -k8s with the Kubernetes audit log to check the broker's checkpoints, which also catch a cut-off end and rewrites by whoever holds the key.")
	} else {
		fmt.Fprintln(out, "Each chain is one broker run. Lines after a chain's last checkpoint are only as safe as where the log is stored.")
	}
	if broken {
		return errTampered
	}
	return nil
}

func runAuditCheck(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("audit check", flag.ContinueOnError)
	k8sPath := fs.String("k8s", "", "Kubernetes API audit log (JSON lines)")
	ostiaraPath := fs.String("ostiara", "", "ostiara broker audit log (JSON lines, e.g. kubectl logs of the broker)")
	window := fs.Duration("window", 10*time.Second, "max gap between an approved attach and its exec")
	notifyChat := fs.Bool("notify", false, "also post a summary of the findings to Slack/Teams (OSTIARA_SLACK_WEBHOOK_URL, OSTIARA_TEAMS_WEBHOOK_URL)")
	brokerUser := fs.String("broker-user", defaultBrokerUser, "the broker's Kubernetes username")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *k8sPath == "" || *ostiaraPath == "" {
		return errors.New("both -k8s and -ostiara are required")
	}

	k8sLog, err := os.Open(*k8sPath)
	if err != nil {
		return err
	}
	defer k8sLog.Close()
	ostiaraLog, err := os.Open(*ostiaraPath)
	if err != nil {
		return err
	}
	defer ostiaraLog.Close()

	findings, err := audit.Check(k8sLog, ostiaraLog, audit.CheckOptions{BrokerUser: *brokerUser, Window: *window})
	if err != nil {
		return err
	}
	if *notifyChat && len(findings) > 0 {
		if err := postFindings(findings); err != nil {
			return err
		}
	}
	if len(findings) == 0 {
		fmt.Fprintln(out, "✅ Every pod exec, attach and port-forward matches an ostiara approval, and ostiara's protection wasn't changed.")
		return nil
	}

	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "FINDING\tTIME\tUSER\tTARGET\tACCESS OR CHANGE\tAUDIT ID")
	for _, f := range findings {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			f.Kind, f.Time.Format(time.RFC3339), f.User, f.Target(), f.Subresource, f.AuditID)
	}
	tw.Flush()
	return errFindings
}

// postFindings sends one summary message; details stay in the report, not in chat.
func postFindings(findings []audit.Finding) error {
	app, _, err := slackAppFromEnv()
	if err != nil {
		return err
	}
	var extra []notify.Sender
	if app != nil {
		app.Buttons = false
		extra = append(extra, app)
	}
	d, err := newNotifier(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})), "full", extra...)
	if err != nil {
		return err
	}
	if d == nil {
		return errors.New("-notify needs OSTIARA_SLACK_WEBHOOK_URL, OSTIARA_TEAMS_WEBHOOK_URL or OSTIARA_SLACK_BOT_TOKEN with OSTIARA_SLACK_CHANNEL")
	}
	counts := map[string]int{}
	for _, f := range findings {
		counts[f.Kind]++
	}
	var parts []string
	for _, k := range []string{audit.UnapprovedBrokerExec, audit.ProtectionChanged, audit.DirectAccess, audit.SelfApproved} {
		if counts[k] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[k], k))
		}
	}
	icon := "🔎"
	if counts[audit.UnapprovedBrokerExec] > 0 || counts[audit.ProtectionChanged] > 0 {
		icon = "🚨"
	}
	d.Notify(notify.Event{Kind: notify.Text, Text: fmt.Sprintf("%s ostiara audit check: %s. Run ostiara audit check for details.", icon, strings.Join(parts, ", "))})
	d.Close()
	return nil
}
