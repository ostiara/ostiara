# Approve and deny from Slack

With a Slack app, each access request arrives with **Approve** and **Deny** buttons. Once
someone decides, from Slack or the CLI, the message changes to show who and the buttons go.

A click counts only for an approver who has linked their Slack account to their Kubernetes
login, and it goes through the same rules as `ostiara approve`: no approving your own session,
the namespace's approver users and groups, distinct approvers when more than one is needed.

## 1. Create the Slack app

1. At [api.slack.com/apps](https://api.slack.com/apps), choose **Create New App > From a
   manifest**, pick your workspace, and paste [`deploy/slack-app.yaml`](../deploy/slack-app.yaml).
2. **Install to Workspace.** Copy the **Bot User OAuth Token** (`xoxb-…`).
3. Under **Basic Information > App-Level Tokens**, generate a token with the scope
   `connections:write`. Copy it (`xapp-…`).
4. In Slack, invite the bot to the approvers' channel (`/invite @ostiara`), and copy the
   channel's ID (channel details, at the bottom; it starts with `C`).

The app uses Socket Mode: the broker connects out to Slack, so it needs no public address and
nothing about your network changes.

## 2. Give the broker the tokens

```bash
kubectl -n ostiara-system create secret generic ostiara-notify \
  --from-literal=slack-bot-token=xoxb-... \
  --from-literal=slack-app-token=xapp-... \
  --from-literal=slack-channel=C0123456789
```

`deploy/broker.yaml` reads these keys, and so does the Helm chart with
`notify.existingSecret=ostiara-notify`. Restart the broker. Its log says
`slack approvals connected` once each replica is listening. Leave out `slack-webhook-url`, or
each message is posted twice. Without `slack-app-token`, the app posts without buttons.

Links are kept in ConfigMap `ostiara-chat-links`, which the manifests create empty. The
admission policy `ostiara-protect-chat-links` (in `deploy/admission-policy.yaml` and the chart)
lets only the broker write entries, since an entry lets a Slack account approve as someone.
To revoke every link at once, delete the ConfigMap and apply the manifests (or upgrade the
chart) again to recreate it empty.

## 3. Each approver links their account, once

1. In Slack, type `/ostiara link`. Only you see the reply: a code, valid for 10 minutes, that
   works once.
2. In a terminal where you use kubectl, run `ostiara chat link CODE`. That proves your
   Kubernetes identity, the same way `ostiara approve` does.
3. The bot messages your Slack account to confirm the link.

The link records your Kubernetes user and groups as of that moment, and lasts 30 days
(`-chat-link-ttl`). After that, a click asks you to link again, which also picks up any change
to your groups. `/ostiara whoami` shows your link, and `/ostiara unlink` removes it.
`ostiara chat unlink` removes every Slack account linked to you, from the Kubernetes side.

Every link, unlink and wrong code is in the ostiara audit log (`chat.linked`,
`chat.unlinked`, `session.refused`). Every decision made from Slack records the Kubernetes
user and the Slack account it came from: `"actor":"bob","via":"slack T0123.U0456 (bob)"`.

## What it trades

From the CLI, an approval needs a live Kubernetes login. From Slack, it needs the Slack
account, for as long as the link lasts. So someone who takes over a linked Slack account can
approve as its owner, within that owner's rights, until the link expires or is removed.
What limits that:

- **Opt-in.** Without the Slack app's tokens there are no buttons, and nobody has to link.
- **Rules that need more stay in the CLI.** A rule with `approverExtra` (for example a recent
  MFA sign-in) can't be met from chat, because a link carries no claims. A rule with
  `noChatApproval: true` refuses chat clicks outright. Use either for production namespaces.
- **Linking proves both sides.** The code appears only to the Slack user who asked, and only a
  live Kubernetes login can redeem it. If someone talks you into running `ostiara chat link`
  with *their* code, the CLI and the bot's message name the Slack account. Run
  `ostiara chat unlink` if it isn't yours.
- **Self-approval stays blocked.** A linked account can't approve its owner's own session.

## Teams

Not yet. Teams buttons need a bot endpoint that Microsoft's servers can reach, which means
exposing the broker publicly. Teams still gets the messages through its webhook, and decisions
are made with the CLI.
