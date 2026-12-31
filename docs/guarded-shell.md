# Guarded shells

An approved shell is normally all or nothing: once a teammate approves, every command in it
runs. In a namespace whose approval rule lists `commands`, shells are **guarded** instead: the
broker reads each line before the pod does, and a line that matches a rule is refused or waits
for another approval.

```yaml
rules:
  - namespaces: ["prod", "prod-*"]
    approverGroups: ["sre"]
    commands:                     # first match decides; anything else runs (and is logged)
      - {match: '\brm\s+-\S*[rR]', action: approve, reason: recursive delete}
      - {match: '(?i)\b(drop|truncate)\s+(table|database|schema)\b', action: deny, reason: no dropping data}
      - {match: '\b(curl|wget|nc|ncat|socat)\b', action: approve, reason: network tool}
      - {match: '/var/run/secrets|\bprintenv\b|\benv\b\s*$', action: approve, reason: reads credentials}
```

`match` is a [Go regular expression](https://pkg.go.dev/regexp/syntax) found anywhere in the
line; add `(?i)` to ignore case. `action` is `deny` (never runs) or `approve` (waits for
another approval).

## What it looks like

```text
$ ostiara exec -n prod -reason INC-42 db-0
🗝️  Session 3f9c0a1e requested: prod/db-0 → sh
...
🛡️  Guarded shell: ostiara checks each line before db-0 sees it.
prod/db-0 $ ls /data
base  pg_wal
prod/db-0 $ rm -rf /data/pg_wal/old
⏸️  ostiara: this needs another approval (recursive delete). Waiting up to 10m0s (Ctrl-D gives up); a teammate can run:
     ostiara approve 7d2e44b0
✅ ostiara: bob approved it; running
```

- The paused line becomes a request of its own, kind `command`. A teammate the namespace's
  rule allows can approve it with `ostiara approve`, or with the Slack buttons. One approval is
  enough, and the requester can't approve it, unless the rule has `selfApproval`.
- The shell waits up to 10 minutes. Ctrl-D gives up and ends the shell; a denial or no answer
  means the line doesn't run and the shell carries on.
- A one-off command (`ostiara exec pod -- psql -c '…'`) is checked when it's requested: `deny`
  refuses the request, and `approve` flags it so the approver sees why.
- Every line is in the audit log: `command.allowed`, `command.denied` (with the rule, or who
  denied it) and `command.approved` (with the approver).

## How it works, and what it costs

A guarded shell runs without a terminal in the pod. Your CLI edits each line locally, with
arrow-key history, and sends it whole, so the broker checks exactly what the pod will read.
That includes lines typed into a program the shell started, such as `psql`. The cost: no tab
completion, no colours, and no full-screen programs such as `vim`, `top` or `less`. Shells in
namespaces without `commands` or `classify` stay full terminals.

Predefined actions (`ostiara run`) aren't guarded: they're commands an admin already wrote down.

## What it can't catch

It narrows risk; it isn't a sandbox. Rules see the text of each line, so they miss:

- **Indirection:** a script, a file, an alias or a function that runs the command (`sh cleanup.sh`, `. ./x`).
- **Encoding and quoting:** `echo cm0gLXJmIC8= | base64 -d | sh`, `r''m -rf`, `$(printf 'rm') -rf`, variables.
- **Other ways to do the same thing:** `find / -delete`, a Python one-liner, an API call.

Keep the approval itself meaningful: who may approve, and why the session is open, still
matter most. To see afterwards what a script really ran, turn on
[command tracing](audit.md#7-what-a-shell-actually-ran). For more than patterns, add the optional [classifier](classifier.md) on top of
these rules.
