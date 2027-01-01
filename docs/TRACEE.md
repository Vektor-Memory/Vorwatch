# Runtime detections with Aqua Tracee (optional)

Tracee watches the Linux kernel with eBPF and reports suspicious behaviour as it happens.
Vorwatch can read Tracee's JSON event file and turn detections into alerts.

- Off until you set `VORWATCH_TRACEE_LOG`.
- Vorwatch does not include, download, install, start or configure Tracee.
- Alert only: nothing is blocked or killed.
- Tried with a running Tracee on a hosted runner (`parity/scoreboard.py` repeats it), not on a long-running server. The other tests use sample events written from its documentation and source.

Tracee is a separate project by Aqua Security (Apache-2.0; its kernel code has its own licence):
https://github.com/aquasecurity/tracee

## What privileges Tracee needs

Vorwatch needs no extra privilege beyond reading the log. Tracee does:

- Linux 5.4 or newer (RHEL 8's 4.18 also works), x86-64 or arm64, with `/sys/kernel/btf/vmlinux`.
- Root or a privileged container, in practice. That is full control of the server.
- The least-privilege set Tracee lists: `CAP_SYS_RESOURCE`, `CAP_BPF` and `CAP_PERFMON` (or `CAP_SYS_ADMIN`),
  `CAP_SYS_PTRACE`, `CAP_NET_ADMIN`, `CAP_SETPCAP`, `CAP_SYSLOG`, and on some systems `CAP_IPC_LOCK`.
- It can see command lines and file paths of every user. Its log can hold passwords and tokens.

Install it from the project's own releases and check what you download.

## Set up

1. Have Tracee write JSON to a file. The option differs by version:
   - 0.24 releases: `--output json:/var/log/tracee/events.json`
   - newer source: `--output destinations.file.format=json --output destinations.file.path=/var/log/tracee/events.json`
2. Choose a policy with detections. Vorwatch reports only events that carry a severity; plain traced events are ignored.
3. Keep the file readable by root (or the user running Vorwatch) only, and rotate it.
4. In `vorwatch.conf`: `VORWATCH_TRACEE_LOG=/var/log/tracee/events.json`

## What you get

- `vorwatch check` alerts on new detections (medium and above).
- The same rule, program and container alerts once in 24 hours, however often it happens.
- At most 10 alerts a run, worst first; the rest are counted in one line.
- `vorwatch tracee` lists everything in the newest 32 MB of the log.
- Passwords, tokens and keys in command lines are redacted. Redaction works by pattern, so it can miss some.

## Limits

- Alerts arrive at the next `vorwatch check`, not the instant they happen.
- If Tracee stops, the log stops growing and no error is raised. `vorwatch tracee` shows when it was last written.
  Watch the Tracee service itself.
- Someone with root can stop Tracee or edit its log.
