# Row 10: one real run of the delivery log (for the owner)

This is not a record yet. Do it once, then write down what was seen.

Run on a Linux server, as the user whose `vorwatch check` runs, with your own test channels. These are real
sends, and Jira and GitHub get a real ticket each. Keys and addresses go only in
`/etc/vorwatch/vorwatch.conf`, never in the record.

1. Note the code: `git log -1 --format=%h` in the checkout you installed from.
2. Set up the channels you want to show (the settings are at the top of each helper), and switch each on:
   `vorwatch cloud on NAME` for signed-webhook, google-chat, jira, github-issues, healthchecks, uptime-kuma,
   syslog, and slack, telegram or alert-webhook for the scheduled report.
3. `vorwatch notify --test`
   Lines: signed-webhook, google-chat, healthchecks, uptime-kuma (and every other channel that is set up).
   Jira and GitHub are only looked up here, so they write no line.
4. Tickets (also sends to the signed webhook and Google Chat again):

       set -a; . /etc/vorwatch/vorwatch.conf; set +a
       bin=$(dirname "$(readlink -f "$(command -v vorwatch)")")
       echo "CRITICAL: delivery log check $(date +%F)" | python3 -I "$bin/vorwatch-notify-more"

   Lines: jira (the ticket key) and github-issues (the issue number). Close both tickets by hand afterwards.
5. `echo "CRITICAL: delivery log check" | vorwatch export syslog --plain-alerts`
   Line: syslog, id "sent". Syslog gets no answer, so look for the message at the receiver.
6. Scheduled report:

       vorwatch schedule add logcheck --every weekly --channel slack
       vorwatch schedule test logcheck
       vorwatch schedule remove logcheck

   Line: the channel you named (telegram or webhook also work).
7. `cat ~/.vorwatch/deliveries.jsonl`, and check that each message arrived.

## What to record

Add an entry to `parity/records/live-runs.json`, row "10", with the fields the others have:

- `date`, `code`
- `setup`: what kind of server and test channels, with no addresses
- `seen`: for each channel, the log line's `service` and `id`, and whether the message arrived
- `limits`: the channels not tried, and anything that failed

Before saving, check that the entry holds no key, token, URL, private host name or e-mail address.
Changing the row in docs/PARITY.md is a separate step.
