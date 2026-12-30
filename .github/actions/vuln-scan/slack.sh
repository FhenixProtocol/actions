#!/usr/bin/env bash
# Tells Slack what a scan outside a pull request found: critical vulnerabilities that have a fix and were
# not in the last alert, or that the scan failed. Says nothing when nothing is new.
# Usage: SLACK_WEBHOOK=<url> slack.sh <scan outcome> <fixable criticals> <those of the last alert>
# Afterwards the last file holds what is now known. A failed scan leaves it alone: it saw only a part.
set -euo pipefail

SHOWN=5
outcome=$1 current=$2 alerted=$3
run="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID"

post() {
  jq -n --arg text "$1" '{text: $text}' |
    curl -sS --fail --retry 3 -o /dev/null -H 'Content-Type: application/json' -d @- "$SLACK_WEBHOOK"
}

if [ "$outcome" != success ]; then
  post "*$GITHUB_REPOSITORY*: the vulnerability scan failed, so new findings may be missing. <$run|See why>"
  exit
fi
touch "$alerted"
new=$(LC_ALL=C comm -23 "$current" "$alerted")
if [ -n "$new" ]; then
  count=$(wc -l <<<"$new" | tr -d ' ')
  more=$([ "$count" -le "$SHOWN" ] || echo " and $((count - SHOWN)) more")
  post "*$GITHUB_REPOSITORY*: new critical vulnerabilities with a fix: $count. $(head -n "$SHOWN" <<<"$new" | paste -sd ',' - | sed 's/,/, /g')$more. <$run|Full list>"
fi
mv "$current" "$alerted"
