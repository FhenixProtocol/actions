#!/usr/bin/env bash
# Tests scan.sh on throwaway repos with the real grype and syft, and slack.sh with a fake Slack. Usage: test.sh
set -euo pipefail
scan=$(cd "$(dirname "$0")" && pwd)/scan.sh
work=$(mktemp -d "${TMPDIR:-/tmp}/vuln-scan-test.XXXXXX")
trap 'rm -rf "$work"' EXIT
work=$(cd "$work" && pwd -P) # macOS: behind a symlink, syft walks out of the repo
export TMPDIR=$work
failures=0

new_repo() { # new_repo <name>: an empty repo with one commit, as the current directory
  mkdir "$work/$1" && cd "$work/$1"
  git init -q
  git config user.email test@example.com
  git config user.name test
  git commit -q --allow-empty -m base
}
commit() { git add -A && git commit -qm "$1"; }
npm_lock() { # npm_lock [vulnerable]
  local deps=""
  if [ $# -gt 0 ]; then deps=',"node_modules/lodash":{"version":"4.17.4"}'; fi
  echo "{\"name\":\"x\",\"version\":\"1.0.0\",\"lockfileVersion\":3,\"packages\":{\"\":{\"name\":\"x\",\"version\":\"1.0.0\"}$deps}}"
}
# expect <name> <exit code> <pattern the output has, or !pattern it must not have> <scan.sh argument>...
expect() {
  local name=$1 code=$2 pattern=$3 out rc=0 matched=0
  shift 3
  out=$("$scan" "$@" 2>&1) || rc=$?
  grep -qE -- "${pattern#!}" <<<"$out" || matched=1
  if [[ $pattern == !* ]]; then matched=$((1 - matched)); fi
  if [ "$rc" -eq "$code" ] && [ "$matched" -eq 0 ]; then echo "ok: $name"; return; fi
  echo "FAILED: $name: exit $rc, expected $code and '$pattern'" >&2
  echo "$out" >&2
  failures=$((failures + 1))
}
check() { # check <name> <command>...: the command must succeed
  local name=$1
  shift
  if "$@"; then echo "ok: $name"; else echo "FAILED: $name" >&2; failures=$((failures + 1)); fi
}
with_stub() { # with_stub <tool> <script body> <expect argument>...: runs expect with the tool replaced
  local tool=$1 body=$2
  shift 2
  mkdir -p "$work/stub"
  printf '#!/usr/bin/env bash\n%s\n' "$body" >"$work/stub/$tool"
  chmod +x "$work/stub/$tool"
  PATH="$work/stub:$PATH" expect "$@"
  rm "$work/stub/$tool"
}

new_repo lockfile
mkdir a b
npm_lock vulnerable >a/package-lock.json
npm_lock >b/package-lock.json
commit "a is vulnerable"
expect "a report names each vulnerability and its lockfile" 0 'GHSA-[^|]* \| lodash \| 4\.17\.[0-9]+ \| /a/package-lock.json' report
fixable=$work/fixable
FIXABLE_FILE=$fixable "$scan" report >/dev/null
check "a report writes the criticals that have a fix, for Slack" grep -qE '^lodash GHSA-' "$fixable"
npm_lock vulnerable >b/package-lock.json
commit "so is b"
expect "a diff shows a vulnerability another lockfile already has" 0 'lodash /b/package-lock.json' diff HEAD~1
expect "a diff leaves out what the base has" 0 '!lodash /a/package-lock.json' diff HEAD~1
printf 'ignore:\n  - package:\n      name: lodash\n' >.grype.yaml
printf 'exclude: ["./**"]\n' >.syft.yaml
commit "try to hide it"
expect "the repo's own grype and syft configs are not used" 0 'lodash /b/package-lock.json' diff HEAD~2
git mv b c
commit "move b"
expect "a moved lockfile adds nothing" 0 '\| Dependencies \| none \| 0' diff HEAD~1
git mv c b
npm_lock >b/package-lock.json
commit "fix b"
expect "a diff counts what is cleared" 0 '\| Dependencies \| none \| [1-9]' diff HEAD~2
git checkout -qb behind HEAD~1
expect "a diff leaves out what the base got since" 0 '\| Dependencies \| none \| 0' diff '@{-1}'
git checkout -q '@{-1}'
echo '<<<<<<< HEAD' >>b/package-lock.json
commit "break b"
expect "an unreadable lockfile fails" 1 'no packages read from b/package-lock.json' report

new_repo dev-dependency
cat >pnpm-lock.yaml <<'LOCK'
lockfileVersion: '6.0'

devDependencies:
  lodash:
    specifier: 4.17.4
    version: 4.17.4

packages:

  /lodash@4.17.4:
    resolution: {integrity: sha512-6X37Sq9KCpLSXEh8uM12AKYlviHPNNk4RxiGBn4cmKGJinbXBneWIV7iE/nXkM928O7ytHcHb6+X6Svl0f4hXg==}
    dev: true
LOCK
commit "vulnerable dev dependency"
expect "dev dependencies are scanned" 0 '\| lodash \|' report

new_repo images
export SCAN_LOCKFILES=false
expect "a repo without Dockerfiles has nothing to scan" 0 'Nothing to scan' report
printf '\357\273\277FROM alpine:3.10 AS Base\nFROM golang:1 AS build\nFROM base\n' >Dockerfile
echo node_modules >Dockerfile.dockerignore
commit "an old base image"
expect "the runtime base is found through stage names, in any case and after a byte order mark" 0 'Dockerfile: alpine:3\.10 \| [0-9]+ \| [0-9]+' report
mkdir '| none | 0 |'
echo 'FROM alpine:3.10' >'| none | 0 |/Dockerfile'
commit "a file name with table markup"
expect "a file name cannot add table cells" 0 '^\|  none  0 /Dockerfile: none → alpine:3\.10 \| CVE-' diff HEAD~1
git rm -rqf '| none | 0 |' && commit "without it"
cat >Dockerfile <<'DOCKERFILE'
# syntax=docker/dockerfile:1
FROM golang:1 AS build
RUN { echo a; \
  # a comment does not end the line

  echo b; \
}
RUN cat <<<word
FROM --platform=linux/amd64 alpine:3.10
RUN python3 <<EOF
from os import path
EOF
DOCKERFILE
commit "continued lines and a heredoc"
expect "continued lines, and a heredoc in the last stage, are read" 0 'Dockerfile: alpine:3\.10 \| [0-9]+' report
mkdir moved && git mv Dockerfile moved/Dockerfile
commit "move it"
expect "a moved Dockerfile adds nothing" 0 '!alpine' diff HEAD~1
git mv moved/Dockerfile Dockerfile
printf 'FROM alpine:3.10 AS import\nFROM golang:1\nFROM --platform=linux/amd64 import\n' >Dockerfile
commit "a stage named import"
expect "a stage named import is found" 0 'Dockerfile: alpine:3\.10 \| [0-9]+' report
# Each of these is, or could be, built on debian:10 while a simple reader sees alpine:3.10, or has no base.
while IFS='|' read -r name dockerfile; do
  printf '%b' "$dockerfile" >Dockerfile
  commit "$name"
  expect "unreadable: $name" 1 'unreadable-Dockerfile \| scan failed' report
done <<'UNREADABLE'
no FROM|RUN true\n
a FROM in a continued line|FROM debian:10\nRUN echo \\\nFROM alpine:3.10\n
a FROM after a blank line in a continued line|FROM debian:10\nRUN echo \\\n\f\nFROM alpine:3.10\n
a FROM over two lines|FROM alpine:3.10\nFROM \\\n debian:10\n
a FROM split in the word|FROM alpine:3.10\nFR\\\nOM debian:10\n
a FROM in a heredoc|FROM debian:10\nRUN cat <<E\\OF\nE\\OF\nFROM alpine:3.10\nEOF\n
a FROM in a heredoc that starts over two lines|FROM debian:10\nRUN cat <\\\n<EOF\nFROM alpine:3.10\nEOF\n
a FROM after a quoted heredoc mark|FROM alpine:3.10\nENV A="<<EOF"\nFROM debian:10\nRUN echo \\\nEOF\n
a FROM after a no-break space|FROM alpine:3.10\n\0302\0240FROM debian:10\n
a FROM in a heredoc opened after what looks like a comment|FROM debian:10\nRUN true \\\n\0303\0251# <<EOF\nx\nFROM alpine:3.10\nEOF\n
a FROM before a form feed|FROM alpine:3.10\nFROM\fdebian:10\n
another escape character|  #\fescape=`\nFROM debian:10\nRUN echo `\nFROM alpine:3.10\n
another frontend in a second // directive|// check=skip=all\n// syntax=example.com/frontend\nFROM alpine:3.10\n
another frontend|# syntax=example.com/frontend\nFROM alpine:3.10\n
UNREADABLE
printf 'FROM "alpine:3.10"\n' >Dockerfile
commit "a quoted image"
expect "a quoted image name does not end in success without a scan" 1 'scan failed' report
echo 'FROM alpine:3.10' >Dockerfile
commit "a plain base"
expect "an image that does not exist fails" 1 'no-such-image:1 \| scan failed' report ghcr.io/fhenixprotocol/no-such-image:1
with_stub grype 'exit 0' "an empty grype report fails" 1 'alpine:3\.10 \| scan failed' report
# shellcheck disable=SC2016 # the stub expands it
with_stub grype '[ "$1" = db ] || echo "{\"matches\": ["' "a truncated grype report fails" 1 'alpine:3\.10 \| scan failed' report
# Fails only the sort that writes a result file: the others write to a pipe.
# shellcheck disable=SC2016 # the stub expands it
with_stub sort '[ -p /dev/stdout ] && exec /usr/bin/sort "$@"; cat >/dev/null; exit 1' "a failed write does not read as clean" 1 'alpine:3\.10 \| scan failed' report
# shellcheck disable=SC2016 # Dockerfile syntax
printf 'ARG BASE=alpine:3.10\nFROM $BASE\n' >Dockerfile
commit "a base from a build argument"
expect "a base from a build argument fails in a report" 1 'BASE \| scan failed' report
sed -i.bak 's/3\.10/3.11/' Dockerfile && rm Dockerfile.bak
commit "another default"
expect "a changed build argument default fails in a diff" 1 'BASE \| scan failed' diff HEAD~1
expect "a missing base commit fails" 1 'fetch-depth 0' diff 1111111111111111111111111111111111111111
SCAN_LOCKFILES=TRUE expect "a mistyped switch fails" 2 'must be true or false' report

# The fake Slack keeps the message it gets, and refuses it when the file "refuse" exists.
mkdir "$work/slack" && cd "$work/slack"
# shellcheck disable=SC2016 # the stub expands it
printf '#!/usr/bin/env bash\n[ ! -e refuse ] && jq -r .text >sent\n' >curl
chmod +x curl
tell() { # tell <scan outcome> <fixable critical>...
  rm -f sent
  local outcome=$1
  shift
  printf '%s\n' "$@" | grep . | LC_ALL=C sort -u >now || true
  PATH="$PWD:$PATH" SLACK_WEBHOOK=https://slack.invalid GITHUB_SERVER_URL=https://github.com \
    GITHUB_REPOSITORY=org/repo GITHUB_RUN_ID=7 "$(dirname "$scan")/slack.sh" "$outcome" now alerted
}
tell success "a GHSA-1" "b GHSA-2"
check "Slack gets the first criticals, with a link" grep -qF 'with a fix: 2. a GHSA-1, b GHSA-2. <https://github.com/org/repo/actions/runs/7|' sent
tell success "a GHSA-1" "b GHSA-2"
check "Slack is not told twice" test ! -e sent
tell success "a GHSA-1" "b GHSA-2" "c GHSA-3"
check "Slack gets only what is new" grep -qF 'with a fix: 1. c GHSA-3. ' sent
touch refuse
check "a refused alert fails" eval '! tell success "a GHSA-1" "b GHSA-2" "c GHSA-3" "d GHSA-4"'
rm refuse
tell success "a GHSA-1" "b GHSA-2" "c GHSA-3" "d GHSA-4"
check "a refused alert is sent again" grep -qF 'with a fix: 1. d GHSA-4. ' sent
tell failure
check "Slack hears of a failed scan" grep -qF 'the vulnerability scan failed' sent
tell success "a GHSA-1" "b GHSA-2" "c GHSA-3" "d GHSA-4"
check "a failed scan forgets nothing" test ! -e sent
tell success 1 2 3 4 5 6 7
check "a long list is cut" grep -qF 'with a fix: 7. 1, 2, 3, 4, 5 and 2 more. ' sent

[ "$failures" -eq 0 ]
