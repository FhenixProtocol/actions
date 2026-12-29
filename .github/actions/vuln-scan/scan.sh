#!/usr/bin/env bash
# Prints the critical and high vulnerabilities of a repo's locked dependencies and container images,
# as Markdown.
#   report [image]...   everything on the checked-out commit: lockfiles, the runtime base image of
#                       each Dockerfile, and the given images
#   diff <base commit>  only what the branch adds over the base commit
# Exit 1 when something cannot be scanned: a failed scan must not read as a clean one.
#
# SCAN_LOCKFILES=false skips the lockfiles, for a repo that already checks them.
set -euo pipefail

PARALLEL_SCANS=4
tmp=$(mktemp -d "${TMPDIR:-/tmp}/vuln-scan.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
export tmp GRYPE_DB_AUTO_UPDATE=false # updated once below, not by every parallel scan

result_file() { echo "$tmp/$(tr -c 'a-zA-Z0-9\n' _ <<<"$1")"; }
export -f result_file

# scan <grype source>: "<severity> <id> <package> <fixed version or ->" per finding, into a file.
scan() {
  local out options=(--platform linux/amd64)
  if [[ $1 == dir:* ]]; then options=(--exclude './**/node_modules/**'); fi
  out=$(result_file "$1")
  if ! grype "$1" "${options[@]}" -o json >"$out.json" 2>"$out.err"; then
    echo "cannot scan $1" >&2
    tail -3 "$out.err" >&2
    return 1
  fi
  jq -r '.matches[] | select(.vulnerability.severity | IN("Critical", "High"))
    | "\(.vulnerability.severity) \(.vulnerability.id) \(.artifact.name) \(.vulnerability.fix.versions[0] // "-")"' \
    "$out.json" | sort -u >"$out"
  rm "$out.json"
}
export -f scan

# shellcheck disable=SC2016 # the child bash expands them
scan_all() { printf '%s\n' "$@" | sort -u | xargs -P "$PARALLEL_SCANS" -I{} bash -c 'scan "$1" || touch "$tmp/failed"' _ {}; }
found() { cat "$(result_file "$1")"; }
count() { cut -d' ' -f2 | sort -u | grep -c . || true; }

# runtime_base <Dockerfile on stdin>: the image its last stage is built on, through stage names.
runtime_base() {
  awk 'toupper($1) == "FROM" {
         i = 2; while ($i ~ /^--/) i++
         from = ($i in stage) ? stage[$i] : $i
         if (toupper($(i + 1)) == "AS") stage[$(i + 2)] = from
       } END { print from }'
}
is_scannable() { [[ -n $1 && $1 != scratch && $1 != *\$* ]]; }

row() { # row <label> <grype source>
  local f
  if ! f=$(found "$2" 2>/dev/null); then echo "| $1 | scan failed | | | |"; return; fi
  echo "| $1 | $(grep '^Critical' <<<"$f" | count) | $(grep '^High' <<<"$f" | count) | $(grep -v ' -$' <<<"$f" | count) | $(grep '^Critical' <<<"$f" | grep -v ' -$' | cut -d' ' -f2,3 | sort -u | paste -sd ',' - || true) |"
}

# added_row <label> <old source or empty> <new source>
added_row() {
  local before="" after added cleared
  scan_all ${2:+"$2"} "$3"
  if ! after=$(found "$3" 2>/dev/null) || { [ -n "$2" ] && ! before=$(found "$2" 2>/dev/null); }; then
    echo "| $1 | scan failed | |"
    return
  fi
  added=$(comm -13 <(cut -d' ' -f2,3 <<<"$before" | sort -u) <(cut -d' ' -f2,3 <<<"$after" | sort -u) | paste -sd ',' -)
  cleared=$(comm -23 <(cut -d' ' -f2,3 <<<"$before" | sort -u) <(cut -d' ' -f2,3 <<<"$after" | sort -u) | grep -c . || true)
  echo "| $1 | ${added:-none} | $cleared |"
}

report() {
  local images=("$@") labels=() sources=() file base i
  if [ "${SCAN_LOCKFILES:-true}" = true ]; then labels+=("Lockfiles"); sources+=("dir:."); fi
  while read -r file; do
    base=$(runtime_base <"$file")
    if is_scannable "$base"; then labels+=("$file: $base"); sources+=("registry:$base"); fi
  done < <(git ls-files '*Dockerfile*')
  for i in ${images[@]+"${images[@]}"}; do labels+=("$i"); sources+=("registry:$i"); done
  if [ ${#sources[@]} -eq 0 ]; then echo "Nothing to scan."; return; fi
  scan_all "${sources[@]}"
  echo "| Scanned | Critical | High | With a fix | Critical with a fix |"
  echo "|---|---|---|---|---|"
  for i in "${!sources[@]}"; do row "${labels[$i]}" "${sources[$i]}"; done
}

diff_from() {
  local base=$1 file new old
  echo "| Changed | New critical and high | Cleared |"
  echo "|---|---|---|"
  if [ "${SCAN_LOCKFILES:-true}" = true ]; then
    git worktree add -q --detach "$tmp/base" "$base"
    added_row "Lockfiles" "dir:$tmp/base" "dir:."
    git worktree remove --force "$tmp/base"
  fi
  while read -r file; do
    new=$(runtime_base <"$file")
    old=$(git show "$base:$file" 2>/dev/null | runtime_base || true)
    [ "$new" != "$old" ] && [ "$new" != scratch ] || continue
    if ! is_scannable "$new"; then echo "| $file: \`$new\` | not scanned: the name holds a build argument | |"; continue; fi
    is_scannable "$old" || old=""
    added_row "$file: ${old:-none} → $new" "${old:+registry:$old}" "registry:$new"
  done < <(git diff --name-only --diff-filter=d "$base"...HEAD -- '*Dockerfile*')
}

mode=${1:?usage: scan.sh report [image]... | diff <base commit>}
shift
grype db update >/dev/null
case $mode in
  report) report "$@" ;;
  diff) diff_from "${1:?usage: scan.sh diff <base commit>}" ;;
  *) echo "scan.sh: unknown mode '$mode'" >&2; exit 2 ;;
esac
[ ! -e "$tmp/failed" ]
