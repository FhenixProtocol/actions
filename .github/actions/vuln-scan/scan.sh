#!/usr/bin/env bash
# Prints the critical and high vulnerabilities of a repo's dependencies and container images, as
# Markdown. Run it from the repo's root.
#   report [image]...   everything on the checked-out commit: dependencies (lockfiles, manifests and
#                       workflow actions), the runtime base image of each Dockerfile, and the
#                       given images
#   diff <base commit>  only what the branch adds over the base commit
# Exit 1 when something cannot be scanned: a failed scan must not read as a clean one.
#
# SCAN_LOCKFILES=false skips the dependencies, for a repo that already checks them.
set -euo pipefail

PARALLEL_SCANS=4
tmp=$(mktemp -d "${TMPDIR:-/tmp}/vuln-scan.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
# An explicit config, because both tools otherwise load one from the scanned repo: a pull request could
# add a .grype.yaml that hides what it brings in.
config=$tmp/config.yaml
: >"$config"
export tmp config GRYPE_DB_AUTO_UPDATE=false # updated once below, not by every parallel scan
export SYFT_CHECK_FOR_APP_UPDATE=false SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES=true

result_file() { echo "$tmp/$(sha256sum <<<"$1" | cut -d' ' -f1)"; }
lockfiles_in() { git -C "$1" ls-files '*Cargo.lock' '*pnpm-lock.yaml' '*package-lock.json' '*yarn.lock'; }

# catalog <directory> <output>: its packages. Fails on a lockfile that yields none: syft skips one it
# cannot parse without an error.
catalog() {
  local file lockfiles
  syft scan "dir:$1" -c "$config" --exclude './**/node_modules/**' -o json >"$2" || return 1
  jq -r '.artifacts[].locations[].path' "$2" | sort -u >"$2.paths" || return 1
  lockfiles=$(lockfiles_in "$1") || return 1
  while read -r file; do
    if [ -n "$file" ] && ! grep -qxF "/$file" "$2.paths"; then
      echo "no packages read from $file" >&2
      return 1
    fi
  done <<<"$lockfiles"
}

# scan <source>, a dir:<path> or a registry:<image>: one "severity, id, package, fixed version or -,
# file it is locked in or -" line per finding, tab-separated, into its result file. No file when the scan fails.
scan() {
  set -o pipefail
  local out source=$1
  out=$(result_file "$1")
  if ! {
    if [[ $1 == dir:* ]]; then
      source=sbom:$out.sbom
      catalog "${1#dir:}" "$out.sbom"
    fi &&
      grype "$source" -c "$config" --platform linux/amd64 -o json >"$out.json" &&
      # -s and the length check: jq accepts empty input, which would read as no findings.
      jq -rs --arg source "$1" 'if length == 1 then .[0].matches[] else error("no grype report") end
        | select(.vulnerability.severity | IN("Critical", "High"))
        | [.vulnerability.severity, .vulnerability.id, .artifact.name, (.vulnerability.fix.versions[0] // "-"),
           (if $source | startswith("dir:") then .artifact.locations[0].path else "-" end)]
        | map(gsub("[|<>`]"; "")) | @tsv' "$out.json" | sort -u >"$out.partial" &&
      mv "$out.partial" "$out"
  } 2>"$out.err"; then
    echo "cannot scan $1" >&2
    tail -3 "$out.err" >&2
    return 1
  fi
}
export -f result_file lockfiles_in catalog scan

# shellcheck disable=SC2016 # the child bash expands them
scan_all() { printf '%s\0' "$@" | sort -zu | xargs -0 -P "$PARALLEL_SCANS" -I{} bash -c 'scan "$1" || touch "$tmp/failed"' _ {}; }
found() { cat "$(result_file "$1")"; }
count_ids() { cut -f2 | sort -u | grep -c . || true; }

# runtime_base <Dockerfile on stdin>: the image its last stage is built on, through stage names.
# This is no full Dockerfile parser, so it never guesses. It prints a name with a $, which no scan accepts,
# for a file with no FROM or one it cannot parse, and when it cannot tell whether a FROM is a stage: one in a continued line or a
# heredoc, or one after a << that it cannot place.
runtime_base() {
  awk 'function is_from(  i) { # by its syntax: "from os import path" in a heredoc is none
         if (toupper($1) != "FROM") return 0
         i = 2; while ($i ~ /^--/) i++
         image = $i; name = (toupper($(i + 1)) == "AS") ? tolower($(i + 2)) : ""
         return NF == i || (NF == i + 2 && name != "")
       }
       BEGIN { first = 0 }
       NR == 1 { sub(/^\357\273\277/, "") } # a byte order mark
       { sub(/\r$/, "") }
       tolower($0) ~ /^#[ \t]*escape[ \t]*=/ { unread = 1 }
       heredocs && !continued {
         if (is_from()) unread = 1
         line = $0; if (tabs[first]) sub(/^\t+/, "", line)
         if (line == delimiter[first]) { first++; heredocs-- }
         next
       }
       (continued && NF == 0) || $1 ~ /^#/ { next }
       !continued && toupper($1) == "FROM" && (!is_from() || /\\[ \t]*$/) { unread = 1 }
       is_from() {
         if (continued || unplaced) unread = 1
         from = (tolower(image) in stage) ? stage[tolower(image)] : image
         if (name != "") stage[name] = from
       }
       {
         for (i = 1; i <= NF; i++) {
           if ($i ~ /^[0-9]*<<-?("[^"<]+"|\047[^\047<]+\047|[^"\047<]+)$/) {
             word = $i; sub(/^[0-9]*<</, "", word)
             tabs[first + heredocs] = sub(/^-/, "", word)
             gsub(/["\047]/, "", word)
             delimiter[first + heredocs++] = word
           } else if ($i ~ /<</ && $i !~ /<<</) unplaced = 1
         }
         continued = /\\[ \t]*$/
       }
       END { print (unread || heredocs || from == "") ? "$unreadable-Dockerfile" : from }'
}
has_image() { [[ $1 != scratch ]]; }
# A base named by a build argument has no known image. It is still passed to the scan, which fails on it.
is_build_arg() { [[ $1 == *\$* ]]; }

# A pull request names its own files: none may break out of its table cell.
cell() { tr -d '|<>`' <<<"$1"; }

row() { # row <number> <label> <source>
  local f label
  label=$(cell "$2")
  if ! f=$(found "$3" 2>/dev/null); then echo "| $1 | $label | scan failed | | |"; return; fi
  echo "| $1 | $label | $(grep '^Critical' <<<"$f" | count_ids) | $(grep '^High' <<<"$f" | count_ids) | $(awk -F'\t' '$4 != "-"' <<<"$f" | count_ids) |"
}

# findings <source>...: one line per vulnerability, with the files or the numbers of the rows it is in.
findings() {
  local i=0 source
  for source in "$@"; do
    i=$((i + 1))
    found "$source" 2>/dev/null | awk -F'\t' -v OFS='\t' -v row="$i" '{ $5 = ($5 == "-") ? row : $5; print }' || true
  done | awk -F'\t' '
    { key = $1 " | " $2 " | " $3 " | " $4; where[key] = (key in where) ? where[key] ", " $5 : $5 }
    END { for (key in where) print "| " key " | " where[key] " |" }' | sort
}

# added_row <label> <old source or empty> <new source>. A file's old name counts as its new one: moving a
# lockfile adds nothing.
added_row() {
  local before="" after added cleared label
  label=$(cell "$1")
  scan_all ${2:+"$2"} "$3"
  if ! after=$(found "$3" 2>/dev/null) || { [ -n "$2" ] && ! before=$(found "$2" 2>/dev/null); }; then
    echo "| $label | scan failed | |"
    return
  fi
  before=$(awk -F'\t' -v OFS='\t' 'NR == FNR { new["/" $1] = "/" $2; next } $5 in new { $5 = new[$5] } { print }' \
    <(echo "$renames") <(echo "$before") | cut -f2,3,5 | sort -u)
  after=$(cut -f2,3,5 <<<"$after" | sort -u)
  added=$(comm -13 <(echo "$before") <(echo "$after") | tr '\t' ' ' | sed 's/ -$//' | paste -sd ',' -)
  cleared=$(comm -23 <(echo "$before") <(echo "$after") | grep -c . || true)
  echo "| $label | ${added:-none} | $cleared |"
}

report() {
  local images=("$@") labels=() sources=() files file base i list
  if [ "$SCAN_LOCKFILES" = true ]; then
    files=$(lockfiles_in .)
    labels+=("Dependencies$([ -n "$files" ] || echo ' (no Cargo, npm, pnpm or yarn lockfile here)')")
    sources+=("dir:.")
  fi
  files=$(git ls-files '*Dockerfile*' ':!*.dockerignore')
  while read -r file; do
    [ -n "$file" ] || continue
    base=$(runtime_base <"$file")
    if has_image "$base"; then labels+=("$file: $base"); sources+=("registry:$base"); fi
  done <<<"$files"
  for i in ${images[@]+"${images[@]}"}; do labels+=("$i"); sources+=("registry:$i"); done
  if [ ${#sources[@]} -eq 0 ]; then echo "Nothing to scan."; return; fi
  scan_all "${sources[@]}"
  echo "| # | Scanned | Critical | High | With a fix |"
  echo "|---|---|---|---|---|"
  for i in "${!sources[@]}"; do row "$((i + 1))" "${labels[$i]}" "${sources[$i]}"; done
  list=$(findings "${sources[@]}")
  if [ -n "$list" ]; then
    printf '\n<details><summary>Every vulnerability</summary>\n\n'
    echo "| Severity | ID | Package | Fixed in | Found in |"
    echo "|---|---|---|---|---|"
    echo "$list"
    printf '\n</details>\n'
  fi
}

diff_from() {
  local base files file old_file new old renames
  # What the base branch got after the fork is not the branch's doing.
  base=$(git merge-base "$1" HEAD) || { echo "no common commit with $1: check out with fetch-depth 0" >&2; return 1; }
  renames=$(git diff -M --name-status --diff-filter=R "$base" HEAD | cut -f2,3)
  echo "| Changed | New critical and high | Cleared |"
  echo "|---|---|---|"
  if [ "$SCAN_LOCKFILES" = true ]; then
    git worktree add -q --detach "$tmp/base" "$base"
    added_row "Dependencies" "dir:$tmp/base" "dir:."
    git worktree remove --force "$tmp/base"
  fi
  files=$(git diff -M --name-only --diff-filter=d "$base" HEAD -- '*Dockerfile*' ':!*.dockerignore')
  while read -r file; do
    [ -n "$file" ] || continue
    new=$(runtime_base <"$file")
    old_file=$(awk -F'\t' -v file="$file" '$2 == file { print $1 }' <<<"$renames")
    old=$(git show "$base:${old_file:-$file}" 2>/dev/null | runtime_base || true)
    has_image "$new" || continue
    # The same build argument can still name another image: its default may have changed.
    if [ "$new" = "$old" ] && ! is_build_arg "$new"; then continue; fi
    if ! has_image "$old" || is_build_arg "$old"; then old=""; fi
    added_row "$file: ${old:-none} → $new" "${old:+registry:$old}" "registry:$new"
  done <<<"$files"
}

mode=${1:?usage: scan.sh report [image]... | diff <base commit>}
shift
case ${SCAN_LOCKFILES:=true} in
  true | false) ;;
  *) echo "scan.sh: SCAN_LOCKFILES must be true or false, not '$SCAN_LOCKFILES'" >&2; exit 2 ;;
esac
grype db update -c "$config" >/dev/null
case $mode in
  report) report "$@" ;;
  diff) diff_from "${1:?usage: scan.sh diff <base commit>}" ;;
  *) echo "scan.sh: unknown mode '$mode'" >&2; exit 2 ;;
esac
[ ! -e "$tmp/failed" ]
