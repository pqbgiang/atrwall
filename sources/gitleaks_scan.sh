#!/usr/bin/env bash
# Scan the full history of every repository in $REPOS (one owner/name per line).
# Prints positions, not names, because logs of a public repository are public.
set -uo pipefail
gitleaks=$1
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Passed through the environment, so the token is in no command line, URL or cloned config.
export GIT_TERMINAL_PROMPT=0 GIT_CONFIG_COUNT=1
export GIT_CONFIG_KEY_0="http.https://github.com/.extraheader"
GIT_CONFIG_VALUE_0="Authorization: Basic $(printf 'x-access-token:%s' "$TOKEN" | base64 -w0)"
export GIT_CONFIG_VALUE_0

number=0
failed=0
while IFS= read -r repo || [ -n "$repo" ]; do
  repo=${repo//[[:space:]]/}
  [ -z "$repo" ] && continue
  number=$((number + 1))
  if ! [[ $repo =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
    echo "::error::Repository $number is not written as owner/name"
    failed=1
    continue
  fi
  echo "Repository $number"
  rm -rf "$work/repo" "$work/report.json"
  # An unfinished scan is never sent, so it cannot make findings look resolved.
  if ! git clone --quiet --no-checkout "https://github.com/$repo.git" "$work/repo" >/dev/null 2>&1; then
    echo "::error::Repository $number could not be cloned. Check its name and the token."
    failed=1
  elif ! "$gitleaks" git --redact=100 --exit-code 0 --no-banner --log-level fatal \
    --report-format json --report-path "$work/report.json" "$work/repo" >/dev/null 2>&1; then
    echo "::error::Gitleaks failed on repository $number"
    failed=1
  elif ! python3 "$(dirname "$0")/gitleaks_source.py" "$work/report.json" --repo "$repo"; then
    failed=1
  fi
done <<<"$REPOS"
exit "$failed"
