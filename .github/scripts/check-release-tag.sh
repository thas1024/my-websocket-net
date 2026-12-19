#!/usr/bin/env bash
# Run after artifact verification, immediately before creating a release.
set -euo pipefail
name=${1:?missing tag}
ref="refs/tags/$name"
git check-ref-format "$ref"
# The release action strips a refs/tags/ prefix from its input.
if [[ "$name" == refs/tags/* ]]; then
  echo "Use the short tag name" >&2
  exit 1
fi

built=$(git rev-parse --verify 'HEAD^{commit}')
if [[ "$built" != "$(git rev-parse --verify "${GITHUB_SHA}^{commit}")" ]]; then
  echo "Checkout differs from the build commit" >&2
  exit 1
fi

# Checkout may be shallow. Ask the remote and peel annotated tags. Only
# ls-remote status 2 means a new manual tag, never an access or fetch error.
if git ls-remote --exit-code --refs --tags origin "$ref" >/dev/null; then
  git fetch --quiet --no-tags --depth=1 origin "$ref"
  tagged=$(git rev-parse --verify 'FETCH_HEAD^{commit}')
  if [[ "$tagged" != "$built" ]]; then
    echo "Tag $name points to $tagged, expected $built" >&2
    exit 1
  fi
else
  status=$?
  if [[ "$status" != 2 || "$GITHUB_EVENT_NAME" != workflow_dispatch ]]; then
    echo "Could not verify tag $name" >&2
    exit 1
  fi
fi
printf 'commit=%s\n' "$built" >> "$GITHUB_OUTPUT"
