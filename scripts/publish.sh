#!/usr/bin/env bash
set -euo pipefail

# The caller reads the remote branch before the build and passes its exact SHA.
# A non-fast-forward push fails rather than overwriting a concurrent publication.
dist=$(cd "${1:?usage: publish.sh DIST [PREVIOUS_SHA]}" && pwd)
previous=${2:-}
git_dir=$(git rev-parse --absolute-git-dir)
ref=refs/heads/rules

if [[ -n "$previous" ]]; then
  [[ "$previous" =~ ^[a-f0-9]{40}$ ]]
  old=$(git show "$previous:manifest.json" | python3 -c 'import json, sys; print(json.load(sys.stdin)["revision"])')
  new=$(python3 -c 'import json, sys; print(json.load(sys.stdin)["revision"])' < "$dist/manifest.json")
  if [[ "$old" == "$new" ]]; then
    echo "Rule content unchanged; keeping $previous"
    exit 0
  fi
fi

# Compose a clean artifact tree without switching branches or staging source files.
scratch=$(mktemp -d)
export GIT_INDEX_FILE="$scratch/index"
git -C "$dist" --git-dir="$git_dir" --work-tree="$dist" -c core.autocrlf=false add --all -- .
tree=$(git write-tree)
parents=()
if [[ -n "$previous" ]]; then
  parents=(-p "$previous")
fi
source=$(git rev-parse HEAD)
commit=$(git -c user.name='github-actions[bot]' -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
  commit-tree "$tree" "${parents[@]}" -m "Publish Mihomo rules from ${source:0:12}")
git push origin "$commit:$ref"
