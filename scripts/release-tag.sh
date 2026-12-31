#!/usr/bin/env bash
set -euo pipefail
channel=${1:?expected release channel}
target=${2:?expected exact commit}
[[ "$target" =~ ^[a-f0-9]{40}$ ]]
test "$(git rev-parse HEAD)" = "$target"
test "$(git rev-parse --is-shallow-repository)" = false
version=$(sed -n 's/^project(fibrewall VERSION \([0-9.]*\) .*/\1/p' CMakeLists.txt)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
grep -Fxq "#define SBX_VERSION \"$version\"" include/sbx.h
case "$channel" in
  stable) printf 'v%s\n' "$version"; exit 0 ;;
  testing|unstable) ;;
  *) echo "Not a release channel: $channel" >&2; exit 1 ;;
esac
anchor="v$version"
# Preserve exact native version when its stable tag exists; never move a tag.
# For a new version, count additions above the highest preceding reachable
# stable release tag rather than counting unrelated history or CI runs.
if git rev-parse --verify -q "refs/tags/$anchor^{commit}" >/dev/null; then
  git merge-base --is-ancestor "refs/tags/$anchor^{commit}" "$target"
else
  anchor=""
  while IFS= read -r tag; do
    if [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      anchor="$tag"
      break
    fi
  done < <(git tag --merged "$target" --sort=-version:refname)
  test -n "$anchor"
fi
revision=$(git rev-list --count "refs/tags/$anchor^{commit}..$target")
[[ "$revision" =~ ^[1-9][0-9]*$ ]]
printf 'v%s-%s.%s\n' "$version" "$channel" "$revision"
