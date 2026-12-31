#!/usr/bin/env bash
set -euo pipefail
script=$(realpath "$(dirname "$0")/release-tag.sh")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git -C "$tmp" init -q
git -C "$tmp" config user.name Fixture
git -C "$tmp" config user.email fixture@example.invalid
cd "$tmp"
mkdir include
printf 'project(fibrewall VERSION 0.6.1 LANGUAGES C)\n' > CMakeLists.txt
printf '#define SBX_VERSION "0.6.1"\n' > include/sbx.h
git add .; git commit -qm stable; git tag v0.6.1
git commit --allow-empty -qm first
git commit --allow-empty -qm second
sha=$(git rev-parse HEAD)
test "$(bash "$script" unstable "$sha")" = v0.6.1-unstable.2
test "$(bash "$script" testing "$sha")" = v0.6.1-testing.2
test "$(bash "$script" stable "$sha")" = v0.6.1
if bash "$script" develop "$sha"; then exit 1; fi
if bash "$script" testing "$(git rev-parse HEAD^)"; then exit 1; fi
printf 'project(fibrewall VERSION 0.7.0 LANGUAGES C)\n' > CMakeLists.txt
printf '#define SBX_VERSION "0.7.0"\n' > include/sbx.h
git add .; git commit -qm next
sha=$(git rev-parse HEAD)
test "$(bash "$script" unstable "$sha")" = v0.7.0-unstable.3
echo 'Release tag fixtures passed'
