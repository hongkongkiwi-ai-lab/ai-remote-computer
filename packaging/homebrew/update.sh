#!/usr/bin/env bash
# Updates arc.rb for a published release of ai-remote-computer.
#
# arc.rb is published to the tap repository hongkongkiwi-ai-lab/homebrew-tap as
# Formula/arc.rb (`brew tap hongkongkiwi-ai-lab/tap`, then `brew install arc`). The
# copy in this repository carries SHA256_<TARGET> placeholders until the Release
# workflow has published a tag; then run
#
#     packaging/homebrew/update.sh 0.1.0
#
# and commit the same file to the tap.
#
# Downloads SHA256SUMS from the release, checks that it lists the four tarballs the
# formula uses, downloads them and compares them with shasum, then rewrites the
# version, the four URLs and the four sha256 lines in arc.rb. Any mismatch fails and
# leaves arc.rb unchanged.
set -euo pipefail

repository="hongkongkiwi-ai-lab/ai-remote-computer"
targets=(x86_64-apple-darwin aarch64-apple-darwin x86_64-unknown-linux-musl aarch64-unknown-linux-musl)

fail() {
  echo "update.sh: $*" >&2
  exit 1
}

version="${1:-}"
[[ $# -eq 1 && "$version" =~ ^[0-9][0-9A-Za-z.-]*$ ]] || fail "usage: update.sh <version>, for example update.sh 0.1.0"

formula="$(cd "$(dirname "$0")" && pwd)/arc.rb"
[[ -f "$formula" ]] || fail "$formula not found"

base="https://github.com/$repository/releases/download/v$version"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

sums="$work/SHA256SUMS"
curl -fsSL "$base/SHA256SUMS" -o "$sums" || fail "cannot download SHA256SUMS for v$version; is the release published?"

# Every line must be "<64 hex digits>  arc-<asset>", and each tarball must be listed once.
if grep -Evq '^[0-9a-f]{64}  arc-[0-9A-Za-z._+-]+$' "$sums"; then
  cat "$sums" >&2
  fail "unexpected line in SHA256SUMS"
fi

names=()
hashes=()
for target in "${targets[@]}"; do
  name="arc-$version-$target.tar.gz"
  count="$(grep -c "  ${name//./\\.}\$" "$sums" || true)"
  [[ "$count" == 1 ]] || fail "SHA256SUMS lists $name $count times, expected 1"
  hash="$(grep "  ${name//./\\.}\$" "$sums" | cut -d' ' -f1)"
  curl -fsSL "$base/$name" -o "$work/$name" || fail "cannot download $name"
  actual="$(shasum -a 256 "$work/$name" | cut -d' ' -f1)"
  [[ "$actual" == "$hash" ]] || fail "$name: SHA256SUMS says $hash, the download hashes to $actual"
  names+=("$name")
  hashes+=("$hash")
done

# In arc.rb every url line is followed by its sha256 line: the substitution rewrites the
# URL, then the block after it moves to the next line and rewrites that sha256.
sed_script="$work/update.sed"
{
  printf '%s\n' "s|^([[:space:]]*)version \"[^\"]*\"|\\1version \"$version\"|"
  for index in "${!targets[@]}"; do
    target="${targets[index]}"
    printf '%s\n' "s|/download/v[^/]*/arc-[^\"]*-${target}\\.tar\\.gz|/download/v$version/arc-$version-$target.tar.gz|"
    printf '%s\n' "/arc-[^\"]*-${target}\\.tar\\.gz/{"
    printf '%s\n' 'n'
    printf '%s\n' "s|sha256 \"[^\"]*\"|sha256 \"${hashes[index]}\"|"
    printf '%s\n' '}'
  done
} > "$sed_script"
sed -E -f "$sed_script" "$formula" > "$work/arc.rb"

updated="$work/arc.rb"
for index in "${!targets[@]}"; do
  target="${targets[index]}"
  path="releases/download/v$version/arc-$version-$target.tar.gz"
  pair="$(grep -A1 -F "$path" "$updated" || true)"
  grep -q -F "sha256 \"${hashes[index]}\"" <<< "$pair" || fail "$path or its sha256 line was not rewritten"
done
count="$(grep -c -E '^[[:space:]]*version "' "$updated" || true)"
[[ "$count" == 1 ]] || fail "arc.rb needs exactly one version line, found $count"
if grep -q 'SHA256_' "$updated"; then
  fail "arc.rb still contains a SHA256_ placeholder"
fi

mv "$updated" "$formula"
echo "arc.rb: version $version"
for index in "${!targets[@]}"; do
  printf '%s  %s\n' "${hashes[index]}" "${names[index]}"
done
