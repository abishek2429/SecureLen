#!/bin/sh
# Run from any directory. Use --rtk only for an approved download.
set -eu
cd "$(dirname "$0")/.."
git rev-parse --show-toplevel
git --version
rg --version | sed -n '1p'
case ${1:-} in
  '') exit 0 ;;
  --rtk) ;;
  *) echo "Usage: $0 [--rtk]" >&2; exit 2 ;;
esac
version=1.4.0
[ "$(uname -sm)" = "Linux x86_64" ] || exit 1
umask 077
base=${XDG_CACHE_HOME:-$HOME/.cache}
if [ -z "${XDG_CACHE_HOME:-}" ] && [ ! -w "$base" ] && [ -w /workspace/scratch ]; then
  base=/workspace/scratch
fi
cache="$base/securelen/rtk-$version"
archive=rtk-oss-x86_64-unknown-linux-musl.tar.gz
digest=73a40ba6c7a1c4d2dc92f59976dfb043203e52d714d20efc906297a254a7a838
mkdir -p "$cache"
cd "$cache"
stage=$(mktemp -d ./stage.XXXXXXXX)
trap 'rm -f "$stage/archive" "$stage/rtk" "$stage/LICENSE"; rmdir "$stage"' EXIT
verify() {
  printf '%s  %s\n' "$digest" "$1" | sha256sum -c -
}
if [ ! -f "$archive" ]; then
  curl -qfsSL --proto '=https' --max-time 120 \
    "https://github.com/rtk-ai/rtk/releases/download/v$version/$archive" -o "$stage/archive"
  verify "$stage/archive"
  mv "$stage/archive" "$archive"
fi
verify "$archive"
tar -xzf "$archive" -C "$stage" rtk LICENSE
for file in rtk LICENSE; do
  if ! cmp -s "$stage/$file" "$file"; then
    mv "$stage/$file" "$file"
  fi
done
./rtk --version
printf 'Explicit binary: %s/rtk\n' "$PWD"
