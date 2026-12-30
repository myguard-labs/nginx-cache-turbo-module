#!/usr/bin/env bash
# sync-sha: 3e18667bbc3bd98f92f7f663a373ab181bd8d139c0b959503acffebd37a9c7cf
# compute-versions.sh -- find the newest nginx mainline, nginx stable and Angie, and
# rewrite .github/versions.env with their versions and digests.
#
# Each archive must carry a good signature of the vendor's key (fetch-verify.sh). The
# legacy and oldstable pins stay as they are. On any failure the file is not changed.
#
# Run it by hand to preview a bump, and read the result with `git diff`.
# Needs: curl, jq, gpg. Env: GITHUB_TOKEN, against the rate limit of api.github.com.
set -euo pipefail

VERSIONS_FILE=".github/versions.env"
FV=".github/scripts/fetch-verify.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# shellcheck source=ci/tools/versions-env.sh
. ci/tools/versions-env.sh
load_versions_env "$VERSIONS_FILE"

get() {
    local -a opts=(--disable --proto '=https' --proto-redir '=https' -fsSL --retry 3
        --retry-delay 2 --retry-all-errors --connect-timeout 30 --max-time 300)
    case "$1" in
        https://api.github.com/*)
            if [ -n "${GITHUB_TOKEN:-}" ]; then
                # From stdin: other processes can read a command line.
                curl "${opts[@]}" -H @- "$1" <<<"Authorization: Bearer $GITHUB_TOKEN"
                return
            fi
            ;;
    esac
    curl "${opts[@]}" "$1"
}

# digest URL VENDOR: check the signature and print the sha256.
digest() {
    local result sha
    # Captured, not a pipe: the exit status is the verdict on the signature.
    result="$(bash "$FV" "$1" - "$tmp/$(basename "$1")" "$2")" || return 1
    read -r sha _ <<<"$result"
    [[ "$sha" =~ ^[0-9a-f]{64}$ ]] || { echo "::error::no sha256 for $1: ${sha:-empty}" >&2; return 1; }
    printf '%s' "$sha"
}

# newest odd|even: nginx numbers mainline with an odd minor, stable with an even one.
page="$(get https://nginx.org/en/download.html)"
newest() {
    grep -oE 'nginx-1\.[0-9]+\.[0-9]+' <<<"$page" |
        awk -F. -v odd="$1" '$2 % 2 == odd' | sort -uV | tail -n 1 | sed 's/nginx-//'
}
mainline="$(newest 1)"
stable="$(newest 0)"
tag="$(get https://api.github.com/repos/webserver-llc/angie/releases/latest | jq -r .tag_name)"
angie="${tag#Angie-}"
for version in "$mainline" "$stable" "$angie"; do
    [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "::error::bad upstream version: $version" >&2; exit 1; }
done

mainline_sha="$(digest "https://nginx.org/download/nginx-$mainline.tar.gz" nginx)"
stable_sha="$(digest "https://nginx.org/download/nginx-$stable.tar.gz" nginx)"
# Not the archive on GitHub: ci-build.sh loads this one, and the bytes differ.
angie_sha="$(digest "https://download.angie.software/files/angie-$angie.tar.gz" angie)"

printf '%s\n' \
    '# Central upstream pins. Keep version and digest together; CI sources this file' \
    '# and refuses any archive whose digest is not listed here.' \
    "NGINX_MAINLINE=$mainline" "NGINX_MAINLINE_SHA256=$mainline_sha" \
    "NGINX_STABLE=$stable" "NGINX_STABLE_SHA256=$stable_sha" \
    "NGINX_VERSION=$mainline" "NGINX_VERSION_SHA256=$mainline_sha" \
    "LEGACY_NGINX_VERSION=$LEGACY_NGINX_VERSION" \
    "LEGACY_NGINX_VERSION_SHA256=$LEGACY_NGINX_VERSION_SHA256" \
    "OLDSTABLE_NGINX_VERSION=$OLDSTABLE_NGINX_VERSION" \
    "OLDSTABLE_NGINX_VERSION_SHA256=$OLDSTABLE_NGINX_VERSION_SHA256" \
    "ANGIE_VERSION=$angie" "ANGIE_SHA256=$angie_sha" >"$tmp/versions.env"
cp "$tmp/versions.env" "$VERSIONS_FILE"

echo "----- resolved -----"
echo "nginx mainline: $mainline"
echo "nginx stable:   $stable"
echo "angie:          $angie"
