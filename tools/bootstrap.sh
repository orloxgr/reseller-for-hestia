#!/bin/sh
# Install or upgrade from a temporary checkout; no source clone is retained.
set -eu

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    echo 'Usage: bootstrap.sh install|upgrade [vX.Y.Z]' >&2
    exit 2
fi
case "$1" in
    install) ;;
    upgrade)
        if [ ! -L /opt/reseller-for-hestia ]; then
            echo 'Reseller for Hestia is not installed.' >&2
            exit 1
        fi
        ;;
    *)
        echo 'Usage: bootstrap.sh install|upgrade [vX.Y.Z]' >&2
        exit 2
        ;;
esac
ref=${2:-main}
if [ "$ref" != main ] && ! printf '%s\n' "$ref" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$'; then
    echo 'Use a release tag in vX.Y.Z form.' >&2
    exit 2
fi
if [ "$(id -u)" -ne 0 ]; then
    echo 'Run as root.' >&2
    exit 1
fi

checkout=$(mktemp -d /tmp/reseller-for-hestia.XXXXXXXX)
trap 'rm -rf -- "$checkout"' EXIT
trap 'exit 1' HUP INT TERM
if [ "$ref" = main ]; then
    source_ref=refs/heads/main
else
    source_ref=refs/tags/$ref
fi
git init --quiet "$checkout/source"
git -C "$checkout/source" remote add origin https://github.com/orloxgr/reseller-for-hestia.git
git -C "$checkout/source" fetch --quiet --depth 1 origin "$source_ref"
commit=$(git -C "$checkout/source" rev-parse 'FETCH_HEAD^{commit}')
git -C "$checkout/source" -c advice.detachedHead=false checkout --quiet --detach "$commit"
python3 "$checkout/source/tools/manage.py" install
