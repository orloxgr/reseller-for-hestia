#!/bin/sh
# Install or upgrade from a temporary checkout; no source clone is retained.
set -eu

if [ "$#" -ne 1 ]; then
    echo 'Usage: bootstrap.sh install|upgrade' >&2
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
        echo 'Usage: bootstrap.sh install|upgrade' >&2
        exit 2
        ;;
esac
if [ "$(id -u)" -ne 0 ]; then
    echo 'Run as root.' >&2
    exit 1
fi

checkout=$(mktemp -d /tmp/reseller-for-hestia.XXXXXXXX)
trap 'rm -rf -- "$checkout"' EXIT
trap 'exit 1' HUP INT TERM
git clone --quiet --depth 1 --branch main \
    https://github.com/orloxgr/reseller-for-hestia.git "$checkout/source"
python3 "$checkout/source/tools/manage.py" install
