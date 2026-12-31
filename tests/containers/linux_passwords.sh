#!/bin/sh
# Install Python in a throwaway container, then run linux_passwords.py. See that file.
set -e
if command -v apt-get >/dev/null; then
    apt-get -qq update
    apt-get -qq install -y python3 >/dev/null
else
    dnf -q install -y python3
fi
exec python3 -u "$(dirname "$0")/linux_passwords.py"
