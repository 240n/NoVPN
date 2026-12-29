#!/bin/sh
# A private HOME alone does not isolate a service that uses /run/novpn and UID.
# Run from the repository, e.g. sh tests/offline_desktop.sh tests/joy_ui.py
# or sh tests/offline_desktop.sh -m unittest discover -s tests
set -eu
exec /usr/bin/bwrap --unshare-all --die-with-parent --ro-bind / / \
    --dev /dev --proc /proc --tmpfs /run --tmpfs /tmp --tmpfs /usr/local \
    --dir /tmp/home --dir /tmp/runtime --chmod 0700 /tmp/runtime \
    --setenv TMPDIR /tmp --setenv HOME /tmp/home \
    --setenv XDG_RUNTIME_DIR /tmp/runtime --setenv DBUS_SESSION_BUS_ADDRESS unix:path=/no-bus \
    --unsetenv XDG_DATA_HOME --unsetenv XDG_CONFIG_HOME --unsetenv XDG_STATE_HOME \
    --unsetenv XDG_CACHE_HOME --unsetenv DISPLAY --unsetenv WAYLAND_DISPLAY \
    --setenv QT_QPA_PLATFORM offscreen --setenv QT_QUICK_BACKEND software \
    -- /usr/bin/python3 -B "$@"
