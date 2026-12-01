#!/bin/sh
# Runs the official glibc build of the claude binary inside the Alpine (musl)
# PentAGI backend image, through the glibc loader bundled under /opt/claude-glibc.
exec /opt/claude-glibc/lib/ld-linux-x86-64.so.2 --library-path /opt/claude-glibc/lib /opt/claude-glibc/claude "$@"
