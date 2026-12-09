# Derived PentAGI backend image: the patched backend (pentagi-claude-base:local,
# built from the repo's own Dockerfile) plus the console shim and the three
# console CLIs. CLAUDE_CODE_BINARY points at the shim, which runs whichever
# console the MCP selects (claude, commandcode, opencode) with that console's
# own login.
#
# Both claude and opencode are glibc binaries. The backend base is Alpine (musl),
# where gcompat cannot relocate them (mallopt / __pthread_key_create missing), so
# the glibc loader and libs are taken from debian:bookworm-slim and run the
# binaries. commandcode is a Node package and runs on Alpine's Node.
FROM debian:bookworm-slim AS glibc

FROM pentagi-claude-base:local

USER root

COPY --from=glibc /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 /opt/claude-glibc/lib/
COPY --from=glibc /lib/x86_64-linux-gnu/libc.so.6 \
     /lib/x86_64-linux-gnu/libm.so.6 \
     /lib/x86_64-linux-gnu/libpthread.so.0 \
     /lib/x86_64-linux-gnu/libdl.so.2 \
     /lib/x86_64-linux-gnu/librt.so.1 \
     /lib/x86_64-linux-gnu/libgcc_s.so.1 \
     /lib/x86_64-linux-gnu/libstdc++.so.6 \
     /lib/x86_64-linux-gnu/libresolv.so.2 \
     /opt/claude-glibc/lib/

COPY --from=claudebin 2.1.333 /opt/claude-glibc/claude
COPY --from=consolebin opencode /opt/pentagi/console/opencode

RUN apk add --no-cache nodejs npm ca-certificates \
 && npm install --global --no-fund --no-audit command-code \
 && npm cache clean --force

COPY claude-wrapper.sh /usr/local/bin/claude
COPY opencode-wrapper.sh /usr/local/bin/opencode
COPY console-cli.mjs /opt/pentagi/bin/console-cli.mjs
COPY console-wrapper.sh /opt/pentagi/bin/claude
COPY opencode.json /opt/pentagi/console/config/opencode/opencode.json

RUN chmod 0755 /usr/local/bin/claude /usr/local/bin/opencode /opt/pentagi/bin/claude \
      /opt/pentagi/console/opencode /opt/claude-glibc/claude \
 && mkdir -p /opt/pentagi/claude-config /opt/pentagi/console/data /opt/pentagi/console/config/opencode \
 && chown -R pentagi:pentagi /opt/pentagi/console /opt/pentagi/claude-config /opt/pentagi/bin

ENV CLAUDE_CODE_BINARY=/opt/pentagi/bin/claude \
    CONSOLE_CLAUDE_BIN=/usr/local/bin/claude \
    CLAUDE_CONFIG_DIR=/opt/pentagi/claude-config \
    XDG_CONFIG_HOME=/opt/pentagi/console/config \
    XDG_DATA_HOME=/opt/pentagi/console/data \
    CONSOLE_BACKEND=auto \
    DISABLE_AUTOUPDATER=1

USER pentagi
