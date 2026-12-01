# Derived PentAGI backend image: the patched backend (pentagi-claude-base:local,
# built from the repo's own Dockerfile) plus the official claude binary.
# The claude binary is a glibc build. The backend base is Alpine (musl), where
# gcompat cannot relocate it (mallopt / __pthread_key_create missing), so the
# glibc loader and libs are taken from debian:bookworm-slim and run the binary.
FROM debian:bookworm-slim AS glibc

FROM pentagi-claude-base:local

USER root

COPY --from=glibc /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 /opt/claude-glibc/lib/
COPY --from=glibc /lib/x86_64-linux-gnu/libc.so.6 \
     /lib/x86_64-linux-gnu/libm.so.6 \
     /lib/x86_64-linux-gnu/libpthread.so.0 \
     /lib/x86_64-linux-gnu/libdl.so.2 \
     /lib/x86_64-linux-gnu/librt.so.1 \
     /opt/claude-glibc/lib/

COPY --from=claudebin 2.1.333 /opt/claude-glibc/claude
COPY claude-wrapper.sh /usr/local/bin/claude

RUN chmod 0755 /usr/local/bin/claude /opt/claude-glibc/claude && \
    mkdir -p /opt/pentagi/claude-config

ENV CLAUDE_CODE_BINARY=/usr/local/bin/claude \
    CLAUDE_CONFIG_DIR=/opt/pentagi/claude-config \
    DISABLE_AUTOUPDATER=1

USER pentagi
