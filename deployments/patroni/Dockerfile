# syntax=docker/dockerfile:1
FROM postgres:16-alpine@sha256:721873c34ceb9f8d8fc265984940dc982404c105f19ad51be9fdc5970a6080ea

# Build-time only: install Python, venv support, Alpine psutil, and libpq for
# the pure-Python psycopg package. The final service runs as postgres (70:70).
USER root

# NOTE: This first small source-only step pins only the primary Python packages.
# It is not a reproducible full dependency lock; transitive dependency pinning
# and verification are deferred to a later change.
RUN apk add --no-cache \
        python3 \
        py3-pip \
        py3-psutil \
        libpq \
    && python3 -m venv --system-site-packages /opt/patroni-venv \
    && /opt/patroni-venv/bin/pip install --no-cache-dir --disable-pip-version-check \
        "patroni[kubernetes]==4.1.6" \
        "psycopg==3.2.13" \
    && install -d -o 70 -g 70 -m 0700 \
        /etc/patroni \
        /var/lib/postgresql/data \
        /var/lib/postgresql/data/pgdata

COPY --chown=70:70 patroni.yaml /etc/patroni/patroni.yml
RUN chmod 0640 /etc/patroni/patroni.yml

# Replace the postgres image entrypoint so docker-entrypoint.sh cannot start an
# unmanaged initial PostgreSQL instance. Patroni manages PostgreSQL and receives
# the explicit configuration file path.
ENTRYPOINT ["/opt/patroni-venv/bin/patroni", "/etc/patroni/patroni.yml"]

USER 70:70
