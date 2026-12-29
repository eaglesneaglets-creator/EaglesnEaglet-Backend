FROM python:3.12-slim as base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

FROM base as builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

# Copied first so Docker can reuse the installed packages while requirements don't change.
COPY requirements.txt .

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
RUN pip install --upgrade pip && \
    pip install -r requirements.txt

# Development Image (optional - for local development)
FROM base as development

RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq-dev \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY . .

RUN pip install debugpy watchdog

EXPOSE 8000

CMD ["python", "manage.py", "runserver", "0.0.0.0:8000"]

# This is our final, lean production image
FROM base as production

ENV DJANGO_ENV=production

RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq5 \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && apt-get clean

# pg_dump for the nightly backup. It refuses to dump a server newer than itself,
# so take the client from PostgreSQL's own repository rather than Debian's older one.
RUN install -d /usr/share/postgresql-common/pgdg && \
    curl -fsSL -o /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc \
        https://www.postgresql.org/media/keys/ACCC4CF8.asc && \
    . /etc/os-release && \
    echo "deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc] https://apt.postgresql.org/pub/repos/apt ${VERSION_CODENAME}-pgdg main" \
        > /etc/apt/sources.list.d/pgdg.list && \
    apt-get update && apt-get install -y --no-install-recommends postgresql-client-18 && \
    rm -rf /var/lib/apt/lists/*

RUN groupadd --gid 1000 appgroup && \
    useradd --uid 1000 --gid appgroup --shell /bin/bash --create-home appuser

COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY --chown=appuser:appgroup . .

RUN mkdir -p /app/staticfiles /app/media /app/logs && \
    chown -R appuser:appgroup /app && \
    chmod +x /app/start.sh /app/start-worker.sh

USER appuser

# collectstatic imports the production settings, which fail closed on missing
# secrets. The platform's service variables (Railway etc.) exist only at RUNTIME —
# they are NOT visible inside a Dockerfile RUN — so build-only stand-ins are
# supplied inline here. They are scoped to this one command: never an ENV, never
# stored in the image, and never used to sign or encrypt anything.
# ENCRYPTION_KEY must be a syntactically VALID Fernet key (the settings guard
# rejects malformed ones), so a throwaway is generated per build rather than
# hardcoding a secret-looking literal. The real key is injected at runtime.
RUN SECRET_KEY=build-only-dummy-key     ENCRYPTION_KEY="$(python -c 'import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())')"     CLOUDINARY_API_KEY=     python manage.py collectstatic --noinput --settings=eaglesneagletsbackend.settings.production

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8000/api/v1/health/ || exit 1

CMD ["/app/start.sh"]
