# =============================================================================
# Eagles & Eaglets Backend Dockerfile
# =============================================================================
# This file tells Docker how to build an image of our Django application.
# Think of a Docker image as a "snapshot" of your app with everything it needs.
# =============================================================================

# -----------------------------------------------------------------------------
# STAGE 1: Base Image
# -----------------------------------------------------------------------------
# We start with an official Python image. "slim" means it's a smaller version
# without extra tools we don't need, making our final image smaller and faster.
FROM python:3.12-slim as base

# Set environment variables
# PYTHONDONTWRITEBYTECODE: Prevents Python from creating .pyc files
# PYTHONUNBUFFERED: Ensures our logs appear in real-time in Docker
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    # Poetry settings (if you switch to poetry later)
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Set the working directory inside the container
# All subsequent commands will run from this directory
WORKDIR /app

# -----------------------------------------------------------------------------
# STAGE 2: Builder Stage
# -----------------------------------------------------------------------------
# This stage installs dependencies. We use a multi-stage build to keep
# the final image small by only copying what we need.
FROM base as builder

# Install system dependencies needed to build Python packages
# These are temporary - we won't include them in the final image
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy only the requirements file first
# This is a Docker optimization - if requirements don't change,
# Docker can reuse this cached layer, making builds faster
COPY requirements.txt .

# Create a virtual environment and install dependencies
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
RUN pip install --upgrade pip && \
    pip install -r requirements.txt

# -----------------------------------------------------------------------------
# STAGE 3: Development Image (optional - for local development)
# -----------------------------------------------------------------------------
FROM base as development

# Install all dependencies including dev tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq-dev \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY . .

# Install development dependencies
RUN pip install debugpy watchdog

EXPOSE 8000

# Run Django development server with auto-reload
CMD ["python", "manage.py", "runserver", "0.0.0.0:8000"]

# -----------------------------------------------------------------------------
# STAGE 4: Production Image
# -----------------------------------------------------------------------------
# This is our final, lean production image
FROM base as production

ENV DJANGO_ENV=production

# Install only runtime dependencies (not build tools)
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

# Create a non-root user for security
# Running as root inside containers is a security risk
RUN groupadd --gid 1000 appgroup && \
    useradd --uid 1000 --gid appgroup --shell /bin/bash --create-home appuser

# Copy the virtual environment from the builder stage
COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

# Copy application code
COPY --chown=appuser:appgroup . .

# Create necessary directories and make start script executable
RUN mkdir -p /app/staticfiles /app/media /app/logs && \
    chown -R appuser:appgroup /app && \
    chmod +x /app/start.sh /app/start-worker.sh

# Switch to non-root user
USER appuser

# Collect static files (CSS, JS, images)
#
# collectstatic imports the production settings, which fail closed on missing
# secrets. The platform's service variables (Railway etc.) exist only at RUNTIME —
# they are NOT visible inside a Dockerfile RUN — so build-only stand-ins are
# supplied inline here. They are scoped to this one command: never an ENV, never
# stored in the image, and never used to sign or encrypt anything.
#
# ENCRYPTION_KEY must be a syntactically VALID Fernet key (the settings guard
# rejects malformed ones), so a throwaway is generated per build rather than
# hardcoding a secret-looking literal. The real key is injected at runtime.
RUN SECRET_KEY=build-only-dummy-key     ENCRYPTION_KEY="$(python -c 'import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())')"     CLOUDINARY_API_KEY=     python manage.py collectstatic --noinput --settings=eaglesneagletsbackend.settings.production

# Expose port 8000
EXPOSE 8000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8000/api/v1/health/ || exit 1

CMD ["/app/start.sh"]
