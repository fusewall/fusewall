FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /bin/

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_LINK_MODE=copy \
    PATH="/app/.venv/bin:$PATH" \
    PORT=4040

WORKDIR /app

# Copy package metadata and source
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src

# Install runtime dependencies only (no dev tools)
RUN uv sync --frozen --no-dev

# Run as non-root user for security
RUN useradd --create-home --shell /usr/sbin/nologin fusewall && \
    chown -R fusewall:fusewall /app
USER fusewall

EXPOSE 4040

ENTRYPOINT ["fusewall"]
