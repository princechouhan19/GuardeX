# GuardeX ML Server Dockerfile
# Multi-stage build for production and development

# Stage 1: Build stage
FROM python:3.9-slim AS builder

WORKDIR /app

# Install build dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements first for better caching
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir --user -r requirements.txt

# Copy source files
COPY . .

# Stage 2: Production stage
FROM python:3.9-slim

WORKDIR /app

# Create non-root user for security
RUN groupadd -r mluser && useradd -r -g mluser mluser

# Copy from builder
COPY --from=builder /root/.local /root/.local
COPY --from=builder /app .

# Make sure scripts in .local are usable
ENV PATH=/root/.local/bin:$PATH

# Change ownership
RUN chown -R mluser:mluser /app

# Switch to non-root user
USER mluser

# Expose port
EXPOSE 5001

# Health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD python -c "import requests; requests.get('http://localhost:5001/health').raise_for_status()" || exit 1

# Start the application
CMD ["python", "ml_server.py"]
