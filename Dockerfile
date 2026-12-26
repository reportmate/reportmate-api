# FastAPI Container for ReportMate
# Optimized for Azure Container Apps deployment
FROM python:3.11-slim

# Set working directory
WORKDIR /app

# Install system dependencies (curl needed for health check)
RUN apt-get update && apt-get install -y \
    gcc \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Amazon RDS certificates chain to authorities the system trust store does not
# carry, so db_tls.py trusts Amazon's published global bundle as well. The build
# fails if the download changes: check the new bundle, then update the checksum.
RUN mkdir -p /usr/local/share/aws-rds \
    && curl -fsSL -o /usr/local/share/aws-rds/global-bundle.pem \
        https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem \
    && echo "90a6f1a7978a1b1b096dca6c57511ca48d3b8cf052f8e704baf358f34ea2f21b  /usr/local/share/aws-rds/global-bundle.pem" | sha256sum -c -

# Copy requirements and install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Copy application code, shared dependencies, routers, and SQL queries
COPY main.py .
COPY dependencies.py .
COPY db_tls.py .
COPY migrations.py .
COPY alembic.ini .
COPY alembic/ ./alembic/
COPY oidc_auth.py .
COPY authz.py .
COPY etag.py .
COPY event_stream.py .
COPY metrics.py .
COPY pagination.py .
COPY rate_limit.py .
COPY log_tails.py .
COPY install_status.py .
COPY certificate_class.py .
COPY response_schemas.py .
COPY dashboard_insights.py .
COPY device_identity.py .
COPY routers/ ./routers/
COPY sql/ ./sql/

# Create non-root user for security
RUN useradd -m -u 1000 apiuser && chown -R apiuser:apiuser /app
USER apiuser

# Expose the port that FastAPI runs on
EXPOSE 8000

# Health check
HEALTHCHECK --interval=30s --timeout=30s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8000/api/v1/health || exit 1

# Run the FastAPI application
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]