# --- Estágio 1: builder ---
FROM python:3.11-slim AS builder
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# --- Estágio 2: final ---
FROM python:3.11-slim
WORKDIR /app
# curl: healthcheck do Coolify.
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && apt-get clean && rm -rf /var/lib/apt/lists/*
COPY --from=builder /usr/local/lib/python3.11/site-packages /usr/local/lib/python3.11/site-packages
COPY --from=builder /usr/local/bin /usr/local/bin
COPY src/ src/
RUN groupadd --system appuser && useradd --system --no-create-home -g appuser appuser \
    && chown -R appuser:appuser /app
USER appuser
ENV AMBIENTE=producao
ENV PYTHONPATH=/app/src
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -f http://localhost:8080/health || exit 1
# UM processo: o rate limit é em memória, por processo. Não acrescente --workers.
# --no-access-log: o token de assinatura está no caminho (/v1/assinaturas/{token}) e não pode ir para o log.
CMD ["uvicorn", "--factory", "rubrica_service.main:create_app", "--host", "0.0.0.0", "--port", "8080", \
     "--no-access-log", "--limit-concurrency", "32", "--timeout-keep-alive", "5"]
