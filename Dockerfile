# TiendaSegura - imagen multi-etapa
#   docker build -t tiendasegura .                        -> imagen de ejecución (etapa final)
#   docker build --target test  -t tiendasegura-test .    -> ejecuta pytest (tests de seguridad)
#   docker build --target tools -t tiendasegura-tools .   -> bandit (SAST) + pip-audit (dependencias)
# El archivo de la aplicación se elige con --build-arg APP_FILE=app.py | app_vulnerable.py

# ===========================================================================
# base: dependencias de la aplicación
# ===========================================================================
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
RUN apt-get update \
    && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

# ===========================================================================
# test: pytest sobre el archivo elegido
# ===========================================================================
FROM base AS test
ARG APP_FILE=app.py
COPY requirements-dev.txt .
RUN pip install -r requirements-dev.txt
COPY ${APP_FILE} ./app.py
COPY tests ./tests
CMD ["python", "-m", "pytest", "-q", "tests"]

# ===========================================================================
# tools: análisis estático y de dependencias
# ===========================================================================
# Va en una etapa aparte para no mezclar sus dependencias con las de la app.
FROM python:3.12-slim AS tools
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN pip install bandit pip-audit
WORKDIR /scan
ARG APP_FILE=app.py
COPY ${APP_FILE} ./app.py
COPY requirements.txt .
COPY ci/security_scan.sh .
RUN sed -i 's/\r$//' security_scan.sh
CMD ["sh", "security_scan.sh"]

# ===========================================================================
# runtime: imagen final (usuario sin privilegios)
# ===========================================================================
FROM base AS runtime
ARG APP_FILE=app.py
COPY ${APP_FILE} ./app.py
RUN useradd --system --uid 10001 --no-create-home app \
    && mkdir -p /app/data \
    && chown -R app:app /app/data
USER app
ENV HOST=0.0.0.0 PORT=5000
EXPOSE 5000
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health', timeout=2)"
CMD ["python", "app.py"]
