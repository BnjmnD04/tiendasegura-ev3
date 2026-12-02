#!/bin/sh
# Se ejecuta dentro de la imagen "tools" (ver Dockerfile).
# Genera en /reports: bandit.json, bandit.html, pip-audit.json, pip-audit.txt y resumen.txt.
# Siempre termina con código 0; el Jenkinsfile decide si bloquear leyendo resumen.txt.
mkdir -p /reports

# SAST: severidad media o superior (-ll)
bandit -r app.py -ll -f json -o /reports/bandit.json
BANDIT=$?
bandit -r app.py -ll -f html -o /reports/bandit.html || true
bandit -r app.py -ll > /reports/bandit.txt 2>&1 || true

# Dependencias con vulnerabilidades conocidas (consulta la base de datos de PyPI/OSV)
pip-audit -r requirements.txt -f json -o /reports/pip-audit.json
PIPAUDIT=$?
pip-audit -r requirements.txt > /reports/pip-audit.txt 2>&1 || true

{
  echo "bandit_exit=$BANDIT"
  echo "pip_audit_exit=$PIPAUDIT"
} > /reports/resumen.txt
cat /reports/resumen.txt
exit 0
