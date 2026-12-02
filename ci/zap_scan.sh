#!/bin/sh
# Se ejecuta dentro del contenedor de OWASP ZAP (ghcr.io/zaproxy/zaproxy:stable).
# Uso: zap_scan.sh <url_objetivo> <baseline|full>
# Deja zap-report.html, zap-report.json y zap_exit.txt en /zap/wrk. Siempre termina con 0;
# el Jenkinsfile lee zap_exit.txt (0 = sin fallos, 1 = fallos, 2 = advertencias).
TARGET="$1"
TIPO="${2:-baseline}"
mkdir -p /zap/wrk
cd /zap || exit 1

if [ "$TIPO" = "full" ]; then
  # Spider + escaneo activo (SQLi, XSS, inyección de comandos...). Máx. 3 min de spider y 20 de ataque.
  zap-full-scan.py -t "$TARGET" -r zap-report.html -J zap-report.json -m 3 -T 20 -I
else
  # Escaneo pasivo (cabeceras, cookies, divulgación de información...).
  zap-baseline.py -t "$TARGET" -r zap-report.html -J zap-report.json -m 2 -I
fi
echo $? > /zap/wrk/zap_exit.txt
exit 0
