# La configuración se copia dentro de la imagen (sin bind mounts) para que funcione igual
# desde Jenkins en Windows.
FROM prom/prometheus:v3.16.0
COPY prometheus.yml /etc/prometheus/prometheus.yml
COPY alerts.yml /etc/prometheus/alerts.yml
