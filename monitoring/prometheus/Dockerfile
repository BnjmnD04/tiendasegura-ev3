# La configuración se copia dentro de la imagen (sin bind mounts) para que funcione igual
# desde Jenkins en Windows.
FROM prom/prometheus:v2.55.1
COPY prometheus.yml /etc/prometheus/prometheus.yml
COPY alerts.yml /etc/prometheus/alerts.yml
