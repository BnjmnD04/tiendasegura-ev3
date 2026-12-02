# Checklist de pantallazos y orden de ejecución (formato Eva3)

Cada punto corresponde a una sección del documento `Desarrollo_EV3.docx`. Toma los pantallazos **antes de reiniciar** la app (la base de datos se reinicia en cada arranque).

## Orden recomendado

1. **Preparación (una vez):** Jenkins desbloqueado con plugins (Docker, Docker Pipeline, HTML Publisher). Crear el repositorio en GitHub y subir la carpeta `tiendasegura`.
2. **Ejecución 1 – "antes":** `APP_FILE=app_vulnerable.py`, `ZAP_SCAN=full`, `BLOQUEAR_TESTS` desmarcado, `LIMPIAR_AL_FINAL` desmarcado. Luego `python scripts/simular_trafico.py` y pantallazos de Grafana/Prometheus (incidentes).
3. **Ejecución 2 – "después":** `APP_FILE=app.py`, `ZAP_SCAN=full`. Repetir `simular_trafico.py` y comparar el dashboard.
4. **Dependabot:** activar en GitHub, revisar/fusionar los PR, volver a ejecutar con `BLOQUEAR_ESCANEOS` marcado.
5. **Documentación:** completar los `[COMPLETAR]` de `INFORME_SEGURIDAD.md` y pegar todo en el formato Eva3.

## Pantallazos por sección

| Sección Eva3 | Qué capturar | Cuándo |
|---|---|---|
| Pipeline Jenkins (build, test, deploy) | Configuración del job (Pipeline from SCM), **Stage View** con todas las etapas, *Console Output* final. Adjuntar `Jenkinsfile` | Ejecución 2 |
| Revisiones de seguridad continuas | Log de la etapa *Tests de seguridad* (42 passed), `reports/bandit.html`, `reports/pip-audit.txt`, tabla "Revisiones por etapa" del informe | Ejecuciones 1 y 2 |
| Corrección de vulnerabilidades | Comparación `app_vulnerable.py` vs `app.py` (VS Code → *Select for Compare*) por cada grupo de cambios. Adjuntar `app.py` | Cualquier momento |
| Documentación de revisiones | Tabla de vulnerabilidades y antes/después del informe | Al final |
| ZAP integrado en Jenkins | Etapa *OWASP ZAP* en Stage View, fragmento del `Jenkinsfile`, enlace "Reporte OWASP ZAP" | Ejecución 2 |
| ZAP: resultados y acciones | Resumen de alertas del reporte HTML de la ejecución 1 (antes) y 2 (después). Adjuntar el HTML (bájalo de *Artifacts*: `reports/zap-report.html`) | Ejecuciones 1 y 2 |
| Grafana configurado | Data source Prometheus en estado OK, dashboard "TiendaSegura – Monitorización y seguridad" | Después de *Deploy* |
| Monitorización en tiempo real | Dashboard durante `simular_trafico.py` (picos de logins fallidos, 4xx/5xx, entradas bloqueadas), Prometheus `/alerts` con alertas en *firing* | Ejecuciones 1 y 2 |
| Documentación de monitorización e incidentes | Tabla de incidentes (sección 7 del informe) con hora y acción | Al final |
| Dependabot | `.github/dependabot.yml` en GitHub, pestaña *Security → Dependabot*, lista de PR abiertos | Después del push |
| Actualización de dependencias + verificación | PR fusionados, `requirements.txt` nuevo, pipeline en verde con `BLOQUEAR_ESCANEOS` y `pip-audit` sin hallazgos | Ejecución 3 |
| Documentación de dependencias | Tabla antes/después de la sección 6 | Al final |
| Documentación y trazabilidad SDLC | `git log --oneline`, historial de builds, `reports/trazabilidad.txt`, matriz de trazabilidad, README | Al final |

## Entregables obligatorios (sección 3 del formato)

- [ ] `app.py` corregido
- [ ] `Jenkinsfile`
- [ ] Reporte de OWASP ZAP en HTML (`zap-report.html`)
- [ ] Documento Eva3 con los pantallazos

## URLs útiles

| Servicio | URL |
|---|---|
| Aplicación | http://localhost:5000 (salud: `/health`, métricas: `/metrics`) |
| Jenkins | http://localhost:8080 |
| Prometheus | http://localhost:9090 (alertas: `/alerts`, targets: `/targets`) |
| Grafana | http://localhost:3000 (usuario y clave: `GRAFANA_USER` / `GRAFANA_PASS` del `.env`) |

Usuarios de la app: `jperez` y `mgonzalez` con las claves `JPEREZ_PASS` y `MGONZALEZ_PASS` del `.env` (la versión original usa `123456` y `password`).
