# TiendaSegura – proyecto de la Evaluación Parcial 3 (OCY1102)

Contenido: `app_vulnerable.py` (original, solo para análisis), `app.py` (corregida), `tests/` (pytest), `Dockerfile` y `docker-compose.yml`, `Jenkinsfile`, `monitoring/` (Prometheus + Grafana), `.github/dependabot.yml`, `ci/` (scripts del pipeline), `scripts/` y `docs/`.

> Ejecuta esto solo en tu equipo. La versión `app_vulnerable.py` tiene fallas graves a propósito (ejecución de comandos, deserialización…): nunca la expongas a la red. El `docker-compose.yml` publica los puertos solo en `127.0.0.1`.

## 1. Probar la app corregida en tu equipo (sin Docker)

PowerShell, dentro de la carpeta del proyecto:

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:SECRET_KEY="una-clave-larga-y-aleatoria"
$env:ADMIN_PASS="tu-clave-admin"; $env:JPEREZ_PASS="tu-clave-jperez"; $env:MGONZALEZ_PASS="tu-clave-mgonzalez"
python app.py
```

Abre http://localhost:5000 (`/health` debe responder `{"status": "ok"}` y `/metrics` mostrar métricas). Inicia siempre con `python app.py`, no con `flask run`. Si no defines las contraseñas, la app genera claves aleatorias que no se muestran (no podrás entrar).

Tests de seguridad:

```powershell
pip install pytest
python -m pytest -q tests
```

## 2. Levantar todo con Docker (app + Prometheus + Grafana)

```powershell
copy .env.example .env      # y cambia las claves
docker compose up -d --build
```

Para desplegar la versión original (solo para el "antes"): en `.env` pon `APP_FILE=app_vulnerable.py` y repite `docker compose up -d --build`.

## 3. Subir a GitHub y crear el job de Jenkins

```powershell
git init
git add .
git commit -m "TiendaSegura: version inicial"
git branch -M main
git remote add origin https://github.com/<tu-usuario>/<tu-repo>.git
git push -u origin main
```

En Jenkins: **Nuevo Item → Pipeline → Pipeline script from SCM → Git** (URL del repositorio, rama `*/main`, Script Path `Jenkinsfile`). Si el repositorio es privado, agrega credenciales de GitHub (token) en Jenkins. Luego **Build with Parameters**.

Problemas frecuentes:
- *"dubious ownership"* al clonar desde una carpeta local: usa la URL de GitHub, o ejecuta `git config --global --add safe.directory '*'` con el usuario que corre Jenkins.
- *Jenkins no puede usar Docker* (`cannot connect to the Docker daemon` / `permission denied`): en `services.msc` → Jenkins → Propiedades → Iniciar sesión → "Esta cuenta" con tu usuario de Windows, y reinicia el servicio.
- *Los reportes de ZAP no aparecen*: revisa la etapa *OWASP ZAP* en el log; el reporte también queda en *Artifacts* del build.

## 4. Orden y pantallazos

Mira `docs/CHECKLIST_PANTALLAZOS.md` (qué capturar para el formato Eva3) y completa `docs/INFORME_SEGURIDAD.md`.
