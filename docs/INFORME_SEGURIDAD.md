# TiendaSegura – Informe de seguridad (OCY1102, Evaluación Parcial 3)

> Los apartados marcados **[COMPLETAR]** dependen de tu ejecución (pantallazos, números de build, resultados de ZAP). No inventes resultados: copia lo que muestran Jenkins, ZAP y Grafana.

## 1. Alcance y metodología

- **Aplicación:** TiendaSegura (Flask, SQLite). Versión original: `app_vulnerable.py`. Versión corregida: `app.py`.
- **Revisiones realizadas, por etapa del ciclo de vida (SDLC):**

| Etapa SDLC | Revisión de seguridad | Herramienta / evidencia |
|---|---|---|
| Diseño / código | Revisión manual de código línea por línea contra OWASP Top 10 (2021) | Sección 2 y 3 de este informe |
| Commit | Control de versiones, PRs de Dependabot, `.gitignore` (sin secretos) | GitHub |
| Build | Imagen Docker multi-etapa, usuario no root, sin secretos en la imagen | `Dockerfile`, etapa *Build* |
| Pruebas | 42 pruebas automatizadas que intentan explotar cada vulnerabilidad | `tests/test_seguridad.py`, etapa *Tests de seguridad* |
| Análisis estático (SAST) | bandit (severidad media o superior) | `reports/bandit.html` |
| Dependencias (SCA) | pip-audit + Dependabot | `reports/pip-audit.txt`, PRs |
| Despliegue | docker compose; puertos solo en 127.0.0.1; secretos aleatorios por ejecución | `docker-compose.yml`, `ci/generar_env.ps1` |
| Pruebas dinámicas (DAST) | OWASP ZAP contra la app desplegada | `reports/zap-report.html` |
| Operación | Prometheus (métricas y alertas) + Grafana (dashboard) | `monitoring/` |

## 2. Vulnerabilidades identificadas y corrección

Referencias de línea: `app_vulnerable.py`. Severidad según impacto potencial en este contexto.

| # | Vulnerabilidad | Dónde (original) | OWASP 2021 | CWE | Severidad | Corrección en `app.py` | Test que la verifica |
|---|---|---|---|---|---|---|---|
| V1 | Inyección SQL en login (evasión de autenticación) | L155-159 | A03 | 89 | Crítica | Consulta parametrizada + verificación de hash | `test_sqli_en_login_no_evade_autenticacion` |
| V2 | Inyección SQL en búsqueda (extracción de datos) | L196-198 | A03 | 89 | Crítica | Consulta parametrizada con `LIKE ?` | `test_sqli_en_buscar_no_filtra_datos` |
| V3 | Inyección de comandos (`shell=True`) | L229-231 | A03 | 78 | Crítica | Validación por lista blanca, `subprocess.run([...], shell=False)`, solo administradores | `test_inyeccion_de_comandos_bloqueada` |
| V4 | Deserialización insegura (`pickle.loads`) → ejecución remota de código | L247 | A08 | 502 | Crítica | JSON con validación de claves y valores permitidos | `test_preferencias_ya_no_usa_pickle` |
| V5 | Modo debug + Werkzeug debugger + escucha en 0.0.0.0 | L29, L281 | A05 | 489 | Crítica | `DEBUG=False`; host por variable (127.0.0.1 por defecto) | `test_debug_apagado` |
| V6 | Path traversal en `/factura` | L237-240 | A01 | 22 | Alta | Patrón estricto `factura_N.txt` + `safe_join` + verificación de dueño | `test_path_traversal_en_factura_bloqueado` |
| V7 | SSRF en `/vista-previa` | L258-262 | A10 | 918 | Alta | Solo http/https hacia IP públicas, sin redirecciones, solo imágenes, no se muestra el cuerpo | `test_ssrf_bloqueado` |
| V8 | IDOR en `/perfil/<id>` | L180-190 | A01 | 639 | Alta | Solo el dueño o un administrador | `test_idor_en_perfil` |
| V9 | Control de acceso roto: `/admin/usuarios?rol=admin` | L267 | A01 | 863 | Alta | Solo sesión con rol admin; el parámetro ya no cuenta | `test_admin_usuarios_no_se_evade_con_parametro` |
| V10 | Secretos en el código (SECRET_KEY, admin/admin123, API key) | L27, L34-36 | A02/A07 | 798 | Alta | Variables de entorno; claves aleatorias si faltan | `test_sin_secretos_en_el_codigo` |
| V11 | Llave de pagos expuesta en `/api/pagos/config` | L274-276 | A01/A02 | 200 | Alta | Solo administradores y nunca se devuelve la llave | `test_llave_de_pagos_no_se_expone` |
| V12 | XSS reflejado (`/buscar`, `/login`, `/`) | L133, L171, L201-202 | A03 | 79 | Media | `Markup.format` escapa cada valor; el login ya no refleja el usuario | `test_xss_reflejado_*` |
| V13 | XSS almacenado (`/comentarios`) | L215 | A03 | 79 | Media | Escape al mostrar + límites de longitud | `test_xss_almacenado_en_comentarios_se_escapa` |
| V14 | Contraseñas con MD5 sin sal | L68-69 | A02 | 327/916 | Media | `generate_password_hash` (PBKDF2/scrypt) | `test_contrasenas_con_hash_fuerte` |
| V15 | Datos sensibles en claro (tarjeta completa) y listados con hashes | L88-90, L268 | A02 | 311/359 | Media | Solo últimos 4 dígitos; el listado admin no muestra hashes | `test_idor_en_perfil`, `test_admin_ve_usuarios_sin_hashes` |
| V16 | Cookie de sesión sin HttpOnly/SameSite + cookie `recordar_usuario` | L28, L167 | A05/A07 | 1004/614 | Media | `HttpOnly`, `SameSite=Lax`, `Secure` configurable; cookie eliminada | `test_cookie_de_sesion_httponly_y_samesite` |
| V17 | Sin protección CSRF | formularios POST | A01 | 352 | Media | Token CSRF en cada formulario POST; logout por POST | `test_post_sin_token_csrf_rechazado` |
| V18 | Sin límite de intentos de login (fuerza bruta) | L141-171 | A07 | 307 | Media | 5 intentos / 5 min por IP → HTTP 429 + métrica | `test_fuerza_bruta_limitada` |
| V19 | Contraseñas en los logs (nivel DEBUG) | L38-41, L153 | A09 | 532 | Media | Nivel INFO; nunca se registra la contraseña; `%r` evita inyección de logs | `test_no_se_registran_contrasenas_en_logs` |
| V20 | Sin cabeceras de seguridad (CSP, X-Frame-Options, nosniff…) | toda la app | A05 | 693/1021 | Media | `after_request` con CSP, XFO, nosniff, Referrer-Policy, COOP/CORP | `test_cabeceras_de_seguridad` |
| V21 | Fijación de sesión y errores con detalles internos | L161-166 | A07/A05 | 384/209 | Baja | `session.clear()` al iniciar sesión; páginas de error genéricas | (cubierto por el flujo de login) |
| V22 | Componentes con vulnerabilidades conocidas | `requirements.txt` | A06 | 1104 | Alta | Dependabot + pip-audit en el pipeline (sección 6) | etapa *SAST y dependencias* |

## 3. Antes y después de los cambios más importantes

**V1 – SQL Injection en login**
```python
# ANTES
query = ("SELECT * FROM usuarios WHERE usuario = '" + usuario + "' AND password = '" + md5(password) + "'")
fila = get_db().execute(query).fetchone()

# DESPUÉS
fila = get_db().execute(
    "SELECT id, usuario, password, rol FROM usuarios WHERE usuario = ?", (usuario,)
).fetchone()
valido = check_password_hash(hash_ref, password) and fila is not None
```
Mitigación: el valor viaja como parámetro, no como parte de la sentencia SQL; la contraseña se compara contra un hash salado.

**V3 – Inyección de comandos**
```python
# ANTES
salida = subprocess.check_output(f"ping {opcion} 1 " + host, shell=True, ...)

# DESPUÉS
if not HOST_VALIDO.fullmatch(host):
    abort(400)
resultado = subprocess.run(["ping", opcion, "1", host], capture_output=True, text=True,
                           timeout=10, shell=False, check=False)
```
Mitigación: lista blanca de caracteres (no admite `;`, `&`, `|`, espacios ni `-` inicial), sin shell, y solo para administradores.

**V4 – Deserialización insegura**
```python
# ANTES
prefs = pickle.loads(base64.b64decode(datos))

# DESPUÉS
prefs = json.loads(request.form.get("datos", ""))
if not _preferencias_validas(prefs):   # solo claves tema/idioma con valores permitidos
    abort(400)
```

**V6 – Path traversal e IDOR en facturas**
```python
# ANTES
ruta = os.path.join(FACTURAS_DIR, archivo)
with open(ruta) as f: ...

# DESPUÉS
coincide = PATRON_FACTURA.fullmatch(archivo)          # solo factura_<n>.txt
if not coincide: abort(400)
if int(coincide.group(1)) != session.get("id") and session.get("rol") != "admin": abort(403)
ruta = safe_join(FACTURAS_DIR, archivo)
```

**V7 – SSRF**
```python
# ANTES
r = requests.get(url, timeout=5)
return pagina(f"<p>Código {r.status_code}</p><pre>{r.text[:2000]}</pre>")

# DESPUÉS
if not _url_segura(url):              # http/https y todas las IP resueltas deben ser públicas
    abort(400)
r = requests.get(url, timeout=5, allow_redirects=False, stream=True)
# solo se aceptan respuestas image/*; nunca se muestra el cuerpo remoto
```

**V8/V9 – Control de acceso**
```python
# ANTES
if request.args.get("rol") == "admin" or session.get("rol") == "admin":

# DESPUÉS
@admin_required            # exige sesión y session["rol"] == "admin"
def admin_usuarios(): ...
```

**V12/V13 – XSS**
```python
# ANTES
lista = "".join(f"<li><b>{f['autor']}</b>: {f['texto']}</li>" for f in filas)   # + {{ contenido | safe }}

# DESPUÉS
lista = Markup("").join(Markup("<li><b>{}</b>: {}</li>").format(f["autor"], f["texto"]) for f in filas)
```
`Markup.format` escapa cada valor interpolado (`<` → `&lt;`).

**V10/V5 – Secretos y configuración**
```python
# ANTES
app.config["SECRET_KEY"] = "duoc-super-secreto-123"
app.config["SESSION_COOKIE_HTTPONLY"] = False
app.config["DEBUG"] = True
ADMIN_PASS = "admin123"
API_KEY_PAGOS = "sk_live_51HxDuocFakeKey9f8e7d6c5b4a3"

# DESPUÉS
SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", DEBUG=False,
# contraseñas y llaves se leen del entorno (.env generado por el pipeline)
```

**V14/V15 – Contraseñas y datos sensibles**
```python
# ANTES: md5(ADMIN_PASS) y tarjeta completa "4111111111111111"
# DESPUÉS: generate_password_hash(...) y solo los últimos 4 dígitos ("1111")
```

> El resto de cambios (CSRF, límite de intentos, cabeceras, logs, cookies) está comentado con `# FIX` dentro de `app.py`. Para el documento Eva3, muestra el diff con `git diff --no-index app_vulnerable.py app.py` o la vista de comparación de VS Code (*Select for Compare*).

## 4. Pipeline CI/CD (Jenkins + Docker)

Etapas del `Jenkinsfile`: **Checkout → Preparar entorno → Build → Tests de seguridad (pytest) → SAST (bandit) y dependencias (pip-audit) → Deploy (docker compose) → OWASP ZAP → Monitorización**. Parámetros: `APP_FILE`, `ZAP_SCAN`, `BLOQUEAR_TESTS`, `BLOQUEAR_ESCANEOS`, `LIMPIAR_AL_FINAL`.

- *Quality gates:* si fallan los tests el pipeline se detiene; con `BLOQUEAR_ESCANEOS` también se detiene si bandit, pip-audit o ZAP encuentran problemas.
- Los reportes se archivan por número de build (`reports/**`) y el reporte de ZAP se publica con HTML Publisher.

## 5. Pruebas automatizadas con OWASP ZAP

| | Versión original (`app_vulnerable.py`) | Versión corregida (`app.py`) |
|---|---|---|
| Build / escaneo | **[COMPLETAR]** build #__ , ZAP `full` | **[COMPLETAR]** build #__ , ZAP `full` |
| Alertas High | **[COMPLETAR]** | **[COMPLETAR]** |
| Alertas Medium | **[COMPLETAR]** | **[COMPLETAR]** |
| Alertas Low / Info | **[COMPLETAR]** | **[COMPLETAR]** |
| Hallazgos principales | **[COMPLETAR]** (copiar del reporte) | **[COMPLETAR]** |
| Acción tomada | Corrección de V1–V21 | Pendientes / riesgo aceptado (ver sección 8) |

Nota: el escaneo `baseline` es pasivo (cabeceras, cookies); el `full` añade escaneo activo (inyecciones). Para el "antes" usa `full` con `APP_FILE=app_vulnerable.py` y `BLOQUEAR_TESTS` desmarcado.

## 6. Gestión de dependencias (Dependabot + pip-audit)

Proceso:
1. Línea base: `requirements.txt` con versiones antiguas del enunciado → pip-audit lista las vulnerabilidades conocidas (**[COMPLETAR]** cantidad y paquetes, desde `reports/pip-audit.txt`).
2. Dependabot (`.github/dependabot.yml`, ecosistemas `pip` y `docker`) abre pull requests de actualización.
3. Se revisan y fusionan los PR; el push dispara de nuevo el pipeline.
4. Verificación de que no se introducen vulnerabilidades nuevas: se ejecutan los 42 tests, pip-audit (debe quedar sin hallazgos), bandit y ZAP, con `BLOQUEAR_ESCANEOS` activado.

| Paquete | Versión antes | Versión después | PR de Dependabot | Resultado pip-audit |
|---|---|---|---|---|
| **[COMPLETAR]** | | | | |

## 7. Monitorización (Prometheus + Grafana)

- Métricas expuestas en `/metrics`: tráfico HTTP por código, latencia, `tiendasegura_login_exitoso_total`, `tiendasegura_login_fallido_total`, `tiendasegura_acceso_denegado_total` y `tiendasegura_entrada_bloqueada_total{tipo}` (la versión corregida cuenta los ataques que bloquea).
- Dashboard "TiendaSegura – Monitorización y seguridad" (provisionado automáticamente) y 5 reglas de alerta en Prometheus (`/alerts`): app caída, fuerza bruta, errores 5xx, entradas maliciosas, accesos denegados.
- Generación de incidentes de prueba: `python scripts/simular_trafico.py` (solo contra localhost).

| Hora | Incidente detectado | Panel / alerta | Acción de respuesta |
|---|---|---|---|
| **[COMPLETAR]** | Fuerza bruta de login (≥10 fallos / 2 min) | Panel "Logins exitosos vs fallidos" / `PosibleFuerzaBrutaEnLogin` | Bloqueo por IP (429) en la versión corregida; revisar logs `login_fallido` |
| **[COMPLETAR]** | Ráfaga de errores 5xx (explotación de SQLi/cmd en la versión original) | `ErroresDelServidor5xx` | Corregir y desplegar `app.py`; revisar logs |
| **[COMPLETAR]** | Entradas maliciosas bloqueadas (SSRF, traversal, CSRF…) | Panel "Entradas maliciosas bloqueadas" | Verificar origen en logs (`ssrf_bloqueado`, `path_traversal_bloqueado`) |

## 8. Trazabilidad y riesgos residuales

Matriz de trazabilidad: *vulnerabilidad (sección 2) → commit/PR → test → etapa del pipeline → evidencia*. Para cada fila anota el commit (`git log --oneline`) y el número de build de Jenkins; `reports/trazabilidad.txt` guarda commit, build y parámetros de cada ejecución.

Riesgos residuales conocidos (no están corregidos y conviene declararlos):
- La app usa el servidor de desarrollo de Flask; en producción real se usaría gunicorn/uwsgi detrás de un proxy con HTTPS (por eso `SESSION_COOKIE_SECURE` es configurable y no está activa en local).
- El límite de intentos vive en memoria y es por IP (se reinicia con la app y no cubre ataques distribuidos).
- La validación SSRF resuelve el DNS antes de pedir la URL; un ataque de *DNS rebinding* podría eludirla. Mitigación recomendada: lista blanca de hosts con `PREVIEW_ALLOWED_HOSTS`.
- `/metrics` es público dentro de la red de Docker; en producción debe restringirse a Prometheus.
- SQLite y base de datos reiniciada en cada arranque (`init_db`): válido solo para el ejercicio.
