"""
TiendaSegura - versión CORREGIDA
OCY1102 Ciberseguridad en Desarrollo - Evaluación Parcial 3 - Duoc UC

Esta es la versión con las vulnerabilidades mitigadas. La versión original
(intencionalmente vulnerable) se conserva en app_vulnerable.py y el detalle de
cada corrección (antes / después) está en docs/INFORME_SEGURIDAD.md.

"""
import functools
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import sqlite3
import subprocess
import time
from collections import defaultdict, deque
from urllib.parse import urlparse

import requests
from flask import Flask, abort, g, redirect, render_template_string, request, session
from markupsafe import Markup, escape
from prometheus_client import Counter
from prometheus_flask_exporter import PrometheusMetrics
from werkzeug.security import check_password_hash, generate_password_hash, safe_join

# ===========================================================================
# Logging (FIX A09: nivel INFO y nunca se registran contraseñas)
# ===========================================================================
logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("tiendasegura")

app = Flask(__name__)

# ===========================================================================
# Configuración (FIX A02/A05/A07: sin secretos en el código, cookies seguras,
# debug apagado)
# ===========================================================================
_secret_key = os.environ.get("SECRET_KEY")
if not _secret_key:
    _secret_key = secrets.token_hex(32)
    log.warning("SECRET_KEY no definida: se generó una aleatoria (las sesiones se pierden al reiniciar)")

app.config.update(
    SECRET_KEY=_secret_key,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=1800,
    MAX_CONTENT_LENGTH=64 * 1024,
    DEBUG=False,
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("DB_PATH", os.path.join(BASE_DIR, "data", "tienda.db"))
FACTURAS_DIR = os.environ.get("FACTURAS_DIR", os.path.join(BASE_DIR, "data", "facturas"))

# La llave de pagos viene del entorno y NUNCA se devuelve por ninguna ruta.
API_KEY_PAGOS = os.environ.get("API_KEY_PAGOS", "")

# Métricas para Prometheus / Grafana (endpoint /metrics)
metrics = PrometheusMetrics(app)
metrics.info("tiendasegura_info", "Información de la aplicación", version="1.0.1")
LOGIN_OK = Counter("tiendasegura_login_exitoso_total", "Logins exitosos")
LOGIN_FAIL = Counter("tiendasegura_login_fallido_total", "Logins fallidos")
ACCESO_DENEGADO = Counter("tiendasegura_acceso_denegado_total", "Accesos denegados (HTTP 403)")
ENTRADA_BLOQUEADA = Counter(
    "tiendasegura_entrada_bloqueada_total",
    "Entradas maliciosas o inválidas bloqueadas",
    ["tipo"],
)


# ===========================================================================
# Base de datos
# ===========================================================================
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def _clave_demo(nombre_variable):
    """Contraseña tomada del entorno. Si falta se genera una aleatoria (no se muestra)."""
    valor = os.environ.get(nombre_variable)
    if not valor:
        valor = secrets.token_urlsafe(16)
        log.warning("%s no definida: se generó una contraseña aleatoria que no se muestra", nombre_variable)
    return valor


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    os.makedirs(FACTURAS_DIR, exist_ok=True)
    admin_user = os.environ.get("ADMIN_USER", "admin")
    conn = sqlite3.connect(DB_PATH)
    try:
        conn.executescript(
            """
            DROP TABLE IF EXISTS usuarios;
            DROP TABLE IF EXISTS productos;
            DROP TABLE IF EXISTS comentarios;
            CREATE TABLE usuarios (id INTEGER PRIMARY KEY, usuario TEXT UNIQUE, password TEXT,
                                   email TEXT, rut TEXT, tarjeta_ultimos4 TEXT, rol TEXT);
            CREATE TABLE productos (id INTEGER PRIMARY KEY, nombre TEXT, precio INTEGER);
            CREATE TABLE comentarios (id INTEGER PRIMARY KEY, autor TEXT, texto TEXT);
            """
        )
        # FIX A02: contraseñas con hash salado (PBKDF2/scrypt de Werkzeug) en vez de MD5;
        # FIX A02: de la tarjeta solo se guardan los 4 últimos dígitos.
        usuarios = [
            (1, admin_user, generate_password_hash(_clave_demo("ADMIN_PASS")),
             "admin@tiendasegura.cl", "11.111.111-1", "1111", "admin"),
            (2, "jperez", generate_password_hash(_clave_demo("JPEREZ_PASS")),
             "jperez@correo.cl", "12.345.678-9", "0004", "cliente"),
            (3, "mgonzalez", generate_password_hash(_clave_demo("MGONZALEZ_PASS")),
             "mgonzalez@correo.cl", "9.876.543-2", "0009", "cliente"),
        ]
        conn.executemany("INSERT INTO usuarios VALUES (?,?,?,?,?,?,?)", usuarios)
        productos = [
            (1, "Zapatilla Running", 49990),
            (2, "Zapato Formal", 59990),
            (3, "Sandalia Verano", 19990),
            (4, "Bota Trekking", 89990),
        ]
        conn.executemany("INSERT INTO productos VALUES (?,?,?)", productos)
        conn.commit()
    finally:
        conn.close()
    for i in (1, 2, 3):
        with open(os.path.join(FACTURAS_DIR, f"factura_{i}.txt"), "w", encoding="utf-8") as f:
            f.write(f"Factura N° {1000 + i} - TiendaSegura\n")


# Hash de relleno: se compara cuando el usuario no existe para que el tiempo de
# respuesta no revele qué usuarios están registrados.
HASH_FALSO = generate_password_hash(secrets.token_hex(16))


# ===========================================================================
# Seguridad transversal: CSRF, límite de intentos, cabeceras, errores
# ===========================================================================
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


def campo_csrf():
    return Markup('<input type="hidden" name="csrf_token" value="{}">').format(csrf_token())


@app.before_request
def verificar_csrf():
    """FIX A01 (CSRF): todo POST exige el token ligado a la sesión."""
    if request.method == "POST":
        recibido = request.form.get("csrf_token", "")
        esperado = session.get("csrf", "")
        if not esperado or not hmac.compare_digest(recibido.encode(), esperado.encode()):
            ENTRADA_BLOQUEADA.labels("csrf").inc()
            log.warning("csrf_invalido ruta=%s ip=%s", request.path, _ip())
            abort(400)


INTENTOS = defaultdict(deque)
MAX_INTENTOS = 5
VENTANA_SEGUNDOS = 300


def _ip():
    return request.remote_addr or "desconocida"


def _limitado(clave):
    ahora = time.time()
    cola = INTENTOS[clave]
    while cola and ahora - cola[0] > VENTANA_SEGUNDOS:
        cola.popleft()
    return len(cola) >= MAX_INTENTOS


def _registrar_fallo(clave):
    INTENTOS[clave].append(time.time())


@app.after_request
def cabeceras_seguridad(resp):
    """FIX A05: cabeceras de seguridad HTTP."""
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "frame-ancestors 'none'; form-action 'self'; base-uri 'self'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    resp.headers["Server"] = "TiendaSegura"
    if request.path != "/metrics":
        resp.headers["Cache-Control"] = "no-store"
    return resp


def login_required(vista):
    @functools.wraps(vista)
    def envoltura(*args, **kwargs):
        if "id" not in session:
            return redirect("/login")
        return vista(*args, **kwargs)

    return envoltura


def admin_required(vista):
    @functools.wraps(vista)
    def envoltura(*args, **kwargs):
        if "id" not in session:
            return redirect("/login")
        if session.get("rol") != "admin":
            log.warning("acceso_denegado ruta=%s usuario=%r ip=%s", request.path, session.get("usuario"), _ip())
            abort(403)
        return vista(*args, **kwargs)

    return envoltura


# ===========================================================================
# Plantillas (FIX A03: el HTML se arma con Markup.format, que escapa cada valor)
# ===========================================================================
BASE = """
<!doctype html><html lang="es"><head><meta charset="utf-8"><title>TiendaSegura</title></head>
<body>
<h1>TiendaSegura</h1>
<nav><a href="/">Inicio</a> | <a href="/buscar">Buscar</a> | <a href="/comentarios">Comentarios</a> |
<a href="/diagnostico">Diagnóstico</a> | <a href="/preferencias">Preferencias</a> |
<a href="/vista-previa">Vista previa</a> |
{% if session.get('usuario') %}
<form method="post" action="/logout"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
<button>Salir ({{ session['usuario'] }})</button></form>
{% else %}<a href="/login">Login</a>{% endif %}</nav>
<hr>
{{ contenido }}
</body></html>
"""


def pagina(html):
    # FIX A03: el contenido llega como Markup ya escapado; cualquier otro valor se escapa
    contenido = html if isinstance(html, Markup) else escape(html)
    return render_template_string(BASE, contenido=contenido, csrf_token=csrf_token)


def _error(codigo, mensaje):
    return pagina(Markup("<h2>Error {}</h2><p>{}</p>").format(codigo, mensaje)), codigo


@app.errorhandler(400)
def error_400(_e):
    return _error(400, "Solicitud inválida.")


@app.errorhandler(403)
def error_403(_e):
    ACCESO_DENEGADO.inc()
    return _error(403, "Acceso denegado.")


@app.errorhandler(404)
def error_404(_e):
    return _error(404, "No encontrado.")


@app.errorhandler(405)
def error_405(_e):
    return _error(405, "Método no permitido.")


@app.errorhandler(413)
def error_413(_e):
    return _error(413, "Solicitud demasiado grande.")


@app.errorhandler(500)
def error_500(_e):
    # FIX A05: sin trazas ni detalles internos hacia el cliente.
    return _error(500, "Error interno.")


# ===========================================================================
# Rutas
# ===========================================================================
@app.route("/")
def inicio():
    usuario = session.get("usuario", "visitante")
    return pagina(Markup("<p>Bienvenido, {}.</p><p>Tu tienda de calzado favorita.</p>").format(usuario))


@app.route("/health")
def health():
    return {"status": "ok"}


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return pagina(
            Markup(
                """<form method="post">{}
                Usuario: <input name="usuario" maxlength="50"><br>
                Contraseña: <input name="password" type="password" maxlength="128"><br>
                <button>Ingresar</button></form>"""
            ).format(campo_csrf())
        )

    usuario = request.form.get("usuario", "")[:50]
    password = request.form.get("password", "")[:128]
    clave = _ip()

    # FIX A07: límite de intentos por IP (fuerza bruta).
    if _limitado(clave):
        ENTRADA_BLOQUEADA.labels("rate_limit").inc()
        log.warning("login_bloqueado_rate_limit ip=%s", clave)
        return pagina(Markup("<p>Demasiados intentos. Espera unos minutos.</p>")), 429

    # FIX A03: consulta parametrizada (antes: concatenación de strings -> SQLi).
    fila = get_db().execute(
        "SELECT id, usuario, password, rol FROM usuarios WHERE usuario = ?", (usuario,)
    ).fetchone()
    hash_ref = fila["password"] if fila else HASH_FALSO
    valido = check_password_hash(hash_ref, password) and fila is not None

    if valido:
        LOGIN_OK.inc()
        INTENTOS.pop(clave, None)
        session.clear()  # FIX A07: evita fijación de sesión
        session.permanent = True
        session["usuario"] = fila["usuario"]
        session["id"] = fila["id"]
        session["rol"] = fila["rol"]
        log.info("login_exitoso usuario=%r ip=%s", fila["usuario"], clave)
        return redirect(f"/perfil/{fila['id']}")

    _registrar_fallo(clave)
    LOGIN_FAIL.inc()
    # FIX A09: se registra el usuario (repr evita inyección de logs) pero NUNCA la contraseña.
    log.warning("login_fallido usuario=%r ip=%s", usuario, clave)
    # FIX A03: mensaje genérico, no se refleja el usuario ingresado (antes: XSS reflejado).
    return pagina(Markup("<p>Usuario o contraseña incorrectos.</p>")), 401


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect("/")


@app.route("/perfil/<int:user_id>")
@login_required
def perfil(user_id):
    # FIX A01 (IDOR): solo el dueño del perfil o un administrador.
    if user_id != session.get("id") and session.get("rol") != "admin":
        log.warning("idor_bloqueado perfil=%s usuario=%r ip=%s", user_id, session.get("usuario"), _ip())
        abort(403)
    fila = get_db().execute(
        "SELECT id, usuario, email, rut, tarjeta_ultimos4, rol FROM usuarios WHERE id = ?", (user_id,)
    ).fetchone()
    if not fila:
        abort(404)
    return pagina(
        Markup(
            "<h2>Perfil de {}</h2>"
            "<p>Email: {}</p><p>RUT: {}</p>"
            "<p>Tarjeta: **** **** **** {}</p><p>Rol: {}</p>"
            "<p><a href='/factura?archivo=factura_{}.txt'>Ver factura</a></p>"
        ).format(fila["usuario"], fila["email"], fila["rut"], fila["tarjeta_ultimos4"], fila["rol"], fila["id"])
    )


@app.route("/buscar")
def buscar():
    q = request.args.get("q", "")[:100]
    # FIX A03: consulta parametrizada.
    filas = get_db().execute(
        "SELECT nombre, precio FROM productos WHERE nombre LIKE ?", (f"%{q}%",)
    ).fetchall()
    items = Markup("").join(
        Markup("<li>{} - ${}</li>").format(f["nombre"], f["precio"]) for f in filas
    )
    return pagina(
        Markup(
            """<form><input name="q" value="{}"><button>Buscar</button></form>
            <p>Resultados para: {}</p><ul>{}</ul>"""
        ).format(q, q, items)
    )


@app.route("/comentarios", methods=["GET", "POST"])
def comentarios():
    db = get_db()
    if request.method == "POST":
        autor = request.form.get("autor", "").strip()[:50] or "anónimo"
        texto = request.form.get("texto", "").strip()[:500]
        if texto:
            db.execute("INSERT INTO comentarios (autor, texto) VALUES (?, ?)", (autor, texto))
            db.commit()
    filas = db.execute("SELECT autor, texto FROM comentarios ORDER BY id DESC LIMIT 100").fetchall()
    # FIX A03 (XSS almacenado): cada comentario se escapa al mostrarlo.
    lista = Markup("").join(Markup("<li><b>{}</b>: {}</li>").format(f["autor"], f["texto"]) for f in filas)
    return pagina(
        Markup(
            """<form method="post">{}Nombre: <input name="autor" maxlength="50"><br>
            Comentario: <textarea name="texto" maxlength="500"></textarea><br><button>Publicar</button></form>
            <ul>{}</ul>"""
        ).format(campo_csrf(), lista)
    )


HOST_VALIDO = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")


@app.route("/diagnostico")
@admin_required  # FIX A01: función administrativa, antes abierta a cualquiera.
def diagnostico():
    host = request.args.get("host")
    if not host:
        return pagina(Markup('<form>Host a verificar: <input name="host"><button>Ping</button></form>'))
    # FIX A03 (inyección de comandos): se valida el host con lista blanca de caracteres...
    if not HOST_VALIDO.fullmatch(host):
        ENTRADA_BLOQUEADA.labels("comando").inc()
        log.warning("comando_bloqueado host=%r usuario=%r ip=%s", host, session.get("usuario"), _ip())
        abort(400)
    opcion = "-n" if os.name == "nt" else "-c"
    try:
        # ...y se ejecuta sin shell, con argumentos en lista (antes: shell=True + concatenación).
        resultado = subprocess.run(  # nosec B603 B607 - host validado, sin shell
            ["ping", opcion, "1", host],
            capture_output=True, text=True, timeout=10, shell=False, check=False,
        )
        salida = (resultado.stdout or "") + (resultado.stderr or "")
    except subprocess.TimeoutExpired:
        salida = "Tiempo de espera agotado."
    except FileNotFoundError:
        salida = "El comando ping no está disponible en este entorno."
    return pagina(Markup("<pre>{}</pre>").format(salida))


PATRON_FACTURA = re.compile(r"factura_([0-9]{1,6})\.txt")


@app.route("/factura")
@login_required
def factura():
    archivo = request.args.get("archivo", "")
    # FIX A01 (path traversal): solo nombres con el formato esperado.
    coincide = PATRON_FACTURA.fullmatch(archivo)
    if not coincide:
        ENTRADA_BLOQUEADA.labels("path_traversal").inc()
        log.warning("path_traversal_bloqueado archivo=%r usuario=%r ip=%s", archivo, session.get("usuario"), _ip())
        abort(400)
    # FIX A01 (IDOR): cada cliente solo ve su factura.
    if int(coincide.group(1)) != session.get("id") and session.get("rol") != "admin":
        abort(403)
    ruta = safe_join(FACTURAS_DIR, archivo)
    if ruta is None or not os.path.isfile(ruta):
        abort(404)
    with open(ruta, encoding="utf-8") as f:
        contenido = f.read()
    return pagina(Markup("<pre>{}</pre>").format(contenido))


PREFERENCIAS_PERMITIDAS = {"tema": {"claro", "oscuro"}, "idioma": {"es", "en"}}


def _preferencias_validas(datos):
    if not isinstance(datos, dict) or not set(datos) <= set(PREFERENCIAS_PERMITIDAS):
        return False
    return all(valor in PREFERENCIAS_PERMITIDAS[clave] for clave, valor in datos.items()
               if isinstance(valor, str)) and all(isinstance(v, str) for v in datos.values())


@app.route("/preferencias", methods=["GET", "POST"])
def preferencias():
    if request.method == "POST":
        # FIX A08 (deserialización insegura): JSON validado en vez de pickle.loads.
        try:
            prefs = json.loads(request.form.get("datos", ""))
        except ValueError:
            prefs = None
        if not _preferencias_validas(prefs):
            ENTRADA_BLOQUEADA.labels("deserializacion").inc()
            log.warning("preferencias_invalidas ip=%s", _ip())
            abort(400)
        return pagina(Markup("<p>Preferencias importadas: {}</p>").format(json.dumps(prefs, ensure_ascii=False)))
    ejemplo = json.dumps({"tema": "oscuro", "idioma": "es"})
    return pagina(
        Markup(
            """<form method="post">{}Pega tus preferencias exportadas (JSON):<br>
            <textarea name="datos" cols="60">{}</textarea><br><button>Importar</button></form>"""
        ).format(campo_csrf(), ejemplo)
    )


def _url_segura(url):
    """FIX A10 (SSRF): solo http/https hacia direcciones IP públicas (o hosts permitidos)."""
    try:
        partes = urlparse(url)
        host = partes.hostname
        puerto = partes.port
    except ValueError:
        return False
    if partes.scheme not in ("http", "https") or not host or partes.username or partes.password:
        return False
    permitidos = {h.strip().lower() for h in os.environ.get("PREVIEW_ALLOWED_HOSTS", "").split(",") if h.strip()}
    if permitidos and host.lower() not in permitidos:
        return False
    try:
        infos = socket.getaddrinfo(host, puerto or (443 if partes.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if not ip.is_global or ip.is_multicast:
            return False
    return bool(infos)


@app.route("/vista-previa")
@login_required
def vista_previa():
    url = request.args.get("url", "")
    if not url:
        return pagina(Markup('<form>URL de imagen del producto: <input name="url"><button>Ver</button></form>'))
    if not _url_segura(url):
        ENTRADA_BLOQUEADA.labels("ssrf").inc()
        log.warning("ssrf_bloqueado url=%r usuario=%r ip=%s", url[:200], session.get("usuario"), _ip())
        abort(400)
    try:
        # Sin redirecciones (podrían apuntar a la red interna) y con timeout.
        r = requests.get(url, timeout=5, allow_redirects=False, stream=True,
                         headers={"User-Agent": "TiendaSegura-Preview/1.0"})
    except requests.RequestException:
        return _error(502, "No se pudo obtener la imagen.")
    tipo = r.headers.get("Content-Type", "").split(";")[0].strip().lower()
    if not tipo.startswith("image/"):
        r.close()
        ENTRADA_BLOQUEADA.labels("ssrf").inc()
        return _error(400, "El recurso no es una imagen.")
    leidos = 0
    for trozo in r.iter_content(8192):
        leidos += len(trozo)
        if leidos > 1_000_000:
            break
    r.close()
    # Nunca se muestra el cuerpo remoto (antes: se devolvían 2000 caracteres de la respuesta).
    return pagina(Markup("<p>Código {}</p><p>Tipo: {}</p><p>Bytes leídos: {}</p>").format(r.status_code, tipo, leidos))


@app.route("/admin/usuarios")
@admin_required  # FIX A01: antes bastaba con enviar ?rol=admin.
def admin_usuarios():
    # FIX A02: ya no se listan hashes de contraseñas.
    filas = get_db().execute("SELECT id, usuario, email, rol FROM usuarios").fetchall()
    lista = Markup("").join(
        Markup("<li>{}: {} ({}) - {}</li>").format(f["id"], f["usuario"], f["email"], f["rol"]) for f in filas
    )
    return pagina(Markup("<h2>Usuarios</h2><ul>{}</ul>").format(lista))


@app.route("/api/pagos/config")
@admin_required
def config_pagos():
    # FIX A02: la llave nunca sale del servidor; solo se informa si está configurada.
    return {"ambiente": os.environ.get("APP_ENV", "desarrollo"), "api_key_configurada": bool(API_KEY_PAGOS)}


if __name__ == "__main__":
    init_db()
    # FIX A05: debug apagado y escucha en localhost por defecto (en Docker se usa HOST=0.0.0.0).
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "5000")), debug=False)
