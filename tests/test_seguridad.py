"""
Pruebas automatizadas de seguridad de TiendaSegura.

Cada prueba intenta explotar una de las vulnerabilidades de la versión original
y comprueba que la versión corregida (app.py) la bloquea.
Se ejecutan en el pipeline (etapa "Tests de seguridad").
"""
import importlib
import os
import re
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parents[1]
PASS_ADMIN = "Adm1n-Test-Pass-2025"
PASS_JPEREZ = "Jperez-Test-Pass-2025"
PASS_MGONZALEZ = "Mgonzalez-Test-Pass-2025"


@pytest.fixture(scope="module")
def mod(tmp_path_factory):
    carpeta = tmp_path_factory.mktemp("tienda")
    os.environ.update(
        {
            "DB_PATH": str(carpeta / "tienda.db"),
            "FACTURAS_DIR": str(carpeta / "facturas"),
            "SECRET_KEY": "clave-solo-para-tests",
            "ADMIN_PASS": PASS_ADMIN,
            "JPEREZ_PASS": PASS_JPEREZ,
            "MGONZALEZ_PASS": PASS_MGONZALEZ,
            "API_KEY_PAGOS": "sk_live_clave_de_prueba",
        }
    )
    sys.path.insert(0, str(RAIZ))
    modulo = importlib.import_module(os.environ.get("APP_MODULE", "app"))
    modulo.init_db()
    modulo.app.config["TESTING"] = True
    return modulo


@pytest.fixture(autouse=True)
def limpiar_intentos(mod):
    mod.INTENTOS.clear()


@pytest.fixture()
def client(mod):
    return mod.app.test_client()


def token(client, ruta="/login"):
    html = client.get(ruta).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def entrar(client, usuario, clave):
    return client.post("/login", data={"usuario": usuario, "password": clave, "csrf_token": token(client)})


def cliente_logueado(mod, usuario, clave):
    c = mod.app.test_client()
    resp = entrar(c, usuario, clave)
    assert resp.status_code == 302, "no se pudo iniciar sesión en la prueba"
    return c

# ===========================================================================
# Inyección SQL 
# ===========================================================================
@pytest.mark.parametrize("payload", ["admin' --", "' OR '1'='1' --", "x' OR 1=1 --"])
def test_sqli_en_login_no_evade_autenticacion(client, payload):
    resp = entrar(client, payload, "cualquiera")
    assert resp.status_code == 401


def test_sqli_en_buscar_no_filtra_datos(client):
    payload = "' UNION SELECT usuario, password FROM usuarios --"
    cuerpo = client.get("/buscar", query_string={"q": payload}).get_data(as_text=True)
    assert "jperez" not in cuerpo
    assert "pbkdf2" not in cuerpo and "scrypt" not in cuerpo


def test_login_legitimo_sigue_funcionando(client):
    resp = entrar(client, "jperez", PASS_JPEREZ)
    assert resp.status_code == 302 and resp.headers["Location"].endswith("/perfil/2")

# ===========================================================================
# XSS
# ===========================================================================
def test_xss_reflejado_en_buscar_se_escapa(client):
    payload = "<script>alert(1)</script>"
    cuerpo = client.get("/buscar", query_string={"q": payload}).get_data(as_text=True)
    assert payload not in cuerpo and "&lt;script&gt;" in cuerpo


def test_xss_reflejado_en_login_no_refleja_usuario(client):
    payload = "<img src=x onerror=alert(1)>"
    cuerpo = entrar(client, payload, "x").get_data(as_text=True)
    assert payload not in cuerpo


def test_xss_almacenado_en_comentarios_se_escapa(client):
    payload = "<script>alert('xss')</script>"
    client.post("/comentarios", data={"autor": "<b>a</b>", "texto": payload, "csrf_token": token(client, "/comentarios")})
    cuerpo = client.get("/comentarios").get_data(as_text=True)
    assert payload not in cuerpo and "&lt;script&gt;" in cuerpo


# ===========================================================================
# Inyección de comandos
# ===========================================================================
def test_diagnostico_requiere_administrador(mod):
    cliente = cliente_logueado(mod, "jperez", PASS_JPEREZ)
    assert cliente.get("/diagnostico", query_string={"host": "127.0.0.1"}).status_code == 403


@pytest.mark.parametrize("host", ["127.0.0.1; id", "127.0.0.1 && whoami", "$(id)", "a|b", "-c 100 x", "`id`"])
def test_inyeccion_de_comandos_bloqueada(mod, monkeypatch, host):
    def no_debe_ejecutarse(*_a, **_k):
        raise AssertionError("se intentó ejecutar un comando con entrada maliciosa")

    monkeypatch.setattr(mod.subprocess, "run", no_debe_ejecutarse)
    cliente = cliente_logueado(mod, "admin", PASS_ADMIN)
    assert cliente.get("/diagnostico", query_string={"host": host}).status_code == 400


def test_diagnostico_valido_no_usa_shell(mod, monkeypatch):
    llamadas = []

    def falso_run(args, **kwargs):
        llamadas.append((args, kwargs))
        return subprocess.CompletedProcess(args, 0, stdout="ping simulado", stderr="")

    monkeypatch.setattr(mod.subprocess, "run", falso_run)
    cliente = cliente_logueado(mod, "admin", PASS_ADMIN)
    resp = cliente.get("/diagnostico", query_string={"host": "localhost"})
    assert resp.status_code == 200 and "ping simulado" in resp.get_data(as_text=True)
    args, kwargs = llamadas[0]
    assert isinstance(args, list) and not kwargs.get("shell")


# ===========================================================================
# Path traversal e IDOR
# ===========================================================================
@pytest.mark.parametrize("archivo", ["../app.py", "../../etc/passwd", "..%2f..%2fapp.py", "factura_2.txt/../../app.py"])
def test_path_traversal_en_factura_bloqueado(mod, archivo):
    cliente = cliente_logueado(mod, "jperez", PASS_JPEREZ)
    resp = cliente.get("/factura", query_string={"archivo": archivo})
    assert resp.status_code in (400, 404)
    assert "SECRET_KEY" not in resp.get_data(as_text=True)


def test_factura_propia_ok_y_ajena_denegada(mod):
    cliente = cliente_logueado(mod, "jperez", PASS_JPEREZ)
    propia = cliente.get("/factura", query_string={"archivo": "factura_2.txt"})
    assert propia.status_code == 200 and "Factura N° 1002" in propia.get_data(as_text=True)
    assert cliente.get("/factura", query_string={"archivo": "factura_1.txt"}).status_code == 403


def test_idor_en_perfil(mod, client):
    assert client.get("/perfil/2").status_code == 302  # anónimo -> login
    cliente = cliente_logueado(mod, "jperez", PASS_JPEREZ)
    assert cliente.get("/perfil/1").status_code == 403
    propio = cliente.get("/perfil/2")
    assert propio.status_code == 200
    assert "5500000000000004" not in propio.get_data(as_text=True)


# ===========================================================================
# Deserialización insegura
# ===========================================================================
def test_preferencias_ya_no_usa_pickle(mod, client):
    import base64
    import pickle

    class Malicioso:
        def __reduce__(self):
            return (os.system, ("echo pwned",))

    datos = base64.b64encode(pickle.dumps(Malicioso())).decode()
    resp = client.post("/preferencias", data={"datos": datos, "csrf_token": token(client, "/preferencias")})
    assert resp.status_code == 400
    assert not hasattr(mod, "pickle")


def test_preferencias_json_valido(client):
    resp = client.post(
        "/preferencias",
        data={"datos": '{"tema": "oscuro", "idioma": "es"}', "csrf_token": token(client, "/preferencias")},
    )
    assert resp.status_code == 200

# ===========================================================================
# SSRF
# ===========================================================================
@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:5000/health",
        "http://localhost/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/",
        "http://[::1]/",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/",
    ],
)
def test_ssrf_bloqueado(mod, url):
    cliente = cliente_logueado(mod, "jperez", PASS_JPEREZ)
    assert cliente.get("/vista-previa", query_string={"url": url}).status_code == 400

# ===========================================================================
# Control de acceso
# ===========================================================================
def test_admin_usuarios_no_se_evade_con_parametro(mod, client):
    assert client.get("/admin/usuarios", query_string={"rol": "admin"}).status_code == 302
    cliente = cliente_logueado(mod, "jperez", PASS_JPEREZ)
    assert cliente.get("/admin/usuarios", query_string={"rol": "admin"}).status_code == 403


def test_admin_ve_usuarios_sin_hashes(mod):
    cliente = cliente_logueado(mod, "admin", PASS_ADMIN)
    cuerpo = cliente.get("/admin/usuarios").get_data(as_text=True)
    assert "jperez" in cuerpo and "pbkdf2" not in cuerpo and "scrypt" not in cuerpo


def test_llave_de_pagos_no_se_expone(mod, client):
    assert client.get("/api/pagos/config").status_code == 302
    admin = cliente_logueado(mod, "admin", PASS_ADMIN)
    assert "sk_live" not in admin.get("/api/pagos/config").get_data(as_text=True)


# ===========================================================================
# Credenciales y criptografía
# ===========================================================================
def test_sin_secretos_en_el_codigo():
    codigo = (RAIZ / os.environ.get("APP_MODULE", "app")).with_suffix(".py").read_text(encoding="utf-8")
    for secreto in ("duoc-super-secreto", "admin123", "sk_live_51H"):
        assert secreto not in codigo


def test_contrasenas_con_hash_fuerte(mod):
    con = sqlite3.connect(os.environ["DB_PATH"])
    hashes = [f[0] for f in con.execute("SELECT password FROM usuarios")]
    con.close()
    assert all(not re.fullmatch(r"[0-9a-f]{32}", h) for h in hashes)  # no MD5
    assert all(h.startswith(("pbkdf2:", "scrypt:")) for h in hashes)


# ===========================================================================
# Sesión, CSRF, cabeceras, fuerza bruta
# ===========================================================================
def test_cookie_de_sesion_httponly_y_samesite(client):
    resp = entrar(client, "jperez", PASS_JPEREZ)
    cookies = " ".join(resp.headers.getlist("Set-Cookie"))
    assert "HttpOnly" in cookies and "SameSite=Lax" in cookies
    assert "recordar_usuario" not in cookies


def test_post_sin_token_csrf_rechazado(client):
    assert client.post("/comentarios", data={"autor": "a", "texto": "b"}).status_code == 400
    assert client.post("/login", data={"usuario": "jperez", "password": PASS_JPEREZ}).status_code == 400


def test_cabeceras_de_seguridad(client):
    h = client.get("/").headers
    assert "default-src 'self'" in h["Content-Security-Policy"]
    assert h["X-Content-Type-Options"] == "nosniff"
    assert h["X-Frame-Options"] == "DENY"


def test_fuerza_bruta_limitada(client):
    codigos = [entrar(client, "jperez", f"mala-{i}").status_code for i in range(7)]
    assert codigos[:5] == [401] * 5
    assert codigos[5] == 429
    # incluso con la clave correcta, mientras dure el bloqueo
    assert entrar(client, "jperez", PASS_JPEREZ).status_code == 429


def test_no_se_registran_contrasenas_en_logs(client, caplog):
    secreto = "ContraseñaSuperSecreta-XYZ-987"
    with caplog.at_level("DEBUG"):
        entrar(client, "jperez", secreto)
    assert secreto not in caplog.text


def test_debug_apagado(mod):
    assert mod.app.debug is False
