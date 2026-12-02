"""
Genera tráfico de ataque CONTRA TU PROPIA instancia local de TiendaSegura para que
Prometheus/Grafana tengan incidentes que mostrar (evidencia de monitorización).

Uso:   python scripts/simular_trafico.py            (objetivo http://localhost:5000)
       python scripts/simular_trafico.py --rondas 3

Solo funciona contra localhost / 127.0.0.1. No uses nunca este script contra otros equipos.
Solo usa la biblioteca estándar de Python.
"""
import argparse
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar

ap = argparse.ArgumentParser()
ap.add_argument("--url", default="http://localhost:5000")
ap.add_argument("--rondas", type=int, default=2)
args = ap.parse_args()

destino = urllib.parse.urlparse(args.url)
if destino.hostname not in ("localhost", "127.0.0.1"):
    sys.exit("Por seguridad este script solo ataca localhost o 127.0.0.1.")

BASE = args.url.rstrip("/")
cookies = CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cookies))


def pedir(ruta, datos=None):
    url = BASE + ruta
    cuerpo = urllib.parse.urlencode(datos).encode() if datos is not None else None
    try:
        with opener.open(urllib.request.Request(url, data=cuerpo), timeout=15) as r:
            return r.status, r.read().decode(errors="ignore")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="ignore")
    except Exception as e:  # noqa: BLE001
        return 0, str(e)


def token(ruta):
    """La versión corregida exige token CSRF; la original no lo tiene."""
    _, html = pedir(ruta)
    m = re.search(r'name="csrf_token" value="([^"]+)"', html)
    return {"csrf_token": m.group(1)} if m else {}


def mostrar(titulo, codigo):
    print(f"  [{codigo}] {titulo}")


for ronda in range(1, args.rondas + 1):
    print(f"--- Ronda {ronda}/{args.rondas} ---")

    print("Fuerza bruta de login (15 intentos):")
    for i in range(15):
        c, _ = pedir("/login", {"usuario": "admin", "password": f"clave-incorrecta-{i}", **token("/login")})
        if i in (0, 14):
            mostrar(f"intento {i + 1}", c)

    print("Inyección SQL:")
    c, _ = pedir("/login", {"usuario": "' OR '1'='1' --", "password": "x", **token("/login")})
    mostrar("SQLi en login", c)
    c, _ = pedir("/buscar?q=" + urllib.parse.quote("' UNION SELECT usuario,password FROM usuarios --"))
    mostrar("SQLi en búsqueda", c)

    print("XSS:")
    c, _ = pedir("/buscar?q=" + urllib.parse.quote("<script>alert(1)</script>"))
    mostrar("XSS reflejado", c)
    c, _ = pedir("/comentarios", {"autor": "x", "texto": "<script>alert(2)</script>", **token("/comentarios")})
    mostrar("XSS almacenado", c)

    print("Path traversal / SSRF / inyección de comandos / deserialización:")
    c, _ = pedir("/factura?archivo=" + urllib.parse.quote("../app.py"))
    mostrar("path traversal", c)
    c, _ = pedir("/vista-previa?url=" + urllib.parse.quote("http://169.254.169.254/latest/meta-data/"))
    mostrar("SSRF", c)
    c, _ = pedir("/diagnostico?host=" + urllib.parse.quote("127.0.0.1; id"))
    mostrar("inyección de comandos", c)
    c, _ = pedir("/preferencias", {"datos": "gASVBQAAAAAAAAB9lC4=", **token("/preferencias")})
    mostrar("deserialización", c)

    print("Escalada de privilegios / IDOR:")
    c, _ = pedir("/admin/usuarios?rol=admin")
    mostrar("admin con ?rol=admin", c)
    c, _ = pedir("/perfil/1")
    mostrar("perfil ajeno", c)
    c, _ = pedir("/api/pagos/config")
    mostrar("llave de pagos", c)

    time.sleep(5)

print("Listo. Revisa Grafana (http://localhost:3000) y las alertas en http://localhost:9090/alerts")
