"""Servicio Cálidda: mantiene la sesión viva y consulta saldos.

INSTALAR:   pip install fastapi uvicorn requests
CORRER:     python -m uvicorn calidda_service:app --host 0.0.0.0 --port 8000
PROBAR:     abre http://localhost:8000/docs  (ahí puedes probar cada endpoint)

VARIABLES DE ENTORNO
  APP_KEY          (obligatoria) clave que la app manda en el header x-app-key
  KEEPALIVE_KEY    (obligatoria) clave para /keepalive?key=...  (la usa UptimeRobot)
  CALIDDA_SUB_KEY  (obligatoria) ocp-apim-subscription-key del portal
  SUPABASE_URL, SUPABASE_KEY  (opcionales) guardan la sesión para que sobreviva reinicios.
      Sin ellas la sesión se guarda en sesion.json (solo sirve para pruebas en tu PC).
      Tabla:  create table calidda_sesion (id int primary key, datos jsonb not null);
      Usa la clave service_role y deja RLS activado sin políticas.
  TELEGRAM_TOKEN, TELEGRAM_CHAT_ID  (opcionales) avisos de "por vencer" y "caída".

ENDPOINTS (todos con header x-app-key, salvo /health y /keepalive)
  POST /calidda/login/iniciar                          devuelve la URL de login que abre el WebView
  POST /calidda/sesion/canjear  {code, state}          la app entrega el código que devolvió el login
  POST /calidda/sesion/token    {refresh_token}        plan B: pegar un refresh_token a mano
  GET  /calidda/estado                                 viva / por_vencer / caida / sin_sesion
  GET  /calidda/consulta/{dni}                         saldo, solo los campos necesarios
  GET  /keepalive?key=...                              para UptimeRobot (200 = bien, 503 = sesión caída)

CÓMO FUNCIONA EL LOGIN POR WEBVIEW
  1. La app llama a POST /calidda/login/iniciar y recibe una URL (el servidor guarda el code_verifier).
  2. La app abre esa URL en un WebView. La persona escribe usuario, contraseña y el código del correo.
  3. Cuando el WebView intenta ir a https://appfnb.calidda.com.pe/dashboard?code=...&state=...,
     la app cancela esa navegación y envía code y state a POST /calidda/sesion/canjear.
  4. El servidor cambia el code por los tokens y guarda la sesión.
"""
import base64
import hashlib
import json
import os
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

import requests
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel

AUTH_URL = "https://iam-prod.calidda.com.pe/realms/Terceros/protocol/openid-connect/auth"
TOKEN_URL = "https://iam-prod.calidda.com.pe/realms/Terceros/protocol/openid-connect/token"
API_URL = "https://apis.calidda.com.pe/fnb/prod/api/financiamiento/lineaCredito"
CLIENT_ID = "fnb-frontend"
REDIRECT = "https://appfnb.calidda.com.pe/dashboard"
ID_ALIADO = 2149
SESION_MAX = 8 * 3600       # tope de sesión observado: 8 h desde el login
RENOVAR_ANTES = 8 * 60      # renovar el access token cuando le queden menos de 8 min
AVISO_MIN = 30              # avisar cuando falten 30 min para el tope
LIMA = timezone(timedelta(hours=-5))
H = {"origin": "https://appfnb.calidda.com.pe", "accept": "application/json"}

APP_KEY = os.environ.get("APP_KEY", "")
KEEPALIVE_KEY = os.environ.get("KEEPALIVE_KEY", "")
SUB_KEY = os.environ.get("CALIDDA_SUB_KEY", "")
SUPA_URL = os.environ.get("SUPABASE_URL", "").rstrip("/")
SUPA_KEY = os.environ.get("SUPABASE_KEY", "")
TG_TOKEN = os.environ.get("TELEGRAM_TOKEN", "")
TG_CHAT = os.environ.get("TELEGRAM_CHAT_ID", "")
ARCHIVO = "sesion.json"

if not (APP_KEY and KEEPALIVE_KEY and SUB_KEY):
    raise SystemExit("Faltan variables de entorno: APP_KEY, KEEPALIVE_KEY y CALIDDA_SUB_KEY")

SUPA_H = {"apikey": SUPA_KEY, "authorization": f"Bearer {SUPA_KEY}"}


class SesionCaida(Exception):
    pass


class ErrorRed(Exception):
    pass


# ---------------------------------------------------------------- utilidades
def claim(jwt, nombre):
    p = jwt.split(".")[1]
    p += "=" * (-len(p) % 4)
    return json.loads(base64.urlsafe_b64decode(p))[nombre]


def avisar(texto):
    if not (TG_TOKEN and TG_CHAT):
        return
    try:
        requests.post(
            f"https://api.telegram.org/bot{TG_TOKEN}/sendMessage",
            json={"chat_id": TG_CHAT, "text": texto},
            timeout=10,
        )
    except requests.RequestException:
        pass


# --------------------------------------------------------------- persistencia
def cargar():
    if SUPA_URL:
        r = requests.get(
            f"{SUPA_URL}/rest/v1/calidda_sesion",
            params={"id": "eq.1", "select": "datos"},
            headers=SUPA_H,
            timeout=15,
        )
        r.raise_for_status()
        filas = r.json()
        return filas[0]["datos"] if filas else {}
    if os.path.exists(ARCHIVO):
        with open(ARCHIVO, encoding="utf-8") as f:
            return json.load(f)
    return {}


def guardar(d):
    if SUPA_URL:
        r = requests.post(
            f"{SUPA_URL}/rest/v1/calidda_sesion",
            json={"id": 1, "datos": d},
            headers={**SUPA_H, "Prefer": "resolution=merge-duplicates"},
            timeout=15,
        )
        r.raise_for_status()
    else:
        tmp = ARCHIVO + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f)
        os.replace(tmp, ARCHIVO)


# ------------------------------------------------------------- lógica de sesión
_lock = threading.RLock()
_mem = {"d": None, "acc": None, "acc_exp": 0.0}
_pendientes = {}  # state -> (code_verifier, hora de creación)


def datos():
    with _lock:
        if _mem["d"] is None:
            _mem["d"] = cargar()
        return _mem["d"]


def aplicar_tokens(t):
    with _lock:
        d = datos()
        auth_time = claim(t["access_token"], "auth_time")
        if auth_time != d.get("auth_time"):  # login nuevo: reiniciar avisos
            d["aviso_vence"] = False
            d["aviso_caida"] = False
        d["auth_time"] = auth_time
        d["refresh_token"] = t["refresh_token"]
        d["caida"] = False
        _mem["acc"] = t["access_token"]
        _mem["acc_exp"] = time.time() + t["expires_in"]
        guardar(d)


def renovar():
    """Renueva el access token con el refresh_token."""
    with _lock:
        d = datos()
        rt = d.get("refresh_token")
        if not rt or d.get("caida"):
            raise SesionCaida()
        try:
            r = requests.post(
                TOKEN_URL,
                headers=H,
                data={"grant_type": "refresh_token", "client_id": CLIENT_ID, "refresh_token": rt},
                timeout=30,
            )
        except requests.RequestException as e:
            raise ErrorRed(str(e))
        if r.status_code == 400 and "invalid_grant" in r.text:
            d["caida"] = True
            guardar(d)
            raise SesionCaida()
        if r.status_code != 200:
            raise ErrorRed(f"HTTP {r.status_code}")
        aplicar_tokens(r.json())


def access_token():
    with _lock:
        if _mem["acc"] and time.time() < _mem["acc_exp"] - 60:
            return _mem["acc"]
        renovar()
        return _mem["acc"]


def estado():
    d = datos()
    if not d.get("refresh_token"):
        return {"estado": "sin_sesion"}
    vence = d["auth_time"] + SESION_MAX
    restante = vence - time.time()
    if d.get("caida") or restante <= 0:
        est = "caida"
    elif restante < AVISO_MIN * 60:
        est = "por_vencer"
    else:
        est = "viva"
    return {
        "estado": est,
        "vence": datetime.fromtimestamp(vence, LIMA).isoformat(timespec="minutes"),
        "restante_min": 0 if est == "caida" else max(0, int(restante // 60)),
    }


# ------------------------------------------------------------------ consulta
def llamar_api(dni, tipo, reintento=True):
    try:
        r = requests.get(
            API_URL,
            params={"numeroDocumento": dni, "tipoDocumento": tipo, "idAliado": ID_ALIADO, "canal": "FNB"},
            headers={
                **H,
                "authorization": f"Bearer {access_token()}",
                "ocp-apim-subscription-key": SUB_KEY,
            },
            timeout=30,
        )
    except requests.RequestException as e:
        raise ErrorRed(str(e))
    if r.status_code == 401:
        if reintento:
            _mem["acc_exp"] = 0.0
            return llamar_api(dni, tipo, reintento=False)
        raise SesionCaida()
    if r.status_code != 200:
        raise HTTPException(502, f"Cálidda respondió HTTP {r.status_code}")
    return r.json()


def resumen(j):
    """Solo lo que necesita la vendedora. No se devuelven correo, teléfono ni dirección."""
    d = j.get("data") or {}
    return {
        "valido": bool(j.get("valid")),
        "mensaje": j.get("message"),
        "nombre": d.get("nombre"),
        "linea_credito": d.get("lineaCredito"),
        "tiene_linea": d.get("tieneLineaCredito"),
        "segmento": d.get("segmentacionCliente"),
        "alerta_fraude": d.get("mensajeAlertaFraude") if d.get("isAlertaFraude") else None,
        "financiamiento_pendiente": d.get("messagePendingFinancing"),
        "cuota_extra": d.get("messageExtraQouta"),
    }


# ----------------------------------------------------------------------- API
app = FastAPI(title="Servicio Cálidda")


@app.exception_handler(SesionCaida)
def _sesion_caida(request, exc):
    return JSONResponse(
        {"error": "sesion_caida", "mensaje": "La sesión de Cálidda está caída. Inicia sesión desde la app."},
        status_code=503,
    )


@app.exception_handler(ErrorRed)
def _error_red(request, exc):
    return JSONResponse({"error": "sin_conexion", "mensaje": "No pude contactar a Cálidda."}, status_code=502)


def exigir_clave(x_app_key: str = Header(default="")):
    if not secrets.compare_digest(x_app_key.encode(), APP_KEY.encode()):
        raise HTTPException(401, "Clave inválida")


class Canje(BaseModel):
    code: str
    state: str


class TokenManual(BaseModel):
    refresh_token: str


@app.get("/health")
def health():
    return {"ok": True}


@app.post("/calidda/login/iniciar")
def login_iniciar(_=Depends(exigir_clave)):
    """Devuelve la URL de login que debe abrir el WebView. El code_verifier se queda en el servidor."""
    ahora = time.time()
    for st in [k for k, (_v, t) in _pendientes.items() if ahora - t > 900]:
        _pendientes.pop(st, None)
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state = secrets.token_urlsafe(16)
    _pendientes[state] = (verifier, ahora)
    params = {
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT,
        "response_type": "code",
        "response_mode": "query",
        "scope": "openid profile email",
        "state": state,
        "nonce": secrets.token_urlsafe(16),
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "prompt": "login",
    }
    return {"url": f"{AUTH_URL}?{urlencode(params)}", "state": state}


@app.post("/calidda/sesion/canjear")
def sesion_canjear(body: Canje, _=Depends(exigir_clave)):
    pendiente = _pendientes.pop(body.state, None)
    if not pendiente:
        raise HTTPException(400, "El intento de login venció. Vuelve a empezar.")
    try:
        r = requests.post(
            TOKEN_URL,
            headers=H,
            data={
                "grant_type": "authorization_code",
                "client_id": CLIENT_ID,
                "redirect_uri": REDIRECT,
                "code": body.code,
                "code_verifier": pendiente[0],
            },
            timeout=30,
        )
    except requests.RequestException as e:
        raise ErrorRed(str(e))
    if r.status_code != 200:
        raise HTTPException(400, f"Cálidda rechazó el código: {r.text[:200]}")
    aplicar_tokens(r.json())
    return estado()


@app.post("/calidda/sesion/token")
def sesion_token(body: TokenManual, _=Depends(exigir_clave)):
    """Plan B: pegar a mano un refresh_token copiado del navegador."""
    with _lock:
        d = datos()
        antes = dict(d)
        d["refresh_token"] = body.refresh_token.strip()
        d["caida"] = False
        try:
            renovar()
        except SesionCaida:
            d.clear()
            d.update(antes)
            guardar(d)
            raise HTTPException(400, "El refresh_token no sirve (vencido o inválido).")
        except ErrorRed as e:
            d.clear()
            d.update(antes)
            raise HTTPException(502, f"No pude contactar a Cálidda: {e}")
    return estado()


@app.get("/calidda/estado")
def ver_estado(_=Depends(exigir_clave)):
    return estado()


@app.get("/calidda/consulta/{dni}")
def consulta(dni: str, tipo: str = "PE2", _=Depends(exigir_clave)):
    dni = dni.strip()
    if not dni.isalnum() or len(dni) > 12:
        raise HTTPException(400, "Documento inválido")
    return resumen(llamar_api(dni, tipo))


@app.get("/keepalive")
def keepalive(key: str = ""):
    """Lo llama UptimeRobot cada 5 min: renueva el token y avisa si la sesión está por vencer o caída."""
    if not secrets.compare_digest(key.encode(), KEEPALIVE_KEY.encode()):
        raise HTTPException(401, "Clave inválida")
    d = datos()
    est = estado()
    if est["estado"] in ("sin_sesion", "caida"):
        if est["estado"] == "caida" and not d.get("aviso_caida"):
            d["aviso_caida"] = True
            guardar(d)
            avisar("🔴 La sesión de Cálidda se cayó. Abre la app e inicia sesión de nuevo (código del correo).")
        return JSONResponse(est, status_code=503)

    if time.time() >= _mem["acc_exp"] - RENOVAR_ANTES:
        try:
            renovar()
        except SesionCaida:
            return JSONResponse(estado(), status_code=503)

    est = estado()
    if est["estado"] == "por_vencer" and not d.get("aviso_vence"):
        d["aviso_vence"] = True
        guardar(d)
        avisar(f"⏰ La sesión de Cálidda vence a las {est['vence'][11:16]}. Inicia sesión de nuevo desde la app.")
    return est
