"""iCam: камера телефона как веб-камера ПК.

Телефон открывает HTTPS-страницу и шлёт видео по WebRTC, сервер декодирует его
и выводит в виртуальную камеру Windows (драйвер OBS Virtual Camera).
"""

import argparse
import asyncio
import datetime
import hmac
import io
import ipaddress
import logging
import logging.handlers
import os
import secrets
import ssl
import sys
import threading
import time
from pathlib import Path

import ifaddr
import numpy as np
import pyvirtualcam
import segno
from aiohttp import web
from aiortc import RTCConfiguration, RTCPeerConnection, RTCSessionDescription
from aiortc.mediastreams import MediaStreamError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from PIL import Image

ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "static"
DATA = ROOT / "data"  # ключ доступа и сертификат, в git не попадает

PRIVATE_NETS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")
STALE_AFTER = 2.0  # сек без кадров, после которых картинка гаснет
CAMERA_RETRY = 5.0  # сек между попытками открыть виртуальную камеру

log = logging.getLogger("icam")
trace = logging.getLogger("icam.phone")  # подключения телефона, data/phone.log


# ---------- сеть, ключ, сертификат ----------

def lan_ips() -> list[str]:
    """IPv4-адреса ПК: сначала домашняя сеть, VPN и прочее в конце."""
    found = set()
    for adapter in ifaddr.get_adapters():
        for ip in adapter.ips:
            if ip.is_IPv4:
                addr = ipaddress.ip_address(ip.ip)
                if not (addr.is_loopback or addr.is_link_local):
                    found.add(addr)

    def rank(addr):
        if addr in ipaddress.ip_network("192.168.0.0/16"):
            return 0
        return 1 if addr.is_private else 2

    return [str(a) for a in sorted(found, key=lambda a: (rank(a), a))]


def load_token() -> str:
    path = DATA / "token.txt"
    if path.exists():
        token = path.read_text("utf-8").strip()
        if token:
            return token
    token = secrets.token_urlsafe(9)
    path.write_text(token, "utf-8")
    return token


def write_pair(name: str, cert: x509.Certificate, key: ec.EllipticCurvePrivateKey) -> None:
    (DATA / f"{name}-key.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (DATA / f"{name}.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def ensure_ca(ips: list[str]) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
    """Свой центр сертификации: его корень ставят на телефон, чтобы работала PWA.

    Name constraints разрешают ему только локальные адреса: даже при утечке ключа
    им нельзя подделать обычный сайт.
    """
    cert_path, key_path = DATA / "ca.pem", DATA / "ca-key.pem"
    now = datetime.datetime.now(datetime.timezone.utc)
    if cert_path.exists() and key_path.exists():
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        if cert.not_valid_after_utc > now + datetime.timedelta(days=400):
            return cert, serialization.load_pem_private_key(key_path.read_bytes(), None)

    networks = [ipaddress.ip_network(n) for n in PRIVATE_NETS]
    for ip in map(ipaddress.ip_address, ips):  # адреса VPN вне частных диапазонов
        if not any(ip in net for net in networks):
            networks.append(ipaddress.ip_network(ip))
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "iCam Local CA")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.NameConstraints(
                [x509.DNSName("localhost"), *(x509.IPAddress(net) for net in networks)], None
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    write_pair("ca", cert, key)
    return cert, key


def ensure_cert(ips: list[str]) -> tuple[Path, Path]:
    """Сертификат сервера. Перевыпускается при смене IP, центра или скором истечении."""
    ca, ca_key = ensure_ca(ips)
    cert_path, key_path = DATA / "server.pem", DATA / "server-key.pem"
    now = datetime.datetime.now(datetime.timezone.utc)

    # Адрес вне ограничений центра сделал бы недействительным весь сертификат
    limits = ca.extensions.get_extension_for_class(x509.NameConstraints).value
    allowed = [n.value for n in limits.permitted_subtrees if isinstance(n, x509.IPAddress)]
    wanted = {
        ip
        for ip in map(ipaddress.ip_address, [*ips, "127.0.0.1"])
        if any(ip in net for net in allowed)
    }

    if cert_path.exists() and key_path.exists():
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        aki = cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
        ski = x509.SubjectKeyIdentifier.from_public_key(ca.public_key())
        if (
            cert.not_valid_after_utc > now + datetime.timedelta(days=7)
            and wanted <= set(san.get_values_for_type(x509.IPAddress))
            and aki.key_identifier == ski.digest
        ):
            return cert_path, key_path

    key = ec.generate_private_key(ec.SECP256R1())
    alt_names = [x509.DNSName("localhost"), *(x509.IPAddress(ip) for ip in sorted(wanted))]
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "iCam")]))
        .issuer_name(ca.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=390))
        .add_extension(x509.SubjectAlternativeName(alt_names), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    write_pair("server", cert, key)
    return cert_path, key_path


# ---------- видео ----------

def compose(frame, width: int, height: int, fill: bool, mirror: bool) -> np.ndarray:
    """Вписать кадр в размер камеры: с полями (fill=False) или с обрезкой."""
    pick = max if fill else min
    scale = pick(width / frame.width, height / frame.height)
    w = max(2, round(frame.width * scale / 2) * 2)
    h = max(2, round(frame.height * scale / 2) * 2)
    img = frame.reformat(width=w, height=h, format="rgb24").to_ndarray()

    if w > width:
        x = (w - width) // 2
        img = img[:, x : x + width]
    if h > height:
        y = (h - height) // 2
        img = img[y : y + height]
    if mirror:
        img = img[:, ::-1]

    h, w = img.shape[:2]
    if (w, h) == (width, height):
        return np.ascontiguousarray(img)
    canvas = np.zeros((height, width, 3), np.uint8)
    y, x = (height - h) // 2, (width - w) // 2
    canvas[y : y + h, x : x + w] = img
    return canvas


class CameraOutput(threading.Thread):
    """Берёт последний кадр телефона и с постоянной частотой шлёт в виртуальную камеру."""

    def __init__(self, width: int, height: int, fps: int):
        super().__init__(daemon=True)
        self.width, self.height, self.fps = width, height, fps
        self.fill = False
        self.mirror = False
        self.device: str | None = None
        self.error: str | None = None
        self.source_size: tuple[int, int] | None = None
        self.blank = np.zeros((height, width, 3), np.uint8)
        self.output = self.blank
        self._latest = None  # (кадр, время получения)
        self._halt = threading.Event()

    def push(self, frame) -> None:
        self._latest = (frame, time.monotonic())
        self.source_size = (frame.width, frame.height)

    def clear(self) -> None:
        self._latest = None
        self.source_size = None

    @property
    def live(self) -> bool:
        latest = self._latest
        return latest is not None and time.monotonic() - latest[1] < STALE_AFTER

    def stop(self) -> None:
        self._halt.set()

    def run(self) -> None:
        cam = None
        retry_at = 0.0
        done = None  # что уже обработано: (latest, fill, mirror)
        next_tick = time.monotonic()
        while not self._halt.is_set():
            if cam is None and time.monotonic() >= retry_at:
                cam = self._open()
                retry_at = time.monotonic() + CAMERA_RETRY

            latest, fill, mirror = self._latest, self.fill, self.mirror
            if latest is not None and time.monotonic() - latest[1] < STALE_AFTER:
                if done is None or done[0] is not latest or done[1:] != (fill, mirror):
                    try:
                        self.output = compose(latest[0], self.width, self.height, fill, mirror)
                    except Exception:
                        log.exception("Не удалось обработать кадр")
                    done = (latest, fill, mirror)
            else:
                self.output = self.blank
                done = None

            if cam is not None:
                try:
                    cam.send(self.output)
                except Exception as exc:
                    log.warning("Виртуальная камера отвалилась: %s", exc)
                    self.device, self.error = None, str(exc)
                    cam.close()
                    cam = None

            next_tick = max(next_tick + 1 / self.fps, time.monotonic())
            self._halt.wait(max(0.0, next_tick - time.monotonic()))
        if cam is not None:
            cam.close()

    def _open(self):
        try:
            cam = pyvirtualcam.Camera(self.width, self.height, self.fps)
        except Exception as exc:
            if self.error is None:
                log.warning("Виртуальная камера недоступна: %s", str(exc).strip())
            self.error = str(exc).strip() or "неизвестная ошибка"
            return None
        self.device, self.error = cam.device, None
        log.info("Виртуальная камера готова: %s", cam.device)
        return cam


# ---------- веб ----------

class Hub:
    def __init__(self, camera: CameraOutput, token: str, urls: list[str]):
        self.camera = camera
        self.token = token
        self.urls = urls
        self.pc: RTCPeerConnection | None = None
        self.tasks: set[asyncio.Task] = set()

    def check(self, request: web.Request) -> None:
        given = request.headers.get("X-Key", "")
        if not hmac.compare_digest(given.encode(), self.token.encode()):
            raise web.HTTPForbidden(text="Неверный ключ. Отсканируйте QR-код заново.")

    async def receive(self, pc: RTCPeerConnection, track) -> None:
        try:
            while True:
                frame = await track.recv()
                if self.pc is pc:
                    self.camera.push(frame)
        except MediaStreamError:
            pass

    async def drop(self, pc: RTCPeerConnection) -> None:
        if self.pc is pc:
            self.pc = None
            self.camera.clear()
            log.info("Телефон отключился")
        await pc.close()

    async def offer(self, request: web.Request) -> web.Response:
        self.check(request)
        try:
            body = await request.json()
            desc = RTCSessionDescription(sdp=body["sdp"], type=body["type"])
        except (ValueError, KeyError, TypeError):
            raise web.HTTPBadRequest(text="Некорректный запрос")

        pc = RTCPeerConnection(RTCConfiguration(iceServers=[]))

        @pc.on("track")
        def on_track(track):
            if track.kind == "video":
                task = asyncio.ensure_future(self.receive(pc, track))
                self.tasks.add(task)
                task.add_done_callback(self.tasks.discard)

        @pc.on("connectionstatechange")
        async def on_state():
            if pc.connectionState == "connected":
                log.info("Телефон подключён")
            elif pc.connectionState in ("failed", "closed"):
                await self.drop(pc)

        try:
            await pc.setRemoteDescription(desc)
            await pc.setLocalDescription(await pc.createAnswer())
        except Exception:
            log.exception("Не удалось договориться о соединении")
            await pc.close()
            raise web.HTTPBadRequest(text="Не удалось установить соединение")

        # Новый телефон вытесняет предыдущий
        previous, self.pc = self.pc, pc
        if previous is not None:
            await previous.close()
        return web.json_response(
            {"sdp": pc.localDescription.sdp, "type": pc.localDescription.type}
        )

    async def settings(self, request: web.Request) -> web.Response:
        self.check(request)
        try:
            body = await request.json()
            fill, mirror = bool(body["fill"]), bool(body["mirror"])
        except (ValueError, KeyError, TypeError):
            raise web.HTTPBadRequest(text="Некорректный запрос")
        self.camera.fill, self.camera.mirror = fill, mirror
        return web.json_response({"ok": True})

    async def status(self, request: web.Request) -> web.Response:
        cam = self.camera
        return web.json_response(
            {
                "live": cam.live,
                "source": cam.source_size,
                "output": [cam.width, cam.height, cam.fps],
                "device": cam.device,
                "error": cam.error,
                "urls": self.urls,
            }
        )

    async def preview(self, request: web.Request) -> web.Response:
        output = self.camera.output

        def encode() -> bytes:
            image = Image.fromarray(output)
            image.thumbnail((960, 960))
            buf = io.BytesIO()
            image.save(buf, "JPEG", quality=75)
            return buf.getvalue()

        return web.Response(
            body=await asyncio.to_thread(encode),
            content_type="image/jpeg",
            headers={"Cache-Control": "no-store"},
        )

    async def qr(self, request: web.Request) -> web.Response:
        try:
            url = self.urls[int(request.query.get("i", 0))]
        except (ValueError, IndexError):
            raise web.HTTPNotFound()
        buf = io.BytesIO()
        segno.make(url, error="m", micro=False).save(
            buf, kind="svg", scale=8, border=4, light="#fff", omitsize=True
        )
        return web.Response(
            body=buf.getvalue(),
            content_type="image/svg+xml",
            headers={"Cache-Control": "no-store"},
        )


    async def manifest(self, request: web.Request) -> web.Response:
        # start_url несёт ключ: у установленного на iOS приложения своё хранилище
        key = request.query.get("k", "")
        if not hmac.compare_digest(key.encode(), self.token.encode()):
            raise web.HTTPForbidden()
        icon = {"type": "image/png", "purpose": "any"}
        body = {
            "id": "/",
            "name": "iCam",
            "short_name": "iCam",
            "description": "Камера телефона как веб-камера ПК",
            "lang": "ru",
            "start_url": f"/?k={self.token}",
            "scope": "/",
            "display": "standalone",
            "background_color": "#000000",
            "theme_color": "#000000",
            "icons": [
                {**icon, "src": "/icons/192.png", "sizes": "192x192"},
                {**icon, "src": "/icons/512.png", "sizes": "512x512"},
                {**icon, "src": "/icons/512.png", "sizes": "512x512", "purpose": "maskable"},
            ],
        }
        return web.json_response(
            body,
            content_type="application/manifest+json",
            headers={"Cache-Control": "no-store"},
        )


def page(name: str):
    async def handler(request: web.Request) -> web.FileResponse:
        return web.FileResponse(STATIC / name, headers={"Cache-Control": "no-cache"})

    return handler


async def ca_cert(request: web.Request) -> web.Response:
    """Корневой сертификат (без закрытого ключа) для установки на телефон."""
    cert = x509.load_pem_x509_certificate((DATA / "ca.pem").read_bytes())
    return web.Response(
        body=cert.public_bytes(serialization.Encoding.DER),
        content_type="application/x-x509-ca-cert",
        headers={"Content-Disposition": 'attachment; filename="icam-ca.crt"'},
    )


@web.middleware
async def trace_requests(request: web.Request, handler):
    status = 500
    try:
        response = await handler(request)
        status = response.status
        return response
    except web.HTTPException as exc:
        status = exc.status
        raise
    finally:
        # Адрес без параметров: в них ключ доступа
        agent = request.headers.get("User-Agent", "")[:160]
        trace.info("%s %s %s %s | %s", request.remote, request.method, request.path, status, agent)


@web.middleware
async def local_only(request: web.Request, handler):
    """Панель показывает ключ, поэтому отвечает только на обращения к localhost."""
    if request.url.host not in ("localhost", "127.0.0.1"):
        raise web.HTTPForbidden()
    return await handler(request)


def print_qr(url: str) -> None:
    buf = io.StringIO()
    segno.make(url, error="l", micro=False).terminal(buf, compact=True, border=3)
    color, reset = "", ""
    if sys.stdout.isatty():
        os.system("")  # включает ANSI-цвета в старой консоли Windows
        # Цвета заданы явно: в светлой теме терминала код иначе выйдет инвертированным
        color, reset = "\x1b[38;2;255;255;255;48;2;0;0;0m", "\x1b[0m"
    for line in buf.getvalue().splitlines():
        print(f"  {color}{line}{reset}")


async def serve(args) -> None:
    DATA.mkdir(exist_ok=True)
    ips = lan_ips()
    if not ips:
        sys.exit("Не найдено ни одного сетевого адреса. ПК подключён к сети?")
    token = load_token()
    urls = [f"https://{ip}:{args.port}/?k={token}" for ip in ips]

    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(*ensure_cert(ips))

    camera = CameraOutput(args.width, args.height, args.fps)
    hub = Hub(camera, token, urls)

    handler = logging.handlers.RotatingFileHandler(
        DATA / "phone.log", maxBytes=1_000_000, backupCount=1, encoding="utf-8", delay=True
    )
    handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
    trace.addHandler(handler)
    trace.propagate = False
    # «TLS» без запроса следом означает, что телефон отверг сертификат
    tls.sni_callback = lambda *_: trace.info("TLS")

    phone = web.Application(middlewares=[trace_requests])
    phone.router.add_get("/", page("phone.html"))
    phone.router.add_get("/sw.js", page("sw.js"))
    phone.router.add_get("/manifest.webmanifest", hub.manifest)
    phone.router.add_get("/ca.crt", ca_cert)
    phone.router.add_static("/icons", STATIC / "icons")
    phone.router.add_post("/offer", hub.offer)
    phone.router.add_post("/settings", hub.settings)

    panel = web.Application(middlewares=[local_only])
    panel.router.add_get("/", page("panel.html"))
    panel.router.add_get("/status", hub.status)
    panel.router.add_get("/preview.jpg", hub.preview)
    panel.router.add_get("/qr.svg", hub.qr)

    runners = [web.AppRunner(phone, access_log=None), web.AppRunner(panel, access_log=None)]
    for runner in runners:
        await runner.setup()
    try:
        await web.TCPSite(runners[0], "0.0.0.0", args.port, ssl_context=tls).start()
        await web.TCPSite(runners[1], "127.0.0.1", args.panel_port).start()
    except OSError as exc:
        for runner in runners:
            await runner.cleanup()
        sys.exit(f"Порт занят (сервер уже запущен?): {exc}")

    print("\n  Отсканируйте камерой телефона (телефон и ПК в одной сети):\n")
    print_qr(urls[0])
    print(f"\n  Адрес для телефона:  {urls[0]}")
    print(f"  Панель на ПК с QR:   http://localhost:{args.panel_port}/")
    print("  Остановить:          Ctrl+C\n", flush=True)
    camera.start()

    try:
        await asyncio.Event().wait()
    finally:
        if hub.pc is not None:
            await hub.pc.close()
        camera.stop()
        camera.join(2)
        for runner in runners:
            await runner.cleanup()


def main() -> None:
    parser = argparse.ArgumentParser(description="Камера телефона как веб-камера ПК")
    parser.add_argument("--port", type=int, default=8444, help="HTTPS-порт для телефона")
    parser.add_argument("--panel-port", type=int, default=8080, help="порт панели на ПК")
    parser.add_argument("--width", type=int, default=1280)
    parser.add_argument("--height", type=int, default=720)
    parser.add_argument("--fps", type=int, default=30)
    args = parser.parse_args()

    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(message)s", datefmt="%H:%M:%S")
    log.setLevel(logging.INFO)
    try:
        asyncio.run(serve(args))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
