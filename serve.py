#!/usr/bin/env python3
"""実機スマホから getUserMedia を試すための https 静的サーバ。標準ライブラリ + openssl のみ。

  python3 serve.py            # https://<このMacのLAN IP>:8443/probe.html
  python3 serve.py 9000       # ポート指定

初回は自己署名証明書を .cert/ に作る。スマホ側では証明書の警告が出るので
「詳細」→「このWebサイトを閲覧」で進めてね（https スキームなら secure context は成立する）。
"""
import http.server, ssl, socket, subprocess, sys, os, pathlib

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8443
HERE = pathlib.Path(__file__).resolve().parent
CERT_DIR = HERE / ".cert"
CERT, KEY = CERT_DIR / "cert.pem", CERT_DIR / "key.pem"


def lan_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))          # 送信はしない。経路選択でローカルIPを引くだけ
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def ensure_cert(ip: str) -> None:
    if CERT.exists() and KEY.exists():
        return
    CERT_DIR.mkdir(exist_ok=True)
    san = f"subjectAltName=DNS:localhost,IP:127.0.0.1,IP:{ip}"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "825",
         "-keyout", str(KEY), "-out", str(CERT),
         "-subj", "/CN=media-vlog-probe", "-addext", san],
        check=True, capture_output=True,
    )
    print(f"自己署名証明書を作ったよ: {CERT_DIR}")


class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=str(HERE), **kw)

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()


def main() -> None:
    ip = lan_ip()
    ensure_cert(ip)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=CERT, keyfile=KEY)
    httpd = http.server.ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    print(f"\n  Mac  : https://localhost:{PORT}/probe.html")
    print(f"  スマホ: https://{ip}:{PORT}/probe.html   （同じ Wi-Fi につないでね）\n")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n止めたよ")


if __name__ == "__main__":
    main()
