#!/usr/bin/env python3
"""
Laboratório local da Entrega 3 (Segurança da Informação).

Sobe quatro serviços de teste SOMENTE no endereço 127.0.0.1 (o próprio computador):

    porta 3021  FTP    (acesso anônimo)
    porta 3022  SSH    (servidor de teste)
    porta 8080  HTTP
    porta 8443  HTTPS  (só no modo "seguro")

Dois modos:
    --modo inseguro   configuração ruim, para ser encontrada pelo Nmap  (ANTES)
    --modo seguro     configuração corrigida                            (DEPOIS)

Nada aqui é acessível de outros computadores. Para encerrar: Ctrl+C.
"""
import argparse
import datetime
import os
import socket
import ssl
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import paramiko
from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.handlers import FTPHandler
from pyftpdlib.servers import ThreadedFTPServer

HOST = "127.0.0.1"          # somente o próprio computador
PORTA_FTP, PORTA_SSH, PORTA_HTTP, PORTA_HTTPS = 3021, 3022, 8080, 8443


def log(msg):
    print(msg, flush=True)


# ----------------------------------------------------------------- HTTP / HTTPS
PAGINA = (b"<html><head><meta charset='utf-8'><title>Laboratorio</title></head>"
          b"<body><h1>Servidor web de teste</h1></body></html>")


def criar_handler_http(seguro, usa_tls):
    class Pagina(BaseHTTPRequestHandler):
        # modo inseguro: o cabecalho "Server" mostra o software e a versao
        # modo seguro: o cabecalho "Server" simplesmente nao e enviado
        def send_response(self, code, message=None):
            if seguro:
                self.send_response_only(code, message)
                self.send_header("Date", self.date_time_string())
            else:
                super().send_response(code, message)

        def log_message(self, *args):
            pass

        def _responder(self, corpo=True):
            if seguro and not usa_tls:                       # HTTP -> redireciona para HTTPS
                self.send_response(301)
                self.send_header("Location", f"https://{HOST}:{PORTA_HTTPS}/")
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(PAGINA)))
                self.end_headers()
                if corpo:
                    self.wfile.write(PAGINA)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(PAGINA)))
            if seguro and usa_tls:                           # HSTS
                self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.end_headers()
            if corpo:
                self.wfile.write(PAGINA)

        def do_GET(self):
            self._responder(True)

        def do_HEAD(self):
            self._responder(False)

    return Pagina


def gerar_certificado(pasta):
    """Gera um certificado AUTOASSINADO (serve só para o laboratório)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    import ipaddress

    chave = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nome = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    agora = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(nome).issuer_name(nome)
            .public_key(chave.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(agora - datetime.timedelta(days=1))
            .not_valid_after(agora + datetime.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address(HOST))]), False)
            .sign(chave, hashes.SHA256()))
    caminho_cert = os.path.join(pasta, "cert.pem")
    caminho_chave = os.path.join(pasta, "chave.pem")
    with open(caminho_cert, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(caminho_chave, "wb") as f:
        f.write(chave.private_bytes(serialization.Encoding.PEM,
                                    serialization.PrivateFormat.TraditionalOpenSSL,
                                    serialization.NoEncryption()))
    return caminho_cert, caminho_chave


def iniciar_http(seguro):
    srv = ThreadingHTTPServer((HOST, PORTA_HTTP), criar_handler_http(seguro, usa_tls=False))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    log(f"[HTTP ] ouvindo em {HOST}:{PORTA_HTTP}" + ("  (redireciona para HTTPS)" if seguro else ""))


def iniciar_https(pasta):
    cert, chave = gerar_certificado(pasta)
    srv = ThreadingHTTPServer((HOST, PORTA_HTTPS), criar_handler_http(True, usa_tls=True))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, chave)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    log(f"[HTTPS] ouvindo em {HOST}:{PORTA_HTTPS}  (TLS 1.2+, HSTS ativo)")


# ----------------------------------------------------------------------- FTP
def iniciar_ftp(pasta):
    publica = os.path.join(pasta, "ftp_publico")
    os.makedirs(publica, exist_ok=True)
    with open(os.path.join(publica, "leiame.txt"), "w", encoding="utf-8") as f:
        f.write("arquivo de teste do laboratorio\n")
    auth = DummyAuthorizer()
    auth.add_anonymous(publica)                     # login anonimo (inseguro de proposito)
    handler = FTPHandler
    handler.authorizer = auth
    srv = ThreadedFTPServer((HOST, PORTA_FTP), handler)
    threading.Thread(target=srv.serve_forever, kwargs={"handle_exit": False}, daemon=True).start()
    log(f"[FTP  ] ouvindo em {HOST}:{PORTA_FTP}  (login anonimo, sem criptografia)")


# ----------------------------------------------------------------------- SSH
class InterfaceSSH(paramiko.ServerInterface):
    def __init__(self, metodos):
        self.metodos = metodos

    def get_allowed_auths(self, username):
        return self.metodos

    def check_auth_password(self, username, password):
        return paramiko.AUTH_FAILED                 # servidor de teste: nunca autentica ninguem

    def check_auth_publickey(self, username, key):
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED


def _restringir(opcoes, atributo, desejados):
    atuais = getattr(opcoes, atributo)
    novos = tuple(x for x in desejados if x in atuais)
    if novos:
        setattr(opcoes, atributo, novos)


def atender_ssh(conexao, chave_host, seguro):
    t = None
    try:
        t = paramiko.Transport(conexao)
        t.add_server_key(chave_host)
        if seguro:                                  # algoritmos modernos apenas
            o = t.get_security_options()
            _restringir(o, "kex", ("curve25519-sha256", "curve25519-sha256@libssh.org",
                                   "ecdh-sha2-nistp256", "diffie-hellman-group16-sha512"))
            _restringir(o, "ciphers", ("aes256-gcm@openssh.com", "aes128-gcm@openssh.com",
                                       "aes256-ctr", "aes128-ctr"))
            _restringir(o, "digests", ("hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com",
                                       "hmac-sha2-256", "hmac-sha2-512"))
            _restringir(o, "key_types", ("rsa-sha2-512", "rsa-sha2-256"))
        metodos = "publickey" if seguro else "password,publickey"
        t.start_server(server=InterfaceSSH(metodos))
        t.join(8)
    except Exception:
        pass
    finally:
        try:
            if t:
                t.close()
        except Exception:
            pass


def iniciar_ssh(seguro):
    chave_host = paramiko.RSAKey.generate(2048)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((HOST, PORTA_SSH))
    sock.listen(50)

    def aceitar():
        while True:
            try:
                conn, _ = sock.accept()
            except OSError:
                return
            threading.Thread(target=atender_ssh, args=(conn, chave_host, seguro), daemon=True).start()

    threading.Thread(target=aceitar, daemon=True).start()
    log(f"[SSH  ] ouvindo em {HOST}:{PORTA_SSH}  (autenticacao: "
        + ("somente chave publica)" if seguro else "senha e chave publica)"))


# ---------------------------------------------------------------------- main
def verificar_portas():
    ocupadas = []
    for porta in (PORTA_FTP, PORTA_SSH, PORTA_HTTP, PORTA_HTTPS):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex((HOST, porta)) == 0:
                ocupadas.append(porta)
    if ocupadas:
        log("ERRO: estas portas ja estao em uso neste computador: " + ", ".join(map(str, ocupadas)))
        log("Feche o programa que as usa (ou o laboratorio anterior) e tente de novo.")
        sys.exit(1)


def main():
    ap = argparse.ArgumentParser(description="Laboratorio local da Entrega 3")
    ap.add_argument("--modo", choices=["inseguro", "seguro"], default="inseguro")
    modo = ap.parse_args().modo
    seguro = modo == "seguro"
    verificar_portas()

    with tempfile.TemporaryDirectory() as pasta:
        log(f"=== Laboratorio no modo {modo.upper()} (somente {HOST}) ===")
        iniciar_ssh(seguro)
        iniciar_http(seguro)
        if seguro:
            iniciar_https(pasta)                   # FTP e removido no modo seguro
        else:
            iniciar_ftp(pasta)
        log("Pronto. Deixe esta janela aberta. Para encerrar: Ctrl+C")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            log("\nEncerrando laboratorio.")


if __name__ == "__main__":
    sys.exit(main())
