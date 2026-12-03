#!/usr/bin/env python3
"""
Entrega 3 - Varredura de portas e servicos.

Um unico comando faz tudo:
    python rodar_tudo.py

  1) sobe o laboratorio INSEGURO e roda o Nmap  (ANTES)
  2) sobe o laboratorio SEGURO   e roda o Nmap  (DEPOIS)
  3) salva as saidas em  evidencias/antes  e  evidencias/depois
  4) gera  evidencias/RESUMO.md  com a comparacao

Opcao:  --pausar   espera voce apertar ENTER entre as etapas (bom para gravar video)

Tudo acontece somente neste computador (127.0.0.1).
"""
import argparse
import datetime
import os
import re
import shutil
import socket
import subprocess
import sys
import time

RAIZ = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.join(RAIZ, "lab", "lab.py")
EVID = os.path.join(RAIZ, "evidencias")
ALVO = "127.0.0.1"
FAIXA = "3010-3099,8080,8443"          # faixa de portas do laboratorio
PORTAS_LAB = (3021, 3022, 8080, 8443)

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def titulo(txt):
    print("\n" + "=" * 70 + f"\n{txt}\n" + "=" * 70, flush=True)


def achar_nmap():
    caminho = shutil.which("nmap")
    if caminho:
        return caminho
    for c in (r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe",
              "/usr/local/bin/nmap", "/opt/homebrew/bin/nmap"):
        if os.path.exists(c):
            return c
    return None


def checar_requisitos():
    nmap = achar_nmap()
    if not nmap:
        print("ERRO: o Nmap nao foi encontrado.\n"
              "  Instale em https://nmap.org/download  (Windows: baixe o instalador e marque a opcao de PATH)\n"
              "  Linux: sudo apt install nmap     Mac: brew install nmap\n"
              "  Depois FECHE e ABRA o terminal do VS Code e rode de novo.")
        sys.exit(1)
    try:
        import paramiko  # noqa: F401
        import pyftpdlib  # noqa: F401
    except ImportError:
        print("ERRO: faltam bibliotecas Python. Rode:  pip install -r requirements.txt\n"
              "  (se 'pip' nao funcionar, tente:  python -m pip install -r requirements.txt)")
        sys.exit(1)
    return nmap


def porta_aberta(porta):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((ALVO, porta)) == 0


def subir_lab(modo, pasta):
    os.makedirs(pasta, exist_ok=True)
    log_path = os.path.join(pasta, f"lab_{modo}.log")
    log = open(log_path, "w", encoding="utf-8")
    proc = subprocess.Popen([sys.executable, "-u", LAB, "--modo", modo], stdout=log, stderr=subprocess.STDOUT,
                            env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    esperados = (3022, 8080) if modo == "inseguro" else (3022, 8080, 8443)
    limite = time.time() + 30
    while time.time() < limite:
        if proc.poll() is not None:
            break
        if all(porta_aberta(p) for p in esperados):
            time.sleep(0.5)
            print(open(log_path, encoding="utf-8", errors="replace").read().strip())
            return proc
        time.sleep(0.5)
    log.flush()
    print("ERRO ao subir o laboratorio:\n" + open(log_path, encoding="utf-8", errors="replace").read())
    parar_lab(proc)
    sys.exit(1)


def parar_lab(proc):
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()


def rodar_nmap(nmap, descricao, args, arquivo, timeout=300):
    print(f"\n--- {descricao}", flush=True)
    cmd = [nmap] + args + ["-oN", arquivo, ALVO]
    print("$ nmap " + " ".join(args) + f" {ALVO}", flush=True)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace")
        if r.returncode != 0 or not os.path.exists(arquivo):
            with open(arquivo, "w", encoding="utf-8") as f:
                f.write("Este teste nao pode ser executado neste computador.\n" + (r.stdout or "") + (r.stderr or ""))
    except subprocess.TimeoutExpired:
        with open(arquivo, "w", encoding="utf-8") as f:
            f.write(f"Teste interrompido apos {timeout}s (tempo limite).\n")
    conteudo = open(arquivo, encoding="utf-8", errors="replace").read()
    print("\n".join(l for l in conteudo.splitlines() if l.strip()), flush=True)


def varreduras(nmap, pasta):
    os.makedirs(pasta, exist_ok=True)
    p = lambda nome: os.path.join(pasta, nome)  # noqa: E731
    rodar_nmap(nmap, "1/6 Descoberta de portas abertas (faixa do laboratorio)",
               ["-Pn", "-sT", "-T4", "-p", FAIXA], p("01_portas.txt"))
    rodar_nmap(nmap, "2/6 Servicos e versoes (FTP e SSH)",
               ["-Pn", "-sT", "-sV", "-p", "3021,3022"], p("02_servicos.txt"))
    rodar_nmap(nmap, "3/6 SSH: algoritmos e metodos de autenticacao",
               ["-Pn", "-sT", "-sV", "-p", "3022", "--script", "ssh2-enum-algos,ssh-auth-methods"], p("03_ssh.txt"))
    rodar_nmap(nmap, "4/6 FTP: login anonimo?",
               ["-Pn", "-sT", "-sV", "-p", "3021", "--script", "ftp-anon"], p("04_ftp.txt"))
    rodar_nmap(nmap, "5/6 Web: cabecalhos HTTP/HTTPS",
               ["-Pn", "-sT", "-p", "8080,8443", "--script", "http-headers"], p("05_http.txt"))
    rodar_nmap(nmap, "6/6 UDP (20 portas mais comuns; pode exigir administrador)",
               ["-Pn", "-sU", "--top-ports", "20", "-T4", "--max-retries", "1"], p("06_udp.txt"), timeout=180)


# ------------------------------------------------------------------ resumo
def ler(pasta, nome):
    try:
        return open(os.path.join(pasta, nome), encoding="utf-8", errors="replace").read()
    except OSError:
        return ""


def estado_porta(texto, porta):
    m = re.search(rf"^{porta}/tcp\s+(\S+)", texto, re.M)
    return "ABERTA" if m and m.group(1) == "open" else "fechada"


def metodos_ssh(texto):
    m = re.search(r"Supported authentication methods:\s*\n((?:\|[ _]+\S+\n?)+)", texto)
    if not m:
        return "?"
    return ", ".join(re.findall(r"\|[ _]+(\S+)", m.group(1)))


def gerar_resumo(antes, depois):
    a = {n: ler(antes, n) for n in ("01_portas.txt", "03_ssh.txt", "04_ftp.txt", "05_http.txt")}
    d = {n: ler(depois, n) for n in ("01_portas.txt", "03_ssh.txt", "04_ftp.txt", "05_http.txt")}
    legados = ("hmac-sha1", "hmac-md5", "3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc")
    leg_a = [x for x in legados if x in a["03_ssh.txt"]]
    leg_d = [x for x in legados if x in d["03_ssh.txt"]]
    srv = re.search(r"Server: (.+)", a["05_http.txt"])
    ftp_anon = "login anonimo PERMITIDO" if "Anonymous FTP login allowed" in a["04_ftp.txt"] else "sem login anonimo"
    hsts = "HSTS ativo" if "Strict-Transport-Security" in d["05_http.txt"] else "sem HSTS"
    redir = "redireciona para HTTPS" if "Location: https" in d["05_http.txt"] else "nao redireciona"

    linhas = [
        "# Resumo da execucao",
        f"Gerado em {datetime.datetime.now():%d/%m/%Y %H:%M} (alvo: {ALVO}, somente este computador)",
        "",
        "| Porta | Servico | ANTES | DEPOIS |",
        "|---|---|---|---|",
        f"| 3021 | FTP | {estado_porta(a['01_portas.txt'], 3021)} - {ftp_anon} | {estado_porta(d['01_portas.txt'], 3021)} (servico removido) |",
        f"| 3022 | SSH | {estado_porta(a['01_portas.txt'], 3022)} - autenticacao: {metodos_ssh(a['03_ssh.txt'])} | {estado_porta(d['01_portas.txt'], 3022)} - autenticacao: {metodos_ssh(d['03_ssh.txt'])} |",
        f"| 8080 | HTTP | {estado_porta(a['01_portas.txt'], 8080)} - sem criptografia; cabecalho Server: {srv.group(1).strip() if srv else 'n/d'} | {estado_porta(d['01_portas.txt'], 8080)} - {redir}; Server oculto |",
        f"| 8443 | HTTPS | {estado_porta(a['01_portas.txt'], 8443)} | {estado_porta(d['01_portas.txt'], 8443)} - {hsts} |",
        "",
        f"Algoritmos SSH legados oferecidos ANTES: {', '.join(leg_a) or 'nenhum'}",
        f"Algoritmos SSH legados oferecidos DEPOIS: {', '.join(leg_d) or 'nenhum'}",
        "",
        "Arquivos completos: evidencias/antes e evidencias/depois",
    ]
    texto = "\n".join(linhas) + "\n"
    with open(os.path.join(EVID, "RESUMO.md"), "w", encoding="utf-8") as f:
        f.write(texto)
    return texto


def pausar(ativo, msg):
    if ativo:
        input(f"\n>>> {msg} (aperte ENTER) ")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pausar", action="store_true", help="espera ENTER entre as etapas")
    args = ap.parse_args()
    nmap = checar_requisitos()

    titulo("PASSO 1/2 - ANTES: laboratorio com configuracao INSEGURA")
    proc = subir_lab("inseguro", os.path.join(EVID, "antes"))
    try:
        pausar(args.pausar, "Laboratorio no ar. Pronto para varrer com o Nmap")
        varreduras(nmap, os.path.join(EVID, "antes"))
    finally:
        parar_lab(proc)
    pausar(args.pausar, "Etapa ANTES concluida. Proxima: aplicar as correcoes")

    titulo("PASSO 2/2 - DEPOIS: laboratorio com as CORRECOES aplicadas")
    proc = subir_lab("seguro", os.path.join(EVID, "depois"))
    try:
        pausar(args.pausar, "Laboratorio corrigido no ar. Pronto para varrer de novo")
        varreduras(nmap, os.path.join(EVID, "depois"))
    finally:
        parar_lab(proc)

    titulo("RESUMO: ANTES x DEPOIS")
    print(gerar_resumo(os.path.join(EVID, "antes"), os.path.join(EVID, "depois")))
    print("Pronto! Veja a pasta 'evidencias'.")


if __name__ == "__main__":
    main()
