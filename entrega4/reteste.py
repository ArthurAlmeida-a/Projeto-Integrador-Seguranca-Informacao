"""Executa os testes ANTES e DEPOIS e imprime as evidências."""
import os
import re
import secrets
import sqlite3

os.environ.setdefault("SECRET_KEY", secrets.token_hex(32))

import app_corrigido as depois
import app_vulneravel as antes

PAYLOAD = "admin' --"  # injeção: comenta a checagem de senha
SENHA_OK = "Senha@Forte123"


def ler(arquivo):
    with open(os.path.join(os.path.dirname(__file__), arquivo), encoding="utf-8") as f:
        return f.read()


def resultado(nome, passou):
    print(f"  [{'OK ' if passou else 'FALHA'}] {nome}")


def rodar(modulo, rotulo):
    print(f"\n=== {rotulo} ===")
    modulo.init_db()
    c = modulo.app.test_client()

    r = c.post("/login", data={"username": "admin", "password": SENHA_OK})
    print(f"  Login legítimo: HTTP {r.status_code}")
    r = c.post("/login", data={"username": "admin", "password": "errada"})
    print(f"  Senha errada:   HTTP {r.status_code}")

    r = c.post("/login", data={"username": PAYLOAD, "password": "qualquer"})
    print(f"  Achado 1 - SQL Injection ({PAYLOAD!r}): HTTP {r.status_code}")
    sqli_bloqueada = r.status_code == 401

    con = sqlite3.connect(modulo.DB)
    guardado = con.execute("SELECT password FROM users").fetchone()[0]
    con.close()
    print(f"  Achado 2 - senha armazenada: {guardado[:45]}...")
    hash_forte = guardado.startswith(("scrypt:", "pbkdf2:", "$argon2", "$2b$"))

    segredo_ok = modulo.app.secret_key != "123456" and len(modulo.app.secret_key) >= 32
    print(f"  Achado 3 - segredo fixo no código? {'NÃO' if segredo_ok else 'SIM'}")

    codigo = ler(os.path.basename(modulo.__file__))
    debug_off = not re.search(r"debug\s*=\s*True", codigo)
    print(f"  Achado 4 - debug=True no código? {'NÃO' if debug_off else 'SIM'}")

    return sqli_bloqueada, hash_forte, segredo_ok, debug_off


a = rodar(antes, "ANTES (app_vulneravel.py)")
d = rodar(depois, "DEPOIS (app_corrigido.py)")

print("\n=== RESUMO DO RETESTE (esperado: ANTES=falha, DEPOIS=ok) ===")
nomes = ["SQL Injection bloqueada", "Hash forte (scrypt)", "Segredo fora do código", "Debug desativado"]
for n, x, y in zip(nomes, a, d):
    print(f"  {n:28} antes={'ok' if x else 'VULNERÁVEL':11} depois={'ok' if y else 'VULNERÁVEL'}")
