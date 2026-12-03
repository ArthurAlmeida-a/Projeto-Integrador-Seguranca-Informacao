"""DEPOIS: mesma aplicação com as correções aplicadas."""
import os
import sqlite3

from flask import Flask, jsonify, request, session
from werkzeug.security import check_password_hash, generate_password_hash

DB = os.path.join(os.path.dirname(__file__), "usuarios_corrigido.db")

app = Flask(__name__)

# CORREÇÃO 3: segredo vem de variável de ambiente (nunca do código)
_secret = os.environ.get("SECRET_KEY")
if not _secret:
    raise RuntimeError("Defina a variável de ambiente SECRET_KEY antes de iniciar.")
app.secret_key = _secret


def conectar():
    return sqlite3.connect(DB)


def init_db():
    if os.path.exists(DB):
        os.remove(DB)
    con = conectar()
    con.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)")
    # CORREÇÃO 2: hash com salt e custo (scrypt, via werkzeug)
    con.execute("INSERT INTO users (username, password) VALUES (?, ?)",
                ("admin", generate_password_hash("Senha@Forte123", method="scrypt")))
    con.commit()
    con.close()


@app.post("/login")
def login():
    usuario = request.form.get("username", "")
    senha = request.form.get("password", "")
    # CORREÇÃO 1: consulta parametrizada
    linha = conectar().execute(
        "SELECT id, username, password FROM users WHERE username = ?", (usuario,)
    ).fetchone()
    # comparação segura feita pela biblioteca
    if linha and check_password_hash(linha[2], senha):
        session["user_id"] = linha[0]
        return jsonify(status="ok", usuario=linha[1])
    return jsonify(status="falha"), 401  # mensagem genérica


if __name__ == "__main__":
    init_db()
    # CORREÇÃO 4: debug desativado
    app.run(debug=False)
