"""ANTES: aplicação Flask propositalmente vulnerável (uso didático, ambiente local)."""
import hashlib
import os
import sqlite3

from flask import Flask, jsonify, request, session

DB = os.path.join(os.path.dirname(__file__), "usuarios_vulneravel.db")

app = Flask(__name__)
app.secret_key = "123456"  # ACHADO 3: segredo fixo no código


def conectar():
    return sqlite3.connect(DB)


def init_db():
    if os.path.exists(DB):
        os.remove(DB)
    con = conectar()
    con.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)")
    # ACHADO 2: senha com MD5, sem salt
    con.execute("INSERT INTO users (username, password) VALUES (?, ?)",
                ("admin", hashlib.md5(b"Senha@Forte123").hexdigest()))
    con.commit()
    con.close()


@app.post("/login")
def login():
    usuario = request.form.get("username", "")
    senha = request.form.get("password", "")
    hash_md5 = hashlib.md5(senha.encode()).hexdigest()
    # ACHADO 1: SQL Injection (concatenação de entrada do usuário)
    sql = f"SELECT id, username FROM users WHERE username='{usuario}' AND password='{hash_md5}'"
    try:
        linha = conectar().execute(sql).fetchone()
    except sqlite3.Error as e:
        return jsonify(erro=str(e), sql=sql), 500  # vaza detalhes internos
    if linha:
        session["user_id"] = linha[0]
        return jsonify(status="ok", usuario=linha[1])
    return jsonify(status="falha"), 401


if __name__ == "__main__":
    init_db()
    app.run(debug=True)  # ACHADO 4: modo debug ativo
