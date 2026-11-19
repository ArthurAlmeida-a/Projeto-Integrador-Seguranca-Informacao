"""Cadastro e login com hash seguro de senha (scrypt, biblioteca padrão)."""
import base64
import hashlib
import hmac
import os
import sqlite3

# Parâmetros recomendados pela OWASP para scrypt: N=2^17, r=8, p=1
SCRYPT_N = 2 ** 17
SCRYPT_R = 8
SCRYPT_P = 1
SALT_BYTES = 16
KEY_BYTES = 32
MAXMEM = 256 * 1024 * 1024


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def hash_password(password: str, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P) -> str:
    """Gera salt aleatório único e devolve 'scrypt$N$r$p$salt$hash'."""
    salt = os.urandom(SALT_BYTES)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p,
                        dklen=KEY_BYTES, maxmem=MAXMEM)
    return f"scrypt${n}${r}${p}${_b64(salt)}${_b64(dk)}"


def verify_password(password: str, stored: str) -> bool:
    """Recalcula o hash com o salt/parâmetros guardados e compara em tempo constante."""
    try:
        alg, n, r, p, salt_b64, hash_b64 = stored.split("$")
        if alg != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(hash_b64)
        dk = hashlib.scrypt(password.encode(), salt=salt, n=int(n), r=int(r),
                            p=int(p), dklen=len(expected), maxmem=MAXMEM)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(dk, expected)  # comparação segura (constant-time)


# Hash "isca" para que usuário inexistente gaste o mesmo tempo que um existente
_DUMMY = hash_password("senha-isca-nao-usada")


class AuthService:
    def __init__(self, db_path=":memory:"):
        self.db = sqlite3.connect(db_path)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS users ("
            "username TEXT PRIMARY KEY, password_hash TEXT NOT NULL)")
        self.db.commit()

    def register(self, username: str, password: str) -> bool:
        if not username or len(password) < 8:
            raise ValueError("usuário vazio ou senha com menos de 8 caracteres")
        try:
            self.db.execute("INSERT INTO users VALUES (?, ?)",
                            (username, hash_password(password)))
            self.db.commit()
            return True
        except sqlite3.IntegrityError:
            return False  # usuário já existe

    def login(self, username: str, password: str) -> bool:
        row = self.db.execute(
            "SELECT password_hash FROM users WHERE username = ?",
            (username,)).fetchone()
        if row is None:
            verify_password(password, _DUMMY)  # mitiga enumeração por tempo
            return False
        return verify_password(password, row[0])
