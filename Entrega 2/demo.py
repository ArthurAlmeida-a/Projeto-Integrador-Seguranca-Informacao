"""Gera a evidência de registro protegido (rodar: python demo.py)."""
import hashlib, time
from auth import AuthService

svc = AuthService("usuarios.db")
svc.db.execute("DELETE FROM users"); svc.db.commit()
svc.register("ana", "Senha#Forte123")
svc.register("bia", "Senha#Forte123")   # mesma senha, de propósito

print("== Conteúdo da tabela users (nenhuma senha em texto puro) ==")
for u, h in svc.db.execute("SELECT username, password_hash FROM users"):
    print(f"{u}: {h}")

print("\n== Login ==")
print("ana + senha correta  ->", svc.login("ana", "Senha#Forte123"))
print("ana + senha errada   ->", svc.login("ana", "errada123"))
print("zed (inexistente)    ->", svc.login("zed", "Senha#Forte123"))

print("\n== Contraste com SHA-256 puro ==")
print("sha256('Senha#Forte123') =", hashlib.sha256(b"Senha#Forte123").hexdigest())
t = time.perf_counter()
for _ in range(100_000): hashlib.sha256(b"x").digest()
print(f"100.000 SHA-256: {time.perf_counter()-t:.3f}s")
t = time.perf_counter(); svc.login("ana", "x")
print(f"1 verificação scrypt: {time.perf_counter()-t:.3f}s")
