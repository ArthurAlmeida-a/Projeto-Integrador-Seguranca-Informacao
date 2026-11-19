import hashlib
import unittest
from auth import AuthService, hash_password, verify_password


class TestAuth(unittest.TestCase):
    def setUp(self):
        self.svc = AuthService()
        self.svc.register("ana", "Senha#Forte123")

    def test_login_correto(self):
        self.assertTrue(self.svc.login("ana", "Senha#Forte123"))

    def test_login_senha_incorreta(self):
        self.assertFalse(self.svc.login("ana", "senha-errada"))

    def test_login_usuario_inexistente(self):
        self.assertFalse(self.svc.login("bruno", "Senha#Forte123"))

    def test_senha_nao_fica_em_texto_puro(self):
        (stored,) = self.svc.db.execute(
            "SELECT password_hash FROM users WHERE username='ana'").fetchone()
        self.assertNotIn("Senha#Forte123", stored)
        self.assertTrue(stored.startswith("scrypt$"))

    def test_salt_unico_mesma_senha_hashes_diferentes(self):
        h1, h2 = hash_password("mesma-senha-1"), hash_password("mesma-senha-1")
        self.assertNotEqual(h1, h2)
        self.assertTrue(verify_password("mesma-senha-1", h1))
        self.assertTrue(verify_password("mesma-senha-1", h2))

    def test_usuario_duplicado(self):
        self.assertFalse(self.svc.register("ana", "OutraSenha123"))

    def test_senha_curta_rejeitada(self):
        with self.assertRaises(ValueError):
            self.svc.register("carla", "123")

    def test_hash_corrompido_nao_autentica(self):
        self.assertFalse(verify_password("x", "lixo"))

    def test_sha256_simples_e_deterministico(self):
        # Demonstra o problema: sem salt, mesma senha => mesmo hash
        a = hashlib.sha256(b"123456").hexdigest()
        b = hashlib.sha256(b"123456").hexdigest()
        self.assertEqual(a, b)


if __name__ == "__main__":
    unittest.main(verbosity=2)
