# Entrega 2 — Hash e autenticação segura

## 1. Objetivo
Cadastrar e autenticar usuários sem nunca armazenar senhas em texto puro.

## 2. Escolha técnica
- **Algoritmo:** scrypt (`hashlib.scrypt`, biblioteca padrão do Python).
- **Parâmetros:** N = 2^17, r = 8, p = 1 (recomendação OWASP), chave de 32 bytes.
- **Salt:** 16 bytes aleatórios (`os.urandom`), único por usuário.
- **Armazenamento (SQLite):** `scrypt$N$r$p$salt_b64$hash_b64`. Os parâmetros ficam junto do hash, o que permite aumentar o custo no futuro e migrar hashes antigos.

## 3. Fluxo
**Cadastro:** valida entrada (senha ≥ 8 caracteres) → gera salt → deriva hash com scrypt → grava `username` + string de hash.

**Login:** busca o hash do usuário → lê salt e parâmetros → recalcula o scrypt com a senha informada → compara com `hmac.compare_digest` (tempo constante) → retorna verdadeiro/falso.
Se o usuário não existe, executa-se uma verificação contra um hash "isca" para que o tempo de resposta não revele quais usuários existem.

## 4. Por que SHA-256 isolado não é adequado para senhas
1. **É rápido demais.** Foi projetado para ser eficiente; uma GPU calcula bilhões de hashes por segundo, o que torna força bruta e dicionário muito baratos. Na evidência: 100.000 SHA-256 em ~0,05 s contra ~0,43 s para **uma** verificação scrypt.
2. **Sem salt, é determinístico.** A mesma senha gera o mesmo hash, o que permite rainbow tables e revela usuários com senhas iguais (ver `test_sha256_simples_e_deterministico`).
3. **Sem custo ajustável nem resistência a hardware.** Não há fator de trabalho configurável nem uso intensivo de memória (como no scrypt, que dificulta GPUs/ASICs).
4. Funções específicas (Argon2id, scrypt, bcrypt, PBKDF2) incorporam salt, custo configurável e, em alguns casos, memória-dura.

## 5. Comparação segura
`hmac.compare_digest` compara os bytes em tempo constante, evitando *timing attacks* que um `==` permitiria (ele pode parar no primeiro byte diferente).

## 6. Testes (`test_auth.py`, 9 testes, todos passam)
Login correto; senha incorreta; usuário inexistente; senha não aparece em texto puro; salt único (mesma senha → hashes diferentes, ambos verificam); usuário duplicado; senha curta; hash corrompido; SHA-256 determinístico.

## 7. Evidências
- `evidencia_testes.txt` — saída da execução dos testes.
- `evidencia_registro.txt` — conteúdo da tabela `users` (apenas hashes) e resultados de login.
- `usuarios.db` — banco gerado pelo `demo.py`.

## 8. Como executar
```
python -m unittest -v
python demo.py
```
Não há dependências externas.

## 9. Limitações / melhorias
Em produção: limitar tentativas de login (rate limiting), HTTPS, política de senhas mais ampla, *pepper* em cofre de segredos e migração automática de hashes quando os parâmetros mudarem. Argon2id (`argon2-cffi`) é a primeira opção atual, e a troca exigiria alterar apenas `hash_password` e `verify_password`.
