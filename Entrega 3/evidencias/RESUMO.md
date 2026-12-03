# Resumo da execucao
Gerado em 02/12/2026 21:21 (alvo: 127.0.0.1, somente este computador)

| Porta | Servico | ANTES | DEPOIS |
|---|---|---|---|
| 3021 | FTP | ABERTA - login anonimo PERMITIDO | fechada (servico removido) |
| 3022 | SSH | ABERTA - autenticacao: password, publickey | ABERTA - autenticacao: publickey, ssh2-enum-algos: |
| 8080 | HTTP | ABERTA - sem criptografia; cabecalho Server: BaseHTTP Python/3.15.2 | ABERTA - redireciona para HTTPS; Server oculto |
| 8443 | HTTPS | fechada | ABERTA - HSTS ativo |

Algoritmos SSH legados oferecidos ANTES: hmac-sha1, hmac-md5, 3des-cbc, aes128-cbc, aes192-cbc, aes256-cbc
Algoritmos SSH legados oferecidos DEPOIS: nenhum

Arquivos completos: evidencias/antes e evidencias/depois
