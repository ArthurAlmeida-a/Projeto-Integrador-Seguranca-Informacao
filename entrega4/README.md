# Entrega 4 — Auditoria e correção de vulnerabilidades

**Disciplina:** Segurança da Informação — Projeto Integrador | Segurança Aplicada ao Desenvolvimento
**Docente:** Ana Carla do Nascimento Santos
**Estudante:** Arthur de Almeida Santos Souza, Wander Gustavo De Andrade Figueredo, Taysis da Conceição
**Data:** 02/12/2026

---

## 1. Problema e objetivo

Uma aplicação será publicada e precisa passar por revisão de segurança. O objetivo é auditar uma aplicação própria (um login em Flask), mapear os achados ao OWASP Top 10 / ASVS e a controles ISO/IEC 27002, corrigir pelo menos dois achados e comprovar a correção com reteste.

> Escopo e autorização: aplicação própria, criada para este trabalho, executada apenas localmente (`127.0.0.1`), sem dados reais.

## 2. Ambiente e tecnologias

- Python 3.12, Flask 3.1, SQLite (biblioteca padrão)
- Werkzeug (`werkzeug.security`) para hash de senhas
- `pip-audit` para auditoria de dependências

## 3. Algoritmos/bibliotecas e justificativa

| Controle | Biblioteca/técnica | Justificativa |
|---|---|---|
| Hash de senha | scrypt via `generate_password_hash` | Algoritmo lento, com salt automático; MD5 é rápido e quebrável por força bruta/rainbow table |
| Comparação de senha | `check_password_hash` | Comparação feita pela biblioteca, em tempo constante |
| Acesso ao banco | Consulta parametrizada (`?`) | O banco trata a entrada como dado, nunca como código SQL |
| Segredo da sessão | Variável de ambiente `SECRET_KEY` | Segredo não fica no repositório |

Nenhum algoritmo criptográfico foi implementado manualmente.

## 4. Implementação e instruções de execução

Arquivos:

- `app_vulneravel.py` — versão **antes** (com falhas)
- `app_corrigido.py` — versão **depois** (corrigida)
- `reteste.py` — executa os testes nas duas versões
- `evidencias_reteste.txt` — saída do reteste

Execução:

```bash
pip install -r requirements.txt
python reteste.py                       # reteste automático (antes x depois)

# Para rodar a versão corrigida manualmente:
export SECRET_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")   # Windows: set SECRET_KEY=...
python app_corrigido.py
```

Auditoria de dependências (executar na sua máquina e anexar a saída como evidência):

```bash
pip install pip-audit
pip-audit -r requirements.txt
```

## 5. Testes e evidências

### Matriz achado / risco / referência / correção / reteste

| # | Achado | Risco | Referência | Correção | Reteste |
|---|---|---|---|---|---|
| 1 | **SQL Injection** no login: a consulta concatena a entrada do usuário. `admin' --` entra sem senha | Alto | OWASP Top 10 A03 (Injection); ASVS V5.3.4; ISO/IEC 27002 8.28 (codificação segura); NIST CSF PR.DS | Consulta parametrizada | `admin' --` → HTTP 200 (antes) / **401 (depois)** |
| 2 | **Senha com MD5 sem salt** | Alto | OWASP A02 (Cryptographic Failures); ASVS V2.4.1; ISO/IEC 27002 8.24 (uso de criptografia); NIST CSF PR.DS | scrypt com salt (`generate_password_hash`) | Armazenado `fc888d80...` (MD5) → `scrypt:32768:8:1$...` |
| 3 | **Segredo da sessão fixo no código** (`"123456"`) | Médio/Alto | OWASP A05 (Security Misconfiguration); ASVS V6.4.1 (gestão de segredos); ISO/IEC 27002 8.24 / 5.17; NIST CSF PR.AA | `SECRET_KEY` em variável de ambiente; app não inicia sem ela | Segredo fixo: SIM → NÃO |
| 4 | **Debug ativo** (`debug=True`) e erro SQL devolvido ao cliente | Médio | OWASP A05; ASVS V14.3.2; ISO/IEC 27002 8.9 (gestão de configuração); NIST CSF PR.PS | `debug=False` e resposta genérica (401) | `debug=True` no código: SIM → NÃO |
| 5 | Dependências desatualizadas (a verificar) | A definir | OWASP A06 (Vulnerable and Outdated Components); ISO/IEC 27002 8.8 | Atualizar pacotes apontados | Rodar `pip-audit` antes/depois e anexar |

> O achado 5 depende do resultado do `pip-audit` na sua máquina; preencha a linha com o que a ferramenta apontar (ou registre "nenhuma vulnerabilidade conhecida").

### Evidência do reteste (`python reteste.py`)

```
=== ANTES (app_vulneravel.py) ===
  Login legítimo: HTTP 200
  Senha errada:   HTTP 401
  Achado 1 - SQL Injection ("admin' --"): HTTP 200
  Achado 2 - senha armazenada: fc888d80a68a5b3b41ba696b07e25993...
  Achado 3 - segredo fixo no código? SIM
  Achado 4 - debug=True no código? SIM

=== DEPOIS (app_corrigido.py) ===
  Login legítimo: HTTP 200
  Senha errada:   HTTP 401
  Achado 1 - SQL Injection ("admin' --"): HTTP 401
  Achado 2 - senha armazenada: scrypt:32768:8:1$vElUeZwDYduaB42j$1fb5994032b...
  Achado 3 - segredo fixo no código? NÃO
  Achado 4 - debug=True no código? NÃO

=== RESUMO DO RETESTE ===
  SQL Injection bloqueada      antes=VULNERÁVEL  depois=ok
  Hash forte (scrypt)          antes=VULNERÁVEL  depois=ok
  Segredo fora do código       antes=VULNERÁVEL  depois=ok
  Debug desativado             antes=VULNERÁVEL  depois=ok
```

O login legítimo continua funcionando após as correções (HTTP 200).

## 6. Riscos, limitações e melhorias

- Não há limite de tentativas de login (força bruta): adicionar rate limiting (ex.: Flask-Limiter) e bloqueio temporário.
- Falta HTTPS, cookies com `Secure`/`HttpOnly`/`SameSite` e proteção CSRF.
- Falta política de senha e MFA.
- O achado de debug foi verificado por análise estática do código, não por teste dinâmico.
- A aplicação é um exemplo mínimo; uma auditoria real cobriria também logs, autorização e cabeçalhos de segurança.

## 7. Referências consultadas

- OWASP. *OWASP Top 10*. Disponível em: https://owasp.org/Top10/
- OWASP. *Application Security Verification Standard (ASVS)*. Disponível em: https://owasp.org/www-project-application-security-verification-standard/
- NIST. *Cybersecurity Framework 2.0*. 2024.
- ABNT. *ABNT NBR ISO/IEC 27002:2022 — Controles de segurança da informação*.
- Flask. *Documentation*. Disponível em: https://flask.palletsprojects.com/
- Werkzeug. *werkzeug.security*. Disponível em: https://werkzeug.palletsprojects.com/
- PyPA. *pip-audit*. Disponível em: https://pypi.org/project/pip-audit/

## 8. Formato ABNT

Para a entrega final, copiar este conteúdo para um documento Word com capa e contracapa (instituição, curso, disciplina, docente, estudante, título, local e ano), fonte 12, espaçamento 1,5 e margens ABNT.
