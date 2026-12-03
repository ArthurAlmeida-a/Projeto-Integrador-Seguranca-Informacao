# Entrega 3 – Varredura de Portas e Serviços

**Projeto Integrador | Segurança Aplicada ao Desenvolvimento**
Universidade Tiradentes (UNIT) – Sistemas de Informação/ADS
Disciplina: Segurança da Informação – Docente: Ana Carla do Nascimento Santos

**Integrantes**
- Wander Gustavo de Andrade Figueredo
- Arthur de Almeida de Andrade
- Thaysis Conceição Almeida

---

## O que este projeto faz 
1. Cria um **laboratório de teste dentro do próprio computador** (um servidor de FTP, SSH e site), primeiro com configurações **inseguras**.
2. Usa o **Nmap** para varrer as portas e identificar os serviços expostos e os riscos (**ANTES**).
3. Aplica as correções e varre de novo para provar que melhorou (**DEPOIS**).

> **Segurança:** tudo funciona somente em `127.0.0.1` (o próprio computador). Nada fica visível para a rede e não é necessário ser administrador.
> Não há dados reais nem alvos de terceiros. Para encerrar qualquer coisa, aperte **Ctrl+C**.



## Passo a passo 
**1. Abrir o projeto no VS Code**
Menu **Arquivo > Abrir Pasta...** e escolha a pasta deste projeto (a que contém o arquivo `rodar_tudo.py`).

**2. Abrir o terminal do VS Code**
Menu **Terminal > Novo Terminal**.

**3. Instalar as bibliotecas do laboratório** (só na primeira vez)
```
pip install -r requirements.txt
```
> Se aparecer erro dizendo que `pip` não foi encontrado, use: `python -m pip install -r requirements.txt`
> (no Linux/Mac, use `python3` no lugar de `python`).

**4. Rodar tudo com um comando**
```
python rodar_tudo.py
```
> No Linux/Mac: `python3 rodar_tudo.py`. No Windows, se `python` não funcionar, tente `py rodar_tudo.py`.

O programa vai mostrar na tela, em ordem:
1. o laboratório **inseguro** subindo e as varreduras do Nmap (**ANTES**);
2. o laboratório **corrigido** subindo e as mesmas varreduras (**DEPOIS**);
3. um **resumo comparando antes e depois**.

Leva cerca de 30 segundos. Se o Firewall do Windows perguntar sobre o Python, pode clicar em **Cancelar** (o laboratório usa só o próprio computador).

**5. Ver os resultados**
Abra a pasta **`evidencias`** no VS Code:

| Arquivo | O que mostra |
|---|---|
| `RESUMO.md` | Tabela comparando ANTES e DEPOIS (comece por aqui) |
| `antes/` e `depois/` | Saída completa de cada varredura do Nmap |
| `antes/01_portas.txt` | Portas abertas |
| `antes/02_servicos.txt` | Serviços e versões |
| `antes/03_ssh.txt` | SSH: métodos de login e algoritmos |
| `antes/04_ftp.txt` | FTP: login anônimo? |
| `antes/05_http.txt` | Site: cabeçalhos HTTP/HTTPS |
| `antes/06_udp.txt` | Portas UDP mais comuns |

O **relatório técnico (ABNT)** está em `relatorio/`.

---

## O que se espera ver 

| Porta | Serviço | ANTES (inseguro) | DEPOIS (corrigido) |
|---|---|---|---|
| 3021 | FTP | Aberta, **login anônimo** permitido | **Fechada** (serviço removido) |
| 3022 | SSH | Aceita **senha** e algoritmos antigos | Somente **chave pública** e algoritmos modernos |
| 8080 | Site (HTTP) | Sem criptografia, mostra versão do servidor | **Redireciona para HTTPS**, versão oculta |
| 8443 | Site (HTTPS) | Fechada | Aberta, com **HSTS** |


## Estrutura do projeto

```
.
├── README.md            este guia
├── requirements.txt     bibliotecas Python (paramiko, pyftpdlib)
├── rodar_tudo.py        executa tudo (antes, depois e resumo)
├── lab/lab.py           o laboratório (FTP, SSH, HTTP/HTTPS de teste, só em 127.0.0.1)
├── evidencias/          resultados do Nmap (são regravados a cada execução)
└── relatorio/           relatório técnico em ABNT (.docx)
```

## Tecnologias e referências
Python 3, paramiko, pyftpdlib, Nmap, VS Code. Referências: LYON, G. F. *Nmap Network Scanning* (2009); Nmap Reference Guide (https://nmap.org/book/man.html); NIST CSF 2.0; OWASP Top 10:2021; ABNT NBR ISO/IEC 27002:2022.
