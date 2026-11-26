# Email Phishing Analyzer

[![Testes](https://github.com/Thoks10a/email-phishing-analyzer/actions/workflows/tests.yml/badge.svg)](https://github.com/Thoks10a/email-phishing-analyzer/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependências](https://img.shields.io/badge/depend%C3%AAncias-nenhuma-brightgreen)
![Licença](https://img.shields.io/badge/licen%C3%A7a-MIT-lightgrey)

Ferramenta de linha de comando em Python que lê um e-mail no formato `.eml`
e aponta os sinais de phishing que um analista de SOC procura na triagem:
falhas de SPF, DKIM e DMARC, remetente falsificado, links enganosos, anexos
perigosos e a origem da mensagem.

## O problema

Na triagem de e-mails reportados como suspeitos, o analista abre os
cabeçalhos brutos e confere, um a um, os mesmos pontos: o resultado da
autenticação, se o `Reply-To` bate com o `From`, para onde os links levam de
verdade, se o anexo é um executável disfarçado. É um trabalho repetitivo e
fácil de errar quando a fila está cheia.

Este projeto automatiza essa primeira leitura. Ele gera um relatório com cada
achado explicado em português, uma pontuação de risco e os indicadores
(IP de origem, URLs "desarmadas" e hash SHA-256 dos anexos) prontos para
consultar no VirusTotal ou no AbuseIPDB.

## Exemplo de saída

```text
$ python -m phishing_analyzer samples/01_phishing_banco.eml --protect bancoexemplo.example --hide-info

==============================================================================
Arquivo : samples/01_phishing_banco.eml
Assunto : URGENTE: Sua conta será bloqueada em 24 horas
De      : Banco Exemplo - Segurança <alerta@bancoexemp1o.example>
Para    : maria.silva@empresa.example
Data    : Tue, 24 Nov 2026 08:13:55 -0300
------------------------------------------------------------------------------
VEREDITO: ALTO RISCO (pontuação 34)
------------------------------------------------------------------------------
[ALTO ] Autenticação | DMARC=fail
        Resultado 'fail' (registrado por mx01.empresa.example). O
        DMARC exige que SPF ou DKIM passem e estejam alinhados com o
        domínio visível no campo From; uma falha indica possível
        falsificação do remetente.
[ALTO ] Links | Texto do link diferente do destino
        O link mostra "https://www.bancoexemplo.example/seguranca",
        mas leva para
        hxxp://198[.]51[.]100[.]23/bancoexemplo/login.php.
[ALTO ] Links | Link aponta para um endereço IP
        hxxp://198[.]51[.]100[.]23/bancoexemplo/login.php: serviços
        legítimos quase sempre usam um nome de domínio.
[ALTO ] Domínio parecido | Remetente imita bancoexemplo.example
        bancoexemp1o.example: troca de caracteres parecidos (ex.: 1 no
        lugar de l).
[MÉDIO] Autenticação | SPF=softfail
        ...
[MÉDIO] Cabeçalhos | Reply-To de outro domínio
        As respostas vão para atendimento@recuperacao-conta.example, e
        não para alerta@bancoexemp1o.example. É uma técnica comum para
        receber a resposta da vítima em uma caixa do golpista.
[MÉDIO] Links | Encurtador de URL
        hxxps://bit[.]ly/exemplo-ficticio: o destino final fica
        escondido.
[BAIXO] Autenticação | DKIM=none
[BAIXO] Cabeçalhos | Return-Path de outro domínio
[BAIXO] Cabeçalhos | Message-ID de outro domínio
[BAIXO] Cabeçalhos | Assunto com linguagem de urgência
[BAIXO] Links | Link sem HTTPS

Links encontrados (3):
  - hxxp://198[.]51[.]100[.]23/bancoexemplo/login.php
  - hxxps://bit[.]ly/exemplo-ficticio
  - hxxps://www[.]bancoexemplo[.]example/seguranca

Caminho (do servidor mais recente para o mais antigo):
  1. from mx01.empresa.example (10.0.0.5) by mbx01.empresa.example ...
  2. from vps-4521.hospedagem-barata.example ([203.0.113.45]) by ...
==============================================================================
```

No terminal, cada gravidade aparece com uma cor. As URLs saem
"desarmadas" (`hxxp://`, `[.]`) para ninguém clicar por engano ao copiar o
relatório para um ticket.

## Como usar

Precisa só do Python 3.10 ou mais recente. O projeto não tem dependências
externas.

```bash
git clone https://github.com/Thoks10a/email-phishing-analyzer.git
cd email-phishing-analyzer

# Analisar um arquivo
python -m phishing_analyzer samples/01_phishing_banco.eml

# Analisar todos os .eml de uma pasta
python -m phishing_analyzer samples

# Proteger domínios contra imitação (pode repetir a opção)
python -m phishing_analyzer samples --protect bancoexemplo.example --protect empresa.example

# Saída em JSON, para integrar com SIEM, SOAR ou outros scripts
python -m phishing_analyzer samples/03_anexo_malicioso.eml --json
```

Opções:

| Opção | O que faz |
|---|---|
| `--protect DOMINIO` | Alerta quando o remetente ou um link imita este domínio (typosquatting) |
| `--json` | Gera JSON em vez do relatório em texto |
| `--hide-info` | Mostra só os achados que somam pontos |
| `--no-color` | Desativa as cores (também respeita a variável `NO_COLOR`) |

Também dá para instalar como comando: `pip install .` e depois
`phishing-analyzer arquivo.eml`.

### Como conseguir o arquivo .eml

- **Outlook clássico:** ele salva em `.msg`, que ainda não é suportado. Use o
  Outlook na web para baixar a mensagem.
- **Outlook na web / novo Outlook:** abra o e-mail, menu `...` > *Baixar* > *Baixar mensagem*.
- **Gmail:** abra o e-mail, menu `⋮` > *Fazer o download da mensagem*.
- **Thunderbird:** *Arquivo > Salvar como > Arquivo*.

> Ao testar com e-mails reais, guarde-os na pasta `private/`, que está no
> `.gitignore`. Nunca publique e-mails, endereços ou IPs reais de uma empresa.

## O que é verificado

| Categoria | Verificação | Gravidade |
|---|---|---|
| Autenticação | `spf`, `dkim` ou `dmarc` = `fail` | Alta |
| | `softfail` ou `permerror` | Média |
| | `none`, `neutral`, ausente ou sem resultados | Baixa |
| Cabeçalhos | Nome de exibição contém outro endereço (`"ti@empresa" <x@golpe>`) | Alta |
| | `Reply-To` de outro domínio | Média |
| | Nome de organização ("Banco", "Suporte") enviado de e-mail gratuito | Média |
| | `Return-Path` ou `Message-ID` de outro domínio | Baixa |
| | Assunto com linguagem de urgência | Baixa |
| Links | Texto do link mostra um domínio e o `href` leva para outro | Alta |
| | Link para endereço IP, domínio em punycode (`xn--`), `@` na URL | Alta |
| | Encurtador de URL, TLD frequente em phishing (`.zip`, `.top`, `.xyz`...) | Média |
| | Sem HTTPS, 4 ou mais subdomínios | Baixa |
| Domínio parecido | Remetente ou link imita um domínio de `--protect` | Alta |
| Anexos | Executável (`.exe`, `.js`, `.iso`, `.lnk`...) e extensão dupla (`.pdf.exe`) | Alta |
| | Documento com macros (`.docm`, `.xlsm`) | Média |
| | Arquivo compactado | Baixa |
| Origem | Saltos `Received` e IP de origem provável | Informativo |

**Pontuação:** Alta = 5, Média = 3, Baixa = 1, Informativo = 0.
O veredito é **ALTO RISCO** a partir de 8 pontos, **SUSPEITO** a partir de 3
e **BAIXO RISCO** abaixo disso.

## Como funciona

```text
arquivo .eml
    │
    ▼
parser.py ── lê o e-mail com a biblioteca padrão (email, policy.default)
    │
    ▼
analyzer.py ── chama cada verificação de forma independente
    ├── checks/auth.py         SPF, DKIM e DMARC do Authentication-Results do topo
    ├── checks/headers.py      From x Reply-To x Return-Path x Message-ID, assunto
    ├── checks/links.py        extrai URLs do texto e do HTML (<a href> x texto visível)
    ├── checks/lookalike.py    typosquatting contra os domínios de --protect
    ├── checks/attachments.py  extensões perigosas e SHA-256
    └── checks/origin.py       cabeçalhos Received e IP de origem
    │
    ▼
models.py (Report, Finding, Severity) ──▶ report.py (texto colorido ou JSON)
```

Algumas decisões de projeto:

- **Só a biblioteca padrão.** Roda em qualquer máquina com Python, inclusive
  em ambientes corporativos sem acesso ao PyPI.
- **Authentication-Results do topo.** Cada servidor adiciona cabeçalhos no
  topo da mensagem. O primeiro foi escrito pelo servidor da própria
  organização; os de baixo podem ter sido forjados pelo remetente.
- **Domínio organizacional.** `mail.empresa.com.br` e `empresa.com.br` são
  tratados como a mesma organização, inclusive em sufixos de dois níveis como
  `.com.br` e `.co.uk`.
- **Cada verificação é uma função isolada** que recebe dados e devolve uma
  lista de `Finding`. Isso facilita testar e acrescentar novas regras.

Os conceitos (SPF, DKIM, DMARC, alinhamento, homógrafos) estão explicados em
[docs/conceitos.md](docs/conceitos.md).

## Testes

```bash
python -m unittest discover -v
```

São 31 testes: unitários para cada verificação e de ponta a ponta com os
e-mails de [samples/](samples/). O GitHub Actions roda tudo a cada push, no
Linux e no Windows, com Python 3.10, 3.12 e 3.13.

## Limitações

- **Não refaz SPF, DKIM e DMARC.** A ferramenta lê o resultado gravado pelo
  servidor de recebimento. Validar de novo exigiria consultas DNS e, no caso
  do SPF, saber o IP no momento da entrega.
- **Heurísticas geram falsos positivos.** Serviços de e-mail marketing usam
  `Return-Path` e `Message-ID` de outros domínios, e empresas legítimas usam
  encurtadores. Por isso esses sinais têm peso baixo. O resultado apoia a
  decisão do analista, não a substitui.
- **Não abre links nem anexos.** A análise é estática. O hash e as URLs servem
  para consulta em serviços de reputação ou sandbox.
- **Lista de sufixos simplificada.** Uma versão completa usaria a Public
  Suffix List.

## Próximos passos

- [ ] Consultar IP, URLs e hashes no VirusTotal e no AbuseIPDB (chave de API em `.env`)
- [ ] Ler arquivos `.msg` do Outlook
- [ ] Decodificar links protegidos (Safe Links, URL Defense)
- [ ] Verificar a idade do domínio por WHOIS/RDAP
- [ ] Exportar o relatório em HTML ou Markdown para anexar ao ticket

## O que aprendi

- Como SPF, DKIM e DMARC se complementam, e por que o **alinhamento** com o
  campo `From` é o que de fato protege o usuário.
- Que autenticação aprovada não significa e-mail seguro: uma conta legítima
  comprometida passa em tudo (exemplo 3).
- A ler a cadeia `Received` de baixo para cima e a separar IPs internos do IP
  de origem.
- A estruturar uma ferramenta em verificações pequenas e testáveis, com testes
  automatizados e CI.

## Dados de exemplo

Os arquivos em [samples/](samples/) são fictícios e usam apenas domínios
(`.example`, RFC 2606) e IPs (RFC 5737) reservados para documentação. Veja a
descrição de cada cenário em [samples/README.md](samples/README.md).

## Licença

[MIT](LICENSE)
