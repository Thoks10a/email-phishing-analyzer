# Conceitos usados no projeto

Um resumo dos conceitos que o analisador verifica, com exemplos dos
cabeçalhos reais de um e-mail.

## Os dois "remetentes" de um e-mail

Todo e-mail tem dois endereços de remetente, e o golpe costuma morar na
diferença entre eles:

| | Onde fica | Quem vê | Exemplo |
|---|---|---|---|
| **Envelope** (`MAIL FROM`) | Gravado no cabeçalho `Return-Path` | Só os servidores | `bounce@envio-massivo.example` |
| **Cabeçalho** (`From`) | No corpo da mensagem | O usuário, no cliente de e-mail | `alerta@bancoexemp1o.example` |

Há ainda o **nome de exibição** (`"Banco Exemplo" <...>`), que é texto livre:
qualquer um pode escrever o que quiser ali. E o `Reply-To`, que define para
onde vai a resposta.

## SPF (Sender Policy Framework)

O dono do domínio publica no DNS a lista de servidores autorizados a enviar
e-mails em seu nome:

```text
empresa.example.  TXT  "v=spf1 ip4:192.0.2.0/24 include:_spf.provedor.example -all"
```

O servidor que recebe compara o IP de quem entregou a mensagem com essa lista,
usando o domínio do **envelope** (`Return-Path`).

| Resultado | Significado |
|---|---|
| `pass` | IP autorizado |
| `fail` | IP não autorizado e o domínio pede rejeição (`-all`) |
| `softfail` | IP não autorizado, mas o domínio pede só para marcar (`~all`) |
| `neutral` / `none` | O domínio não opina ou não tem SPF |

**Limitação:** o SPF não olha o `From` que o usuário vê. Um golpista pode
passar no SPF com o próprio domínio no envelope e falsificar o `From`.

## DKIM (DomainKeys Identified Mail)

O servidor de envio assina partes da mensagem (cabeçalhos e corpo) com uma
chave privada. A chave pública fica no DNS:

```text
DKIM-Signature: v=1; a=rsa-sha256; d=lojaexemplo.example; s=news2026; h=from:subject:date; bh=...; b=...
```

O domínio `d=` diz quem assinou e o seletor `s=` diz onde está a chave
(`news2026._domainkey.lojaexemplo.example`). Se alguém alterar a mensagem no
caminho, a assinatura não confere e o resultado é `fail`.

## DMARC (Domain-based Message Authentication, Reporting and Conformance)

O DMARC junta os dois e resolve a limitação do SPF. Ele passa quando **SPF ou
DKIM passa e o domínio verificado está alinhado com o domínio do `From`**.

```text
_dmarc.bancoexemplo.example.  TXT  "v=DMARC1; p=reject; rua=mailto:dmarc@bancoexemplo.example"
```

A política `p=` diz o que fazer quando falha: `none` (só monitorar),
`quarantine` (mandar para o spam) ou `reject` (recusar).

**Alinhamento** é a parte que importa: o golpista até pode ter SPF válido para
`envio-massivo.example`, mas esse domínio não é o `bancoexemplo.example` que
aparece no `From`, então o DMARC falha.

## Authentication-Results

O servidor de recebimento grava o resultado das três verificações em um
cabeçalho:

```text
Authentication-Results: mx01.empresa.example;
    spf=softfail smtp.mailfrom=envio-massivo.example;
    dkim=none;
    dmarc=fail (p=REJECT) header.from=bancoexemp1o.example
```

O primeiro campo (`mx01.empresa.example`) é o `authserv-id`, ou seja, quem
fez a verificação. Como qualquer servidor pode adicionar esse cabeçalho,
inclusive o do atacante, o analisador confia só no do topo, que foi escrito
pelo servidor mais próximo do destinatário.

## Cabeçalhos Received

Cada servidor por onde a mensagem passa adiciona um `Received` **no topo**.
Para seguir o caminho na ordem em que aconteceu, leia de baixo para cima:

```text
Received: from mx01.empresa.example (10.0.0.5) by mbx01.empresa.example ...        <- 2º salto (interno)
Received: from vps-4521.hospedagem-barata.example ([203.0.113.45]) by mx01 ...     <- 1º salto (origem)
```

O analisador pula IPs internos (10.x, 172.16-31.x, 192.168.x, 127.x) e
mostra o primeiro IP externo como origem provável. Os `Received` abaixo do
primeiro servidor confiável podem ser forjados, então o IP é um indício, não
uma prova.

## Técnicas de engano em links

| Técnica | Exemplo | Por que engana |
|---|---|---|
| Texto diferente do destino | `<a href="http://198.51.100.23/">https://banco.example</a>` | O usuário lê o texto, não o `href` |
| `@` na URL | `https://banco.example@golpe.example/` | Tudo antes do `@` é tratado como usuário; o destino é `golpe.example` |
| Homógrafo / punycode | `xn--pypal-4ve.example` aparece como `pаypal` com "а" cirílico | Letras de alfabetos diferentes têm o mesmo desenho |
| Typosquatting | `bancoexemp1o.example` | `1` no lugar de `l`, `rn` no lugar de `m` |
| Marca no subdomínio | `bancoexemplo.login-seguro.example` | O domínio real é o final: `login-seguro.example` |
| Encurtador | `bit.ly/...` | Esconde o destino |

## Anexos perigosos

- **Extensão dupla:** `Fatura.pdf.exe`. O Windows esconde extensões
  conhecidas por padrão, então o usuário vê `Fatura.pdf`.
- **Executáveis e scripts:** `.exe`, `.scr`, `.js`, `.vbs`, `.hta`, `.lnk`.
- **Imagens de disco:** `.iso` e `.img` montam como unidade e, em versões
  antigas do Windows, contornavam a marcação "baixado da internet" (Mark of the Web).
- **Macros:** `.docm` e `.xlsm` executam código VBA se o usuário habilitar o conteúdo.

O SHA-256 permite consultar o arquivo em serviços como o VirusTotal **sem
enviar o arquivo**, o que evita vazar um documento interno.

## Desarmar indicadores (defang)

Em tickets e relatórios, URLs e IPs maliciosos são escritos de forma não
clicável: `hxxps://golpe[.]example/login`. É uma convenção comum entre
analistas para evitar acessos acidentais e a criação automática de links.
