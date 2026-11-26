# E-mails de exemplo

Todos os e-mails desta pasta são **fictícios**. Eles usam apenas domínios
reservados para documentação (`.example`, RFC 2606) e faixas de IP reservadas
(`192.0.2.0/24`, `198.51.100.0/24` e `203.0.113.0/24`, RFC 5737). Nenhum
endereço, domínio ou IP pertence a uma pessoa ou empresa real. O anexo do
exemplo 3 é só um texto com nome de executável, sem código.

| Arquivo | Cenário | O que o analisador deve encontrar | Veredito |
|---|---|---|---|
| `01_phishing_banco.eml` | Falso aviso de bloqueio de conta bancária | DMARC `fail`, SPF `softfail`, Reply-To para outro domínio, link que mostra um endereço e leva para um IP, encurtador de URL, domínio `bancoexemp1o` (1 no lugar de l) | ALTO RISCO |
| `02_legitimo_newsletter.eml` | Newsletter legítima de uma loja | SPF, DKIM e DMARC `pass`, links e Return-Path do mesmo domínio | BAIXO RISCO |
| `03_anexo_malicioso.eml` | Fatura falsa enviada de uma conta de fornecedor comprometida | Autenticação **aprovada**, mas com anexo `.pdf.exe`, link em punycode e Reply-To para outro domínio | ALTO RISCO |
| `04_spoofing_nome_exibicao.eml` | Falso aviso do suporte de TI pedindo a senha | Nome de exibição com o endereço da empresa, links em `.top` e `.zip`, URL com `@`, subdomínios em excesso | ALTO RISCO |

O exemplo 3 é o mais interessante de mostrar em uma entrevista: **SPF, DKIM e
DMARC passando não significam que o e-mail é seguro**. Eles só confirmam que a
mensagem saiu mesmo do domínio que diz ser. Se a conta do fornecedor foi
invadida, a autenticação passa normalmente.

Para usar a verificação de domínios parecidos:

```bash
python -m phishing_analyzer samples/01_phishing_banco.eml --protect bancoexemplo.example
python -m phishing_analyzer samples/04_spoofing_nome_exibicao.eml --protect empresa.example
```
