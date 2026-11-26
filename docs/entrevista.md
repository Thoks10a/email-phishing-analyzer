# Guia para apresentar o projeto em entrevistas

## Apresentação em 30 segundos

> "Criei uma ferramenta em Python que automatiza a primeira triagem de e-mails
> suspeitos, que é uma tarefa do dia a dia do SOC. Ela lê o arquivo `.eml`,
> confere SPF, DKIM e DMARC, compara From, Reply-To e Return-Path, analisa os
> links e os anexos, e gera um relatório com uma pontuação de risco e os
> indicadores prontos para consultar no VirusTotal. Usei só a biblioteca
> padrão, escrevi 31 testes e configurei CI no GitHub Actions."

## Roteiro de demonstração (5 minutos)

1. **Mostre o problema** abrindo `samples/01_phishing_banco.eml` no editor.
   Cabeçalho bruto é difícil de ler, e é assim que o analista recebe.
2. **Rode a ferramenta no mesmo e-mail:**
   ```bash
   python -m phishing_analyzer samples/01_phishing_banco.eml --protect bancoexemplo.example
   ```
   Comente três achados: DMARC `fail`, o link que mostra o site do banco e
   leva para um IP, e o `bancoexemp1o` com o número 1.
3. **Mostre o caso legítimo**, para provar que a ferramenta não acusa tudo:
   ```bash
   python -m phishing_analyzer samples/02_legitimo_newsletter.eml
   ```
4. **Mostre o caso que mais impressiona**, autenticação aprovada e e-mail
   malicioso:
   ```bash
   python -m phishing_analyzer samples/03_anexo_malicioso.eml
   ```
   Explique: conta de fornecedor comprometida. SPF, DKIM e DMARC passam
   porque o e-mail saiu mesmo do domínio verdadeiro. O que denuncia o golpe é
   o anexo `.pdf.exe` e o Reply-To para outro domínio.
5. **Mostre a saída JSON** e diga que ela serve para alimentar um SIEM ou
   SOAR:
   ```bash
   python -m phishing_analyzer samples --json
   ```
6. **Mostre os testes passando:** `python -m unittest discover -v`.

## Perguntas prováveis e como responder

**Qual a diferença entre SPF, DKIM e DMARC?**
SPF autoriza servidores pelo IP, usando o domínio do envelope. DKIM é uma
assinatura criptográfica que prova que a mensagem não foi alterada. DMARC
exige que um dos dois passe **alinhado com o domínio do From**, que é o que o
usuário vê, e define a política (`none`, `quarantine`, `reject`).

**Se SPF, DKIM e DMARC passam, o e-mail é seguro?**
Não. Eles autenticam o domínio, não a intenção. Uma conta legítima
comprometida, um domínio parecido registrado pelo golpista com SPF e DKIM
configurados, ou um serviço de e-mail gratuito passam em tudo. Por isso a
ferramenta também analisa links, anexos e o nome de exibição (exemplos 3 e 4).

**Por que você usa só o primeiro Authentication-Results?**
Cada servidor adiciona cabeçalhos no topo. O primeiro foi escrito pelo
servidor da organização, que é confiável. Os de baixo podem ter sido
inseridos pelo atacante antes de enviar. Em produção, o ideal é validar
também o `authserv-id`, para aceitar só o do próprio servidor.

**Como você encontra o IP de origem?**
Leio os `Received` de baixo para cima, ignoro IPs internos (RFC 1918 e
loopback) e pego o primeiro IP externo. Ressalva: abaixo do primeiro servidor
confiável, os `Received` podem ser forjados.

**Como o sistema de pontuação funciona? Não gera falso positivo?**
Pesos 5, 3 e 1 por gravidade e limites de 8 e 3 pontos para os vereditos.
Sinais que aparecem em e-mails legítimos (Return-Path de outro domínio em
e-mail marketing, por exemplo) têm peso baixo. A ferramenta apoia a decisão
do analista, não substitui. Em um ambiente real, eu calibraria os pesos com
e-mails já classificados pela equipe.

**Por que não usou bibliotecas externas?**
O módulo `email` do Python já faz o parsing de MIME e de cabeçalhos
codificados. Sem dependências, a ferramenta roda em qualquer máquina do SOC,
inclusive sem acesso à internet, e não há risco de dependência vulnerável.

**Como detecta domínios parecidos?**
Comparo o primeiro rótulo do domínio com os domínios protegidos de três
formas: normalizando trocas comuns (`1`→`l`, `0`→`o`, `rn`→`m`), procurando
a marca dentro do domínio ou no subdomínio, e calculando a similaridade com
`difflib.SequenceMatcher` (limite de 0,85).

**Por que as URLs saem com `hxxp` e `[.]`?**
É o padrão "defang" usado em relatórios de inteligência e tickets, para que
ninguém clique por engano e o sistema de tickets não transforme em link.

**O que você melhoraria?**
Integrar com VirusTotal e AbuseIPDB (com a chave em `.env`), ler `.msg` do
Outlook, desfazer links reescritos pelo Safe Links, consultar a idade do
domínio por RDAP e usar a Public Suffix List completa.

**Como isso se encaixaria no fluxo do SOC?**
Uma caixa de "reportar phishing" recebe o e-mail como anexo. Um script ou
playbook de SOAR extrai o `.eml`, roda a ferramenta com `--json`, enriquece os
indicadores e abre o ticket já com o relatório. O analista revisa e decide.

## Pontos para mencionar sem ser perguntado

- Os dados de exemplo são fictícios e usam domínios e IPs reservados para
  documentação (RFC 2606 e RFC 5737). Nunca usei dados reais de empresa.
- O `.gitignore` já prevê a pasta `private/` para testes com e-mails reais e o
  `.env` para chaves de API.
- Cada verificação é uma função isolada, o que facilita testar e incluir
  novas regras.

## Conceitos para revisar antes da entrevista

Veja [conceitos.md](conceitos.md). Vale a pena saber explicar sem consultar:

- Envelope (`Return-Path`) x cabeçalho (`From`) x nome de exibição
- Alinhamento do DMARC e as políticas `none`, `quarantine` e `reject`
- Leitura da cadeia `Received`
- Homógrafos e punycode
- Extensão dupla e Mark of the Web
- Por que consultar o hash em vez de enviar o anexo para um serviço externo
