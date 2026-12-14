# Painel de Cibersegurança

Painel web para analisar a segurança de sites de empresas, dar uma **nota de 0 a 100 (A a F)**,
listar os problemas em português simples com a recomendação de correção e gerar um
**relatório em PDF** com a sua marca para entregar ao cliente.

## Como rodar

Requisitos: [Node.js](https://nodejs.org) 20 ou mais novo.

```bash
npm install
```

```bash
npm start
```

Abra **http://localhost:3000** no navegador.

## Os dois tipos de análise

| | Passivo | Ativo |
|---|---|---|
| Quando usar | Prospecção: qualquer site público | Cliente que contratou/autorizou o teste |
| Autorização | Não precisa | **Obrigatória** — o painel registra quem autorizou, a empresa e a referência do documento |
| O que verifica | Certificado SSL/TLS, redirecionamento HTTPS, cabeçalhos de segurança, cookies, versões expostas, SPF/DMARC/DKIM/CAA, **chaves e senhas no JavaScript/HTML público**, source maps, conteúdo misto, security.txt | Tudo do passivo **+** `.env`, `.git`, backups `.zip`/`.sql`, arquivos de credenciais (`.aws/credentials`, `.npmrc`, `.htpasswd`…), logs, phpinfo/debug, listagem de diretórios, phpMyAdmin, usuários do WordPress, **portas abertas** (bancos de dados, RDP, SMB, Redis, MongoDB…) |

> ⚠️ Testar sistemas de terceiros sem autorização é crime no Brasil (Lei 12.737/2012, art. 154-A).
> Use o modo ativo **somente** com autorização por escrito do responsável pelo site.

### Regras de segurança embutidas

- **Credenciais encontradas aparecem sempre mascaradas** (ex.: `AKIA••••••••MPLE`); o valor completo nunca é salvo nem exibido.
- **O painel nunca testa se uma credencial funciona** — ele só avisa que ela está exposta.
- Sondagens ativas são leves: até 5 requisições simultâneas, limite de tempo por requisição e download só do necessário para confirmar o arquivo.
- Respostas "200 para tudo" (soft 404) e redirecionamentos para login são descartados para evitar falso positivo.

## Nota

Começa em 100 e desconta por problema: crítico −25, alto −15, médio −7, baixo −3 (informativo não desconta).
Qualquer problema crítico limita a nota a 49 (D). Escala: A ≥ 90 · B ≥ 75 · C ≥ 60 · D ≥ 40 · F < 40.

## Relatório

Na tela da análise, clique em **Abrir relatório (PDF)** e depois em **Imprimir / Salvar em PDF**.
Em **Configurações** cadastre o nome da sua empresa, seu nome e contatos — eles aparecem no relatório.
O **Histórico** mostra a evolução da nota de cada site (útil para mostrar ao cliente o antes e depois da correção).

## Configuração (variáveis de ambiente)

| Variável | Padrão | Para que serve |
|---|---|---|
| `PORT` | `3000` | Porta do painel |
| `HOST` | `127.0.0.1` | Use `0.0.0.0` para acessar de outros computadores |
| `PANEL_PASSWORD` | — | Exige senha para abrir o painel (**obrigatório** se for hospedar na internet) |
| `ALLOW_PRIVATE_TARGETS` | `false` | `true` libera analisar IPs internos (localhost, 192.168.x…), ex.: servidor de homologação |

Exemplo hospedando com senha:

```bash
HOST=0.0.0.0 PANEL_PASSWORD='uma-senha-forte' npm start
```

As análises ficam salvas em `data/` (arquivos JSON).

## Testes

```bash
npm test
```

## Estrutura

```
server.js                 API e servidor web
src/scanner.js            orquestra a análise
src/checks/               cada verificação (tls, headers, cookies, dns, secrets, content, exposed-files, ports)
src/score.js              cálculo da nota
src/store.js              histórico e configurações em JSON
public/                   painel (index.html, app.js) e relatório (report.html, report.js)
test/                     testes automatizados (node:test)
```

## Limitações

É uma avaliação automatizada externa: não substitui um pentest completo, não testa falhas de
lógica/autenticação nem faz exploração (SQL injection, XSS etc.). Ainda não consulta vazamentos de
e-mails da empresa em bases públicas (exige serviços pagos como o Have I Been Pwned).
