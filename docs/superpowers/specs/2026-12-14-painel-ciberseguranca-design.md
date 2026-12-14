# Painel de Cibersegurança — Design

## Intenção
Ferramenta para um consultor de segurança analisar sites de empresas, medir
quão boa é a proteção deles e usar o resultado (nota + relatório) para
oferecer serviços de correção. Usuário único: o próprio consultor.

## Objetivos
- Digitar uma URL e rodar uma bateria de testes de segurança.
- Dois níveis:
  - **Passivo** — só o que um navegador já vê; pode rodar em qualquer site (prospecção).
  - **Ativo** — sondagens extras (arquivos expostos, credenciais, portas, painéis);
    só roda com autorização registrada (quem autorizou, empresa, confirmação).
- Nota 0–100 com conceito A–F, achados por gravidade (crítico, alto, médio, baixo, info),
  explicação e recomendação em português simples.
- Relatório imprimível / PDF com a marca do consultor.
- Histórico por domínio para mostrar evolução da nota.

## Não-objetivos
- Login de clientes / multiusuário.
- Consulta de e-mails em bases de vazamento (depende de serviços pagos; fica para depois).
- Exploração de falhas (SQLi, XSS ativo, força bruta de senhas).

## Anti-objetivos (falha mesmo se "funcionar")
- Testar se uma credencial encontrada funciona — **nunca** usar segredos achados.
- Mostrar segredos completos no painel ou relatório — sempre mascarados.
- Rodar sondagem ativa sem autorização registrada.
- Sobrecarregar o site alvo (concorrência baixa, timeouts, limite de requisições).

## Abordagens consideradas
1. **App Node.js + Express com front-end estático (escolhida)** — um processo só,
   roda local com `npm start`, sem banco (histórico em JSON). Simples de instalar e hospedar.
2. Python + FastAPI + React — mais peças e build de front-end, sem ganho para um usuário único.
3. Extensão de navegador — não consegue varrer portas nem DNS.

## Testes
**Passivos:** TLS/certificado (validade, expiração, nome, versões antigas), redirecionamento
HTTP→HTTPS, cabeçalhos de segurança (HSTS, CSP, X-Frame-Options, X-Content-Type-Options,
Referrer-Policy, Permissions-Policy), cookies (Secure/HttpOnly/SameSite), vazamento de
versão (Server, X-Powered-By), CORS permissivo, conteúdo misto, security.txt,
e-mail/DNS (SPF, DMARC, DKIM em seletores comuns, CAA), segredos no JavaScript público
e no HTML, source maps expostos.

**Ativos:** arquivos sensíveis (.env, .git, backups, dumps SQL, configs), painéis/admin e
páginas de debug, listagem de diretório, enumeração de usuários WordPress, portas
expostas (bancos de dados, RDP, SMB, Telnet, FTP, Redis, etc. — conexão TCP simples).
Detecção de "soft 404" e validação do conteúdo para evitar falso positivo.

## Decisões do construtor
- Pontuação: 100 menos peso por achado (crítico 25, alto 15, médio 7, baixo 3);
  qualquer crítico limita a nota a 49. A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F < 40.
- Alvos em IP privado/localhost bloqueados por padrão (`ALLOW_PRIVATE_TARGETS=true` libera).
- Senha opcional do painel via `PANEL_PASSWORD` (HTTP Basic) para quando for hospedado.
- Configurações da marca (nome, contato) salvas em `data/settings.json`.
