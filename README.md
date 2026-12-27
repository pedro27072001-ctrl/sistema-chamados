# Sistema de Gestão de Chamados Técnicos

API REST para gestão de chamados de suporte técnico, construída como projeto de portfólio por Pedro Henrique Nogueira da Silva — formado em Análise e Desenvolvimento de Sistemas (UNIP, 2026) e com experiência profissional em suporte a usuários, casos escalados (N2) e acompanhamento de SLA.

## Problema
Equipes de suporte precisam registrar chamados, priorizar por urgência, respeitar prazos de SLA e manter histórico de atendimento. Este sistema modela esse fluxo com regras de negócio explícitas e testadas.

## O que já funciona (incrementos 1–3)
- Cadastro de usuários com papéis (solicitante, técnico, administrador) e e-mail único.
- Abertura de chamados com categoria, prioridade e prazo de SLA calculado automaticamente (crítica 4h, alta 8h, média 24h, baixa 72h).
- Máquina de estados do chamado: aberto → em atendimento → aguardando → resolvido → fechado, com transições inválidas rejeitadas.
- Resolução obrigatória para resolver um chamado.
- Comentários/histórico por chamado.
- Filtros por status, prioridade e técnico.
- Autenticação: senha com hash PBKDF2, login em `/auth/login` e token assinado (HMAC-SHA256) exigido nas operações de escrita.
- Persistência em banco de dados (SQLite local, esquema compatível com PostgreSQL): usuários, chamados e comentários sobrevivem a reinícios.
- Autorização por papel: só técnico ou administrador muda o status de um chamado (solicitante recebe 403).
- Métricas em `/metricas`: chamados por status e categoria, tempo médio de resolução e SLA vencidos; cada chamado expõe `sla_vencido`.
- Front-end web simples na raiz (`/`): lista os chamados com prazo de SLA e permite abrir um chamado de demonstração.
- Dockerfile, docker-compose e CI (GitHub Actions rodando os testes a cada push).
- Documentação automática da API em `/docs` (Swagger/OpenAPI).

## Stack
Python 3.12 · FastAPI · Pydantic · SQLite (esquema pronto para PostgreSQL) · Pytest · Docker.

## Como rodar
```bash
python3 -m venv .venv
.venv/bin/pip install fastapi "uvicorn[standard]" pytest httpx
.venv/bin/uvicorn app.main:app --reload
# API em http://localhost:8000/docs
```

## Testes
```bash
.venv/bin/pytest -q
```
Os testes cobrem o cálculo de SLA, as transições de status, o fluxo completo do chamado e validações de erro.

## Próximos incrementos
1. Migração para PostgreSQL com migrações versionadas.
2. Notificações de SLA vencendo e relatórios por técnico.
3. Deploy público com URL demonstrável.
