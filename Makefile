# Makefile

COMPOSE_PROJECT_NAME=rubrica-service

.DEFAULT_GOAL := help

.PHONY: help build up down logs clean restart install-dev test lint format run-dev hooks check ci chave-cliente

up:
	docker compose up --build -d

down:
	docker compose down

build:
	docker compose build

logs:
	docker compose logs -f

restart: down up

clean:
	docker compose down -v

# Sobe só o Postgres de desenvolvimento do compose; defina DATABASE_URL e PDF_ENCRYPTION_KEY (ver .env.example).
run-dev:
	PYTHONPATH=src uvicorn --factory rubrica_service.main:create_app --host 0.0.0.0 --port 8080 --no-access-log --limit-concurrency 32 --timeout-keep-alive 5 --reload

# Os testes criam e apagam o PRÓPRIO banco no Postgres de TEST_DATABASE_ADMIN_URL
# (padrão postgresql://postgres@localhost:55440/postgres). Nunca apontam para banco persistente.
test:
	@echo "Executando os testes automatizados..."
	pytest tests/ -v

lint:
	ruff check src/ tests/ scripts/
	mypy --config-file mypy.ini src/

check:
	@if command -v ruff >/dev/null 2>&1; then \
		echo "Executando lint rápido com Ruff..."; \
		ruff check src/ tests/ scripts/ && \
		ruff format --check src/ tests/ scripts/; \
	else \
		echo "Ruff não encontrado no PATH do host — pulando lint local."; \
	fi
	@if command -v mypy >/dev/null 2>&1; then \
		echo "Verificando tipos com Mypy..."; \
		mypy --config-file mypy.ini src/; \
	fi

ci: check
	pytest tests/ -v
	docker build . --file Dockerfile --tag rubrica-service-ci:latest

format:
	ruff format src/ tests/ scripts/

hooks:
	git config core.hooksPath .githooks
	chmod +x .githooks/*
	@echo "Hooks ativos. Push direto para 'main' e 'beta' será recusado (escape: --no-verify)."

chave-cliente:
	python scripts/gerar_chave_cliente.py $(CLIENTE)

install-dev:
	pip install -r requirements.txt -r requirements-dev.txt

help:
	@echo "Comandos disponíveis para o projeto $(COMPOSE_PROJECT_NAME):"
	@echo "  make up | down | build | logs | restart | clean   Docker Compose (app + Postgres de dev)"
	@echo "  make install-dev    Instala as dependências locais"
	@echo "  make run-dev        Servidor com hot reload (precisa de DATABASE_URL e PDF_ENCRYPTION_KEY)"
	@echo "  make test           pytest (cria um banco descartável no Postgres de teste)"
	@echo "  make lint           Ruff + Mypy"
	@echo "  make check          Checagem rápida (usada pelo pre-push)"
	@echo "  make format         Formata com Ruff"
	@echo "  make ci             check + testes + build da imagem"
	@echo "  make hooks          Ativa o guard de push direto em main/beta"
	@echo "  make chave-cliente CLIENTE=<nome>   Gera par Ed25519 (só imprime)"
