# Security Lab: comandos de uso diario. Ejecuta `make help` para ver la lista.
SHELL := /bin/bash
VENV := .venv
PID := var/streamlit.pid
LOG := var/streamlit.log
URL := http://localhost:8501

.PHONY: help install start stop restart status open logs run test test-security lint typecheck check verify-audit checkpoint synthetic

help:
	@echo "make install       Instala dependencias e inicializa la base de datos"
	@echo "make start         Inicia la aplicación en segundo plano ($(URL))"
	@echo "make stop          Detiene la aplicación"
	@echo "make status        Indica si la aplicación está en marcha"
	@echo "make open          Abre la aplicación en el navegador (macOS)"
	@echo "make logs          Muestra el log de la aplicación"
	@echo "make run           Inicia la aplicación en primer plano (Ctrl+C para salir)"
	@echo "make test          Ejecuta todos los tests"
	@echo "make test-security Ejecuta solo los tests de seguridad"
	@echo "make check         Lint + tipos + tests"
	@echo "make verify-audit  Verifica la integridad del registro de auditoría"
	@echo "make checkpoint    Muestra el checkpoint actual del registro de auditoría"
	@echo "make synthetic     Regenera los datos sintéticos de evaluación (data/synthetic/)"

install:
	@command -v uv >/dev/null || { echo "Falta uv. Instálalo con: brew install uv"; exit 1; }
	uv sync
	uv run security-lab init

start:
	@mkdir -p var
	@if [ -s $(PID) ] && kill -0 $$(cat $(PID)) 2>/dev/null; then \
		echo "Ya está en marcha: $(URL)"; \
	else \
		[ -x $(VENV)/bin/streamlit ] || { echo "Ejecuta primero: make install"; exit 1; }; \
		nohup $(VENV)/bin/streamlit run app/main.py > $(LOG) 2>&1 & echo $$! > $(PID); \
		echo "Security Lab iniciado en $(URL) (logs: $(LOG))"; \
	fi

stop:
	@if [ -s $(PID) ] && kill -0 $$(cat $(PID)) 2>/dev/null; then \
		kill $$(cat $(PID)) && echo "Security Lab detenido"; \
	else \
		echo "Security Lab no estaba en marcha"; \
	fi
	@: > $(PID)

restart: stop start

status:
	@if [ -s $(PID) ] && kill -0 $$(cat $(PID)) 2>/dev/null; then \
		echo "En marcha (PID $$(cat $(PID))): $(URL)"; \
	else echo "Detenido"; fi

open:
	@open $(URL)

logs:
	@tail -n 50 $(LOG)

run:
	$(VENV)/bin/streamlit run app/main.py

test:
	uv run pytest

test-security:
	uv run pytest -m security

lint:
	uv run ruff check src app tests
	uv run ruff format --check src app tests

typecheck:
	uv run mypy

check: lint typecheck test

verify-audit:
	uv run security-lab verify-audit

checkpoint:
	uv run security-lab checkpoint

synthetic:
	uv run python scripts/generate_synthetic.py
