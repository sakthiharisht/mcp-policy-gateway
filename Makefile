# Developer entry points. Requires uv (https://docs.astral.sh/uv/).
.PHONY: setup lint format typecheck test eval demo run-crm run-gateway up down clean

setup: ## install runtime + dev dependencies into .venv
	uv sync

lint: ## formatting, lint and type checks
	uv run ruff format --check .
	uv run ruff check .
	uv run mypy

format:
	uv run ruff format .
	uv run ruff check --fix .

typecheck:
	uv run mypy

test: ## unit + end-to-end tests (SQLite; set TEST_DATABASE_URL for Postgres)
	uv run pytest

eval: ## adversarial trajectory suite -> evals/results/scorecard.md
	uv run python -m evals.run

demo: ## interactive tour (add --auto via `uv run python -m examples.crm_mcp_server.demo --auto`)
	uv run python -m examples.crm_mcp_server.demo

run-crm: ## mock CRM upstream on :8001
	uv run python -m examples.crm_mcp_server.server --port 8001

run-gateway: ## gateway on :8080 (reads GATEWAY_* from .env)
	uv run python -m mcp_policy_gateway

.env: ## generate random local secrets for docker compose
	uv run python scripts/make_env.py > .env

up: .env ## gateway + CRM + Postgres + Redis + Arize Phoenix
	docker compose up --build

down:
	docker compose down -v

clean:
	uv run python -c "import shutil; [shutil.rmtree(p, ignore_errors=True) for p in ('.pytest_cache', '.mypy_cache', '.ruff_cache', 'htmlcov', 'evals/results')]"
