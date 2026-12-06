UV ?= uv

.PHONY: install lint format typecheck check test ci

install:
	$(UV) sync --all-groups --locked

lint:
	$(UV) run ruff check .

format:
	$(UV) run ruff format --check .

typecheck:
	$(UV) run mypy --strict .

check: lint format typecheck

test:
	$(UV) run pytest --cov=pipeline --cov=app --cov-fail-under=85 --cov-report=term-missing tests/

ci: check test
