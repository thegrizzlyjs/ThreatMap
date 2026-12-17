UV ?= uv
NPM ?= npm

.PHONY: install lint format typecheck check test ci web-install web-check web-test web-build web-audit web-e2e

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
	$(UV) run pytest --cov=pipeline --cov-fail-under=85 --cov-report=term-missing tests/

web-install:
	$(NPM) --prefix web install

web-check:
	$(NPM) --prefix web run check

web-test:
	$(NPM) --prefix web run test

web-build:
	$(NPM) --prefix web run build

web-audit:
	$(NPM) --prefix web run audit

web-e2e:
	$(NPM) --prefix web run test:e2e

ci: check test web-check web-test web-build web-audit web-e2e
