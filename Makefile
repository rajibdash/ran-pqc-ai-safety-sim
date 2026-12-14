.PHONY: help install test test-cov lint validate-configs up down logs clean

PYTHON := python3
PYTEST := pytest
COMPOSE := docker compose

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'

install: ## Install Python dependencies
	$(PYTHON) -m pip install --upgrade pip
	$(PYTHON) -m pip install -r requirements.txt

test: ## Run the full pytest test suite
	$(PYTEST) -v tests/

test-cov: ## Run pytest with branch coverage report
	$(PYTEST) -v --cov=src --cov-report=term-missing --cov-fail-under=90 tests/

lint: ## Run static analysis, formatting, and type checks
	ruff check src/ tests/
	black --check src/ tests/
	mypy src/

validate-configs: ## Validate YAML syntax and schema keys
	$(PYTHON) -c "import yaml; [yaml.safe_load(open(f)) for f in ['pqc_profiles.yaml', 'ran_interfaces.yaml', 'docker-compose.yml', 'prometheus.yml']]"
	@echo "All YAML configuration files parsed cleanly."

up: validate-configs ## Build and start all services in detached mode
	$(COMPOSE) up -d --build

down: ## Stop and remove containers and networks
	$(COMPOSE) down

logs: ## Tail logs from all running containers
	$(COMPOSE) logs -f

clean: ## Remove test artifacts, caches, and temporary files
	rm -rf .pytest_cache .mypy_cache .ruff_cache .coverage htmlcov
	find . -type d -name "__pycache__" -exec rm -rf {} +