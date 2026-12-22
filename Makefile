.PHONY: help install test test-cov lint format validate-configs simulate fuzz build docker-build up down logs clean

PYTHON := python3
COMPOSE := docker compose -f docker/docker-compose.yml
IMAGE := ran-pqc-ai-safety-sim:local

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'

install: ## Install runtime and development dependencies
	$(PYTHON) -m pip install --upgrade pip
	$(PYTHON) -m pip install -r requirements.txt -r requirements-dev.txt

test: ## Run the full pytest test suite
	$(PYTHON) -m pytest -v tests/

test-cov: ## Run pytest and enforce 90% branch coverage
	$(PYTHON) -m pytest -v --cov=src --cov-report=term-missing tests/

lint: ## Run static analysis, formatting, type and security checks
	$(PYTHON) -m ruff check src/ tests/
	$(PYTHON) -m black --check src/ tests/
	$(PYTHON) -m mypy src/
	$(PYTHON) -m bandit -q -c pyproject.toml -r src/

format: ## Format the code
	$(PYTHON) -m black src/ tests/

validate-configs: ## Check configs against the README, MATLAB sources and dashboard
	$(PYTHON) -m pytest -q tests/test_configs.py

simulate: ## Run a 200-slot adversarial closed-loop simulation
	$(PYTHON) -m src.bridge.live_matlab_bridge --slots 200 --inject-adversarial

fuzz: ## Run the 1,000-slot stress simulation used by the nightly workflow
	$(PYTHON) -m src.bridge.live_matlab_bridge --slots 1000 --inject-adversarial --mean-snr 5

build: ## Build the wheel and source distribution
	$(PYTHON) -m build

docker-build: ## Build the container image
	docker build -f docker/Dockerfile -t $(IMAGE) .

up: ## Build and start the observability stack in detached mode
	mkdir -p artifacts
	$(COMPOSE) up -d --build

down: ## Stop and remove containers and networks
	$(COMPOSE) down

logs: ## Tail logs from all running containers
	$(COMPOSE) logs -f

clean: ## Remove build output, caches and coverage data (keeps artifacts/)
	rm -rf .pytest_cache .mypy_cache .ruff_cache .coverage htmlcov build dist *.egg-info
	find . -type d -name "__pycache__" -not -path "./.venv/*" -prune -exec rm -rf {} +
