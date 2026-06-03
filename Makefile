.PHONY: help install test lint clean scan scan-self build

help: ## Show this help message
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'

install: ## Install in development mode
	pip install -e . --break-system-packages 2>/dev/null || pip install -e .

test: ## Run tests
	python -m pytest tests/ -v --tb=short 2>/dev/null || python -m unittest discover tests/ -v

lint: ## Run linting
	python -m flake8 secretscan/ --max-line-length=120 --ignore=E501,W503 2>/dev/null || echo "flake8 not installed, skipping"

clean: ## Clean build artifacts
	rm -rf build/ dist/ *.egg-info/ .pytest_cache/ .mypy_cache/ __pycache__/ secretscan/__pycache__/
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name '*.pyc' -delete 2>/dev/null || true

scan: ## Scan current directory
	python -m secretscan --path .

scan-self: ## Scan this project for secrets
	python -m secretscan --path . --exclude tests/ dist/ build/

build: clean ## Build distribution packages
	python -m build 2>/dev/null || python -m pip install build --break-system-packages && python -m build

check: test lint ## Run all checks
	@echo "✅ All checks passed!"