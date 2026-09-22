.PHONY: sync test lint fmt serve docker-build docker-run

sync:
	uv sync

test:
	uv run pytest -q

lint:
	uv run ruff check src tests
	uv run ruff format --check src tests

fmt:
	uv run ruff format src tests
	uv run ruff check --fix src tests

serve:
	uv run carbonctl serve

docker-build:
	docker build -t carbonreceipt .

docker-run:
	docker run --rm -p 8000:8000 carbonreceipt
