.PHONY: a1-test a1-up a1-down orchestrator-local

a1-test:
	cd apps/a1-notes-api && python -m pytest tests/property -q

a1-up:
	docker compose -f apps/a1-notes-api/docker-compose.yml up -d --build

a1-down:
	docker compose -f apps/a1-notes-api/docker-compose.yml down

orchestrator-local:
	python -m pipeline.orchestrator --skip-docker --parent HEAD --child HEAD
