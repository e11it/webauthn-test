SHELL := /bin/zsh

.PHONY: backend-run frontend-run backend-build frontend-build test fmt compose-up compose-down deps

deps:
	cd backend && go mod tidy
	cd frontend && npm install

backend-run:
	cd backend && go run .

frontend-run:
	cd frontend && npm run dev

backend-build:
	cd backend && go build ./...

frontend-build:
	cd frontend && npm run build

test:
	cd backend && go test ./...

fmt:
	cd backend && gofmt -w *.go

compose-up:
	docker compose up --build

compose-down:
	docker compose down -v

