# Contributing to agy-orch

## Developer Setup
- Use Go **1.27+** (see `go.mod` for the exact version)
- Fork and branch from `main`
- Install dependencies: `go mod tidy`

## Building and Testing
- Lint: `go vet ./...`
- Test: `go test ./...`
- Race/coverage: `go test -race ./...`

## Workflow
1. Fork, then branch by feature/fix.
2. Commit in logical units, reference issues if applicable.
3. Run `go vet ./...` and pass tests before submitting a Pull Request (PR).
4. No secrets/tokens/PIIs in code or tests.
5. PRs run CI, must pass before review/merge.
