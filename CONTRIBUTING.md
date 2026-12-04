# Contributing

Contributions are welcome. Please open an issue to discuss significant changes before
sending a pull request.

## Development

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
```

`gofmt -l .` must print nothing and `go vet ./...` must pass before a pull request.

## Structure

- `internal/cli` parses flags, standard input and targets.
- `internal/httpx` is the HTTP client and records per-request elapsed time.
- `internal/payload` builds template-injection expressions and command-injection payloads.
- `internal/engine` fingerprints template engines from distinguishing arithmetic output.
- `internal/detect` confirms expression evaluation and output reflection.
- `internal/scan` drives per-parameter template and command injection testing.
- `internal/output` renders human-readable and JSON findings.

Add a template engine signature in `internal/engine` with a distinguishing payload and
expected output, and cover it with a test.

## Scope

breach is for authorised security testing and research. Only test applications you own or
are explicitly permitted to assess.
