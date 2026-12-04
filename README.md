# breach

A fast, dependency-free scanner for server-side template injection and command
injection. breach injects arithmetic template expressions and shell payloads into every
query and body parameter, confirms execution by effect rather than by reflection alone,
and fingerprints the template engine behind a confirmed injection.

## Features

- **Template injection** detection using distinctive random arithmetic in ten template
  syntaxes (`{{ }}`, `${ }`, `${{ }}`, `#{ }`, `<%= %>`, `{ }`, `*{ }`, `@( )`, `~{ }` and
  Velocity `#set`). The expression is injected between two unique boundary markers and a
  finding requires the evaluated product to appear in that region while the verbatim
  expression does not; a second independent expression then confirms it, which rules out
  coincidental numbers and plain reflection.
- **Template engine fingerprinting** for Jinja2, Twig, Ruby ERB, Velocity, FreeMarker,
  Smarty and Razor, using arithmetic that each engine evaluates differently.
- **Command injection** detection by output reflection across `;`, `|`, `||`, `&&`, `&`,
  newline, `$( )` and backtick separators.
- **Blind command injection** detection by injected delay, requiring the slow response to
  reproduce to suppress network-jitter false positives.
- Injection across query-string and `application/x-www-form-urlencoded` parameters, JSON
  request-body string leaves, common request headers and cookie values.
- Template-injection break-out: when a bare expression does not evaluate, it retries after
  closing an enclosing expression, tag, comment or string, catching sinks nested inside an
  existing template construct.
- Selectable techniques, repeatable headers, cookies, method override, proxy, insecure
  TLS, concurrency and per-worker delay.
- Human-readable and JSON output.
- A single static binary with no third-party dependencies.

## Install

```bash
go install github.com/fecailabs/breach@latest
```

Or build from source:

```bash
git clone https://github.com/fecailabs/breach
cd breach
go build -o breach .
```

## Usage

```bash
breach "https://target.example/render?name=guest"
```

Read targets from standard input:

```bash
cat urls.txt | breach
```

Test body parameters, template injection only:

```bash
breach -technique s -d "template=hello" "https://target.example/preview"
```

### Options

| Flag | Description |
| --- | --- |
| `-d` | Request body; enables POST parameter testing |
| `-X` | HTTP method override |
| `-H` | Custom header, repeatable |
| `-b` | Cookie header |
| `-p` | Comma-separated parameters to test (default: all) |
| `-technique` | Techniques to use: `s` template injection, `c` command injection (default `sc`) |
| `-dt` | Seconds of injected delay for blind command tests (default 5) |
| `-c` | Concurrent requests (default 20) |
| `-t` | Per-request timeout in seconds (default 15) |
| `-delay` | Milliseconds between requests per worker |
| `-k` | Skip TLS certificate verification |
| `-proxy` | HTTP or SOCKS proxy URL |
| `-a` | User-Agent |
| `-json` | Write results as JSON |
| `-o` | Write output to a file |
| `-nc` | Disable coloured output |
| `-q` | Suppress the banner |
| `-version` | Print the version and exit |

## Scope

breach is for authorised security testing and research. Only test applications you own or
are explicitly permitted to assess.

## License

MIT, see [LICENSE](LICENSE).
