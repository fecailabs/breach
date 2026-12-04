# Changelog

## 0.1.0

Initial release.

- Server-side template injection detection via arithmetic expressions in ten template
  syntaxes, confirmed by evaluated-product reflection with verbatim-expression exclusion.
- Template engine fingerprinting for Jinja2, Twig, Ruby ERB, Velocity, FreeMarker, Smarty
  and Razor using distinguishing arithmetic output.
- Command injection detection by output reflection across shell metacharacter separators.
- Blind command injection detection by injected delay with a reproduced-delay confirmation.
- Query-string and application/x-www-form-urlencoded body parameters.
- Selectable techniques, repeatable headers, cookies, proxy, method override and insecure TLS.
- Concurrent scanning with per-worker delay and adaptive timeout.
- Human-readable and JSON output.
