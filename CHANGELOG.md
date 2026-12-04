# Changelog

## 0.3.0

- Template injection now attempts break-out sequences (closing an enclosing expression,
  tag, comment or string) when a bare expression does not evaluate, finding sinks that sit
  inside an existing template construct.
- Injection points extended beyond query and form parameters to JSON request bodies (every
  string leaf), common request headers (User-Agent, Referer, X-Forwarded-For/Host) and
  cookie values.

## 0.2.0

- Template injection is now confirmed inside two unique boundary markers and verified with a
  second independent arithmetic expression, eliminating coincidental-number false positives
  and reflected-expression false negatives.
- Confidence is graded: two confirmed expressions report high, a single one reports medium.
- Command injection time payloads are separated by operating system and labelled, and the
  Linux-hanging `ping -n` payload is only used in the Windows set.
- Blind command injection confirms with a doubled-delay scaling check, rejecting constant
  slow endpoints and timed-out hangs.
- Added `${IFS}` and Windows single-ampersand command separators.
- Template engine fingerprinting distinguishes Nunjucks, FreeMarker and Mako from the
  engines that share the `49` result.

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
