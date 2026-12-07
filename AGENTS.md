# Warden agent notes

- Unit tests use offline registry fixtures, not the public npm registry.
- MCP standard output is reserved for protocol frames; send diagnostics to stderr.
- Keep dependency verification scoped to recorded evidence. Missing evidence is incomplete, not passing.
