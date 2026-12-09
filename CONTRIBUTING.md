# Contributing

Thanks for helping make agent tool use safer.

## Setup

```bash
make setup   # uv sync (Python 3.12+)
make lint    # ruff format --check, ruff check, mypy --strict
make test    # pytest with an 85% coverage gate
make eval    # adversarial trajectory suite; must stay at 100% / 0 leaks
```

## Ground rules

- **Fail closed.** New options must default to the secure behavior, and invalid policy must
  refuse to load rather than be ignored.
- **Test first.** Bug fixes start with a failing test. Security fixes also add a trajectory to
  `evals/trajectories.jsonl` when they are observable over the wire.
- **Keep changes small** and focused; match the surrounding style.
- Never commit secrets. Test fixtures that look like credentials are assembled at runtime
  (see `examples/crm_mcp_server/data.py`).

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

Everyone taking part is expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
