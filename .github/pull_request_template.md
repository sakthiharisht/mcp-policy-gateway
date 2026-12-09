## What and why

<!-- What this changes and the problem it solves. Link the issue if there is one. -->

## Checklist

- [ ] Tests cover the change (bug fixes start with a failing test)
- [ ] `make lint`, `make test` and `make eval` pass locally
- [ ] New options default to the secure behavior; invalid policy refuses to load
- [ ] Security fixes observable over the wire add a trajectory to `evals/trajectories.jsonl`
- [ ] Docs updated (README, `docs/THREAT_MODEL.md`) if behavior changed
