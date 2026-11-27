# Contributing

Thanks for helping improve ReconOne. Keep changes small, focused, and honest.

## How to contribute

1. Fork the repository and create a branch for your change.
2. Make a focused change. One pull request should do one thing.
3. Add or update a test in `tests/` if your change adds behaviour.
4. Run the tests before you open the pull request:

```sh
python -m unittest discover -s tests -q
```

5. Run the tool on `example.com` if your change touches a recon module, and check that the run still exits 0 and still produces `report.html`, `report.json`, `report.md`, and `report.pdf`.
6. Open a pull request with a clear description: what changed, why, and what you verified.

## Rules

- Passive by default. Do not make any active check run without `--active`.
- In-scope only. Do not add anything that tests a target without permission.
- Never invent data. A failed or skipped source must be recorded as failed or skipped, with its reason.
- Never log a secret, API key, or token value.
- Keep the CLI backwards compatible where possible. If a flag changes, update `README.md` and `--help` in the same pull request.
- No new required dependency without a good reason, and no required API key, browser, or paid service.
