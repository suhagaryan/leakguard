# leakguard

Finds passwords, API keys and tokens before they reach a repository, and digs out the ones already hidden in git history.

**Level:** intermediate. **Needs:** Python 3.10 or later and git, with no other packages.

## Use

```bash
python3 leakguard.py path/to/project             # current files
python3 leakguard.py path/to/project --history   # every commit
python3 leakguard.py path/to/project --staged    # changes about to be committed
python3 leakguard.py . --format sarif > results.sarif
```

Secrets are always masked in the output. Exit codes: `0` clean, `1` findings, `2` error.

## Stop leaks before a commit

Save this as `.git/hooks/pre-commit` in your project and make it executable:

```bash
#!/bin/sh
exec python3 /path/to/leakguard.py . --staged
```

## How it works

- **Known formats:** AWS, GitHub, Slack, Google and Stripe keys, private keys and passwords in URLs.
- **Unknown formats:** values assigned to names such as `password` or `api_key`, if they look random enough. Randomness is measured with Shannon entropy.
- **History:** reads the lines added in each commit, so a deleted secret is still found.
- **Baseline:** `--write-baseline` accepts current findings. It stores hashes, not secrets.
- **False alarms:** add `leakguard:ignore` to a line to skip it.

## If it finds a real secret

1. Revoke or change the secret first.
2. Check logs for signs that it was used.
3. Then clean the history if needed. Old clones may still hold the secret.

## Limits

It does not check whether a key still works. It skips binary files and files over 2 MB, and history scans do not cover changes made only inside merge commits. A clean result does not prove that no secrets exist.

## Test

```bash
python3 -m unittest -v
```

## License

MIT. See `LICENSE`.
