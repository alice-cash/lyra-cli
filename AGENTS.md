# Working on Lyra

- Treat signed sessions and exports as read-only evidence. Use a temporary copy for tamper tests. Keep bundled verifiers, manifests, and receipts intact, and use the current repository verifier when checking older sessions.
- Use synthetic transcripts, disposable keys, and a local timestamp authority for tests. Keep real session contents, secrets, and private keys out of fixtures, logs, and commits.
- When changing an evidence format, update the C# and standalone Python verifiers together and check both against existing formats. Preserve signed bytes when moving or exporting older evidence.
- Use the localization catalogs for user-facing CLI text. Keep serialized evidence and hash inputs locale-independent.

Build and run the unit and integration tests from the repository root:

```sh
dotnet build -c Release
dotnet run --project tests/unit/Lyra.UnitTests.csproj -c Release
PYTHONDONTWRITEBYTECODE=1 python3 tests/checkpoints.py
PYTHONDONTWRITEBYTECODE=1 python3 tests/localization.py
PYTHONDONTWRITEBYTECODE=1 python3 tests/signals.py
```
