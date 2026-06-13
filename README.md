# SE Assignment Solver (Clean Layered Architecture)

This repository implements a complete, production-style solver for the 4-layer engineering assessment API.

## Architecture

- `SEAssignment.Domain`
  - Pure domain models and constants.
- `SEAssignment.Application`
  - Use-case orchestration and layer-solving services.
  - Endpoint discovery strategy for hidden endpoints.
- `SEAssignment.Infrastructure`
  - Resilient HTTP client implementation with auth/retry/rate-limit handling.
- `SEAssignment.Cli`
  - Command-line runner, configuration, artifact generation, and submission commands.

## Configuration

File: `SEAssignment.Cli/appsettings.json`

- `AssessmentApi:BaseUrl` is prefilled.
- Set the API key using environment variable (recommended):

```powershell
$env:SEASSESSMENT_ASSESSMENTAPI__APIKEY="sa_your_real_key_here"
```

You can also place it directly in `appsettings.json`, but avoid committing secrets.

## Commands

Run from solution root:

```powershell
dotnet run --project SEAssignment.Cli -- health
dotnet run --project SEAssignment.Cli -- discover
dotnet run --project SEAssignment.Cli -- clock
dotnet run --project SEAssignment.Cli -- layer1
dotnet run --project SEAssignment.Cli -- layer2
dotnet run --project SEAssignment.Cli -- layer3
dotnet run --project SEAssignment.Cli -- layer4
dotnet run --project SEAssignment.Cli -- run-all
```

Submissions:

```powershell
dotnet run --project SEAssignment.Cli -- submit layer1 "<sha256_or_expected_value>" "Layer 1 submission"
dotnet run --project SEAssignment.Cli -- submit layer2 "<decryption_answer>"
dotnet run --project SEAssignment.Cli -- submit layer3 "<alphabetic_answer>"
dotnet run --project SEAssignment.Cli -- submit layer4 "analysis" "Interesting findings about null ratios and key frequency"
dotnet run --project SEAssignment.Cli -- submit repo "https://github.com/your/repo"
```

## Output Artifacts

The CLI writes evidence to:

- `artifacts/` for run outputs
- `challenges/core-layers/` for challenge evidence files

These files are useful for your assessment README and commit trail.

## Notes on Hidden Endpoints

The client probes a curated list of likely endpoint paths (clock, dataset, key, submission, and layer aliases).
It selects successful endpoints dynamically, so the same code adapts when the platform changes route names.

## Rate Limit and Reliability

- Handles transient network failures with exponential backoff.
- Retries on HTTP 429 and 5xx up to configured max retries.
- Captures response headers and error envelope (`{ "error": "..." }`).

## Assessment Workflow Recommendation

1. Run `health` first (does not start the clock).
2. Export your API key env variable.
3. Run `discover`, then `run-all`.
4. Verify artifacts and candidates, then submit each layer.
5. Submit `repo` URL last.
