# Taster agent behavior

Taster accepts a local Python repository or a public HTTPS Git URL. The operator supplies the task contract or chooses the default health check. The control plane holds its expected exit code, output substring, output file, and deadline.

## One proposal at a time

1. The host hashes the source scope and creates a snapshot. The sandbox mounts it read-only and copies it to its temporary working directory.
2. The planner receives sanitized observations from the sandbox. Each observation is limited to 4,000 characters and enclosed with a random nonce.
3. The control plane validates the action schema and repository policy before dispatch. A command may be tried once per verified dependency and configuration state. The controller rejects repeated preparation and inspection actions and stops when progress or budgets run out.
4. The control plane evaluates an eligible command against the trusted assertions. It fingerprints the working source before accepting a candidate recipe.
5. The control plane discards the first container. A new sandbox reads `recipe.json` and executes its typed actions through the same policy and evidence paths.
6. A successful replay is provisional until source, host scopes, cleanup, and the audit chain verify.

## Proposal types

| Action | Boundaries |
| --- | --- |
| `read_file`, `list_dir` | Relative paths inside the sandbox checkout. Trusted probes refuse symlink traversal. |
| `install_deps` | Declared package names and the local project. The control plane chooses the wheelhouse. |
| `write_env_file` | Static placeholder values in a new `.env` file |
| `copy_example_config` | An example copied to its matching runtime configuration path |
| `run_command`, `propose_smoke_test` | A declared entry point, a repository Python script, or an allowed module. The executor uses argv and a hard container timeout. |

The planner can stop making proposals. The contract and replay determine the verdict.
