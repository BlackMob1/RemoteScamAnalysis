# Analysis workflows

## TRACE

1. Discover decompiled sample trees and reconcile explicit cohort labels.
2. Extract manifests, app metadata, technology signatures, protection markers and implementation evidence.
3. Analyze local code context, network targets, communication paths and supported cross-component relations.
4. Measure code reuse, infrastructure linkage, and changes across observations. Report coverage and evidence status separately from findings.

Input artifacts are read locally; output must be a separate directory. `--archive` generates a local results archive; it is not a public-release archive. `--sample-timeout` controls the per-sample processing time. `--resume` validates compatible input checkpoints. Use `--help` for the full set of arguments.

The original Java image helper is represented by optional Python/Pillow dHash processing. Although both use a 9×8 grayscale grid and adjacent-pixel comparison, image conversion and resampling can differ across implementations. Image hash comparisons requiring exact historical matching should use the same method across observations.

## Endpoint analysis

CrossRepFlow supports static native configuration recovery, JavaScript constant recovery, and endpoint attribution. It does not execute JavaScript or APKs. Its cohort-level reports are tied to the 2,122-app research roster.

The corresponding `--audit` JSON contains these fields:

| Field | Type / meaning |
|---|---|
| `roster` | Array of 2,122 unique sample rows; each contains ten ordered fields |
| `excluded_hashes` | Array of audited exclusion hashes |
| `e2_hashes`, `e3_hashes` | Arrays of attribution-rule hashes |
| `u_pending_non_yun_hashes` | Array of pending-audit hashes |
| `prior_verified_apks` | Mapping of sample IDs to previously verified endpoint records (original audit field also accepted) |
| `extra_noise_ip_hashes` | Optional array of SHA-256 hashes of additional audited noise IPs |

The ten roster fields are `sample_id`, `cohort`, `route`, `cluster`, `in_old_1328`, `old_status`, `code_carrier`, `audit_bucket`, `cond_union`, and `primary_layer`. An audit file corresponding to the analysis module is required for corpus analysis. A previous local endpoint result directory may provide `LOCAL_ONLY_UNMASKED_ENDPOINTS.csv` for historical linkage. The output directory contains a local unmasked ledger, checkpoints and an IPv4-masked report archive; even masked archives may contain sensitive domain names or sample identifiers and are not intended for public distribution.

Use a fresh output directory when changing the input corpus, audit file, or report schema. Existing checkpoints from earlier schemas should be regenerated. The `--force` option restarts the endpoint checkpoint processing.

## Additional utilities

From the repository root, after installation:

- `python tools/rebuild_network_targets.py --help`: rescan network targets from compatible checkpoints.
- `python tools/recover_resource_labels.py --help`: recover application labels from existing resource artifacts.
- `python scripts/run_ch5_existing_parallel.py --help`: run the local communication-analysis workflow.
- `python scripts/report_from_checkpoints.py --help`: regenerate reporting from saved checkpoints.
- `python scripts/apply_review_decisions.py --help`: incorporate cohort-review decisions into labels.
- `python scripts/lookup_historical_dns.py --help`: optional historical DNS query via VirusTotal. This is separate from offline analysis and requires an authorized domain set and an API key supplied through `VT_API_KEY`. Queries may disclose indicators to the service.

## Evidence interpretation

`recovered_network_targets.csv` prioritizes values linked to request construction or configuration use. `local_network_targets.csv`, `symbolic_network_routes.csv`, and `network_targets_review_only.csv` preserve local, symbolic and review-level candidates separately. Raw occurrences under `audit/` are not confirmed servers. Infrastructure enrichment requires locally acquired MMDB files; no MMDB is bundled. GeoLite2 data is available from MaxMind (https://www.maxmind.com/), subject to its terms.

Static code relations do not establish executed behavior or historical traffic. Shared hosts, ASNs, application code or communication projects support technical linkage, not actor attribution. Partial or failed analyses should remain visible when reporting coverage.
