# Local defensive source review

Use this scanner on local code you are authorized to review. It uses the Python 3.12 standard library. It reads source text, never compiles or executes it, and makes no network requests. It does not discover deployments, create issues, contact maintainers or upload results.

## Run privately

From the repository root, select a small trusted source directory. Use an output directory outside the repository.

```sh
umask 077
review=$(mktemp -d)
python3 -B -S -m scanner.cli ./contracts \
  --out "$review/report.json" --watchlist "$review/watchlist.json" \
  --advisory "$review/private.md" --sarif "$review/review.sarif"
```

- `--out` writes pinned `scan-report/1` JSON. Without it, JSON goes to stdout unless an advisory or SARIF was requested. In that case the CLI prints only warnings and pins on stderr.
- `--watchlist` groups local files into `watchlist-target/1`. Addresses are blank unless you provide `--address-map` with relative paths mapped to 20-byte hex addresses. `--chain-id` is metadata. There are no live lookups.
- `--min-severity low|medium|high|critical` filters all exports. The default is low. Exit 0 means the review completed, even if it produced findings. Exit 1 indicates a file or validation error. Invalid command syntax exits 2.
- `--advisory` writes one private Markdown draft with source line ranges, suggested fixes, evidence digests and regression checklists.
- `--sarif` writes deterministic SARIF 2.1.0 for an authorized private review environment. Sharing the file or CI logs can expose sensitive information. No upload step is included.

The CLI omits raw source snippets and absolute source paths. Relative paths, labels, rule IDs, optional address metadata and hashes can still be sensitive. Keep sources and outputs private, use non-sensitive names and inspect exports before sharing. Lower-level Python findings may contain source excerpts. SHA-256 pins cover serialized evidence and detect edits when compared with a trusted copy. They do not establish authorship or validate a conclusion.

Use ordinary UTF-8 files with simple relative paths. The CLI rejects symlink inputs and outputs, unsafe locations, overlapping output paths and unsupported single-file inputs. It supports Solidity, JS, TS and Python. Generated and dependency directories listed in `detectors.IGNORED_DIRS` are excluded. Keep reviews to 500 files, 512 KiB each, 8 MiB in total, 2,000 findings before filtering and 8 MiB per export. Existing ordinary outputs can be replaced. Writes are atomic per file, so after an I/O error check every output before using it.

## Disclosure decisions

**PRIVATE DISCLOSURE REQUIRED** applies to high or critical findings. Keep the whole draft private. Check the project's SECURITY.md for a designated route such as GitHub Private Security Advisories, an in-scope Immunefi program or SEAL 911. Never disclose a live-TVL issue in a public PR.

**SAFE PUBLIC PR CANDIDATE** applies to medium or low findings only after human review and explicit authorization. Reassess impact first. If there is uncertainty or funds may be live, use a private route. A filter, clean report or proposed classification never authorizes publication.

## Solidity review prompts

| ID | Severity · confidence | Review prompt and false-positive guard |
| --- | --- | --- |
| SOL-008 | High · medium | Public initialization without a visible one-time modifier. Skips internal helpers and recognized initializer or reinitializer modifiers. |
| SOL-009 | Medium · medium | Upgradeable implementation missing a constructor lock. Checks each concrete contract separately for an Initializable or Upgradeable base and a local constructor lock. |
| SOL-010 | High · medium | UUPS authorization hook without a recognized role, owner check or enforcing helper. Review inherited controls. |
| SOL-011 | Medium · medium | Direct raw signature recovery. Prefer OpenZeppelin ECDSA with rejection of zero and unexpected signers. Library recovery alone does not trigger this rule. |
| SOL-012 | High · low | Public state-changing signature action without visible typed domain and nonce consumption. Skips read-only helpers. Manually check chain, verifying contract and signed fields. |
| SOL-013 | Medium · low | Price or valuation function with a spot read and ratio arithmetic. Requires reserve data or multiple balance reads. Review TWAP and independent feed checks. |
| SOL-014 | Medium · medium | Round data without visible positive-answer and age checks. Looks for guards referencing the actual tuple fields before return. |
| SOL-015 | Medium · low | Direct supply and asset arithmetic in share conversion or preview. Recognizes paired virtual terms. Check locked seed shares and rounding manually. |
| SOL-016 | High · medium | Transfer source is an address parameter. Recognizes prior caller binding or role checks. Review any separate delegated consent. |
| SOL-017 | High · medium | External operation with both destination and input parameters. Checks earlier caller authorization. Fixed targets or fixed input alone do not trigger it. |

These checks operate on comment- and string-masked text. They do not resolve imports, inheritance, modifier semantics, aliases or control flow. A guard name can hide a missing check and a custom helper can produce a false alarm. Severity indicates potential impact if confirmed. Confidence describes how much context the pattern can see. Check the code before acting, including what happens on every branch and whether checks precede effects.

The existing SOL-001 through SOL-007 cover general authorization, origin checks, call results, interaction ordering, delegation, destruction and compiler pinning. SCR-001 through SCR-003 cover possible embedded secrets, TLS verification and approval scope. One function can raise multiple distinct review prompts.

## Reproduce calibration

```sh
python3 -B -S -m unittest discover -s scanner -p 'test_*.py' -v
python3 -B -S -m scanner.benchmark
python3 -B -S -m scanner.benchmark --json --out "$review/scorecard.json"
```

The built-in synthetic corpus contains 51 examples covering 20 rules, including one review and one hardened fragment per new rule. Each case contributes at most one match per rule ID. Precision uses the detected case-rule pairs as denominator and recall uses expected pairs. The benchmark pins the fixture corpus and the deterministic `scanner-benchmark/1` summary. It exits 2 on mismatches. Calibration is a regression check on authored examples. It estimates neither real-world accuracy nor contract safety.

### Private Foundry checklist

From the repository root, use an authorized local source tree and keep outputs private.

```sh
python3 -B -S -m scanner.cli ./contracts --forge-checklist review.md --ast-input build-info.json
```

Omit `--ast-input` for file and line references alone. The optional JSON file
(up to 8 MiB) pairs Solidity standard JSON `input` and `output` objects, with
inline source content and source-unit ASTs. Use a trusted build of the same
sources with paths relative to the scan root. A single-file scan uses the basename.
No compiler, project script or Foundry test runs during export.

The checklist uses existing severity-filtered Solidity review items. Matching
UTF-8 content hashes and unambiguous compiler byte ranges allow a contract
and function label. This checks the supplied input, without authenticating the
compiler output. Missing, malformed or stale metadata can leave labels out.
Symlinks and overlapping output paths are rejected. Review names before sharing.

Detection remains regex-based. The checklist moves matching items into
**Confirm existing safeguards** when compiler declaration IDs bind a supported
guard in the compiler's linearized hierarchy. Supported patterns include a
caller check against an immutable address, a boolean initialization check
followed by setting that flag, and a base constructor setting the same flag.
A single modifier or one direct nonvirtual internal helper may provide the check.

These are local observations, not proof of safety. Verify other writes, overrides,
proxy storage and all paths manually. Unresolved references, multiple modifiers,
virtual helpers and complex control flow can leave items in ordinary review.
No report findings are suppressed. The bundled benchmark is synthetic.
No third-party noise or recall estimate is available.

### Calibration scope

SOL-007 skips units declaring only interfaces, libraries or abstract contracts.
Mixed units with a concrete contract and files with no recognized declaration
retain the check. An exact version may include a leading equals sign.
Pin compiler settings in the consuming build, including for linked libraries.

The checklist and AST reader build on draft #4 (2afbcee). SOL-001 and SOL-012
can list up to four direct, resolved internal or private helpers for review.
A call can be conditional or unrelated. Check authorization before writes and
trace the signed digest, signer and nonce consumption across inherited code.
Helper labels alone never move items to the safeguards section. Existing
text heuristics can miss cases even without compiler metadata.
