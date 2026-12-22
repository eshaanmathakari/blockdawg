# FROZEN — Proactive Static Scanner

This package (`scanner/`) is **frozen** as of Wave 4 to keep repository focus on
BlockDawg's core mission: **open, reproducible, exact-accounting real-hack forensics**.

- All existing detectors, benchmarks, and unit tests remain intact and runnable in CI.
- Do **not** add new rules, adapters, or integrations here until real-hack tracer
  benchmarks (starting with Ronin 2022) pass independent blind-key evaluation.
- Existing CLI and calibration benchmark remain available via `python3 -m scanner.cli`
  and `python3 -m scanner.benchmark`.
