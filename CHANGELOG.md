# Changelog

## 0.1.0

- Add read-only CLI checks for 12 Linux filesystem, kernel, and IPv4 controls,
  with terminal, JSON, and standalone HTML reporting.
- Require evidence for a passing result and reject incomplete evidence
  returned as a pass. Validate numeric domains and IPv4 inventories before
  evaluating policy.
- Preserve the declared network role and evidence source in report schema 2.
  Include the category and corrective guidance for every built-in check.
- Redesign the HTML report with responsive category sections, status
  indicators, and a hash-restricted embedded stylesheet.
- Add reproducible synthetic reports for a non-router and a router, and
  document the baseline, report schema, validation, and release checklist.
