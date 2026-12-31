# Synthetic audit demonstrations

These reports come from the built-in controls and renderer with a fixed
evidence reader and UTC observation window. They describe fixture inputs.

| Scenario | Terminal | JSON | Standalone visual report |
| --- | --- | --- | --- |
| Non-router, full catalog | [workstation.txt](reports/workstation.txt) | [workstation.json](reports/workstation.json) | [workstation.html](reports/workstation.html) |
| Router, IPv4 selection | [router.txt](reports/router.txt) | [router.json](reports/router.json) | [router.html](reports/router.html) |

For the non-router, the resulting counts are 7 passes, 3 confirmed failures,
and 2 unavailable checks. The filesystem and IPv4 sections show how confirmed
failures can retain partial evidence. For the router, two role-dependent
controls are out of scope, and the independent source-routing control passes.

Open a downloaded HTML example in a browser to see the layout and status
indicators. Each report contains its own stylesheet and works offline.
Resize the browser to explore the same cards on wide and narrow screens.

## Reproduce

From the repository root with the locked dependencies installed:

```sh
uv run --no-sync python examples/generate_reports.py
```

The generator writes all three formats for both scenarios to
`examples/reports/`. Use `--output-dir PATH` to generate to a separate
directory. It calls the normal runner and renderers with a fixture reader
and uses fixed timestamps for reproducibility. Keep real audit exports in
the ignored top-level `reports/` directory.
