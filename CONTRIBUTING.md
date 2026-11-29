# Contributing

Thanks for contributing. This project is security-adjacent; changes should be deliberate and easy to review.

## Basic workflow

1. Fork the repository and create a feature branch:
   ```bash
   git checkout -b feature/<name>
   ```

2. Make changes with well described commits. Before opening the PR, run:
   ```bash
   gofmt -l .           # must print nothing
   go vet ./...
   go test ./...
   npm test            # JavaScript regression tests; requires Node.js 18+
   ./build-tailwind.sh  # only if you touched templates or Tailwind classes
   ```

3. Open a pull request:

   * Describe what changed and why
   * Include screenshots for UI changes
   * Include migration notes if you changed configuration/DB behavior

## Coding and review expectations

* Prefer readable code over "clever code".
* Keep public-facing behavior documented (docs or inline help).
* Do not introduce new external network calls by default; make them opt-in where possible.
* For changes affecting auth or callback handling, include a short threat-model note in the PR description.
* To add a UI language, copy `pkg/web/locales/en.json`, translate every value, and save it as `pkg/web/locales/<lang>.json` with a lowercase locale code (for example `es`, `de_ch`, `pt_br`).

## Reporting security issues

If you believe you found a security issue, do not open a public issue. Report it privately as described in [SECURITY.md](SECURITY.md), with the steps to reproduce it and an impact assessment.