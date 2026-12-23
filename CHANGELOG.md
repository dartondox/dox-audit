## Unreleased

- Fix: `dox audit` failed when no `dox` executable was on PATH, for example with `dart pub global run`. It now uses the CLI that started it. This needs a new `dox` CLI. With an older CLI, `dox` must be on PATH.

## 0.0.1

- First version. `dox audit` finds five types of security problem in a Dox app:
  - `write-auth`: a write route with no auth middleware.
  - `hidden-secret`: a secret field that is in the JSON of a model.
  - `body-validation`: a controller that reads input with no validation.
  - `raw-sql`: SQL with a value in its text.
  - `cors-origin`: CORS that allows every origin.
- `lib/config/audit.dart` ignores routes, stops rules and adds your own rules. `dox audit:install` writes this file.
