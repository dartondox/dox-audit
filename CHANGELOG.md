## 0.1.0

- First version. `dox audit` finds five types of security problem in a Dox app:
  - `write-auth`: a write route with no auth middleware.
  - `hidden-secret`: a secret field that is in the JSON of a model.
  - `body-validation`: a controller that reads input with no validation.
  - `raw-sql`: SQL with a value in its text.
  - `cors-origin`: CORS that allows every origin.
- `lib/config/audit.dart` ignores routes, stops rules and adds your own rules. `dox audit:install` writes this file.
- `dox audit` uses the `dox` CLI that started it, so `dox` does not have to be on PATH.
- It needs `dox_core`, `dox_builder` and the `dox` CLI 3.3.0 or later.

## 0.0.1-dev.1

- A placeholder with no code.
