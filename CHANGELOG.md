## 0.1.0-dev.1

- First version. `dox audit` finds five types of security problem in a Dox app:
  - `write-auth`: a write route with no auth middleware.
  - `hidden-secret`: a secret field that is in the JSON of a model.
  - `body-validation`: a controller that reads input with no validation.
  - `raw-sql`: SQL with a value in its text.
  - `cors-origin`: CORS that allows every origin.
- `lib/config/audit.dart` ignores routes, stops rules and adds your own rules. `dox audit:install` writes this file.
- `dox audit` uses the `dox` CLI that started it, so `dox` does not have to be on PATH. This needs a `dox` CLI later than 3.2.5. With an older CLI, `dox` must be on PATH.
- This is a prerelease for Dox 3.3. It needs the `dox describe` command, which is not in `dox` CLI 3.2.5.

## 0.0.1-dev.1

- A placeholder with no code.
