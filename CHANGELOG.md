## Unreleased

- First version. `dox audit` finds five types of security problem in a Dox app:
  - `write-auth`: a write route with no auth middleware.
  - `hidden-secret`: a secret field that is in the JSON of a model.
  - `body-validation`: a controller that reads input with no validation.
  - `raw-sql`: SQL with a value in its text.
  - `cors-origin`: CORS that allows every origin.
- `lib/config/audit.dart` ignores routes, stops rules and adds your own rules. `dox audit:install` writes this file.
