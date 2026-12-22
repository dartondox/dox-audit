# dox_audit

`dox audit` finds security problems in a [Dox](https://github.com/dartondox) app before you deploy it. It reads your routes, your models and your code. It does not start the server, and it does not use AI. The same code always gives the same result.

## Install

`dox_audit` uses `dox describe`. It needs `dox_core` and `dox_builder` 3.3.0 or later, and a `dox` CLI that has `dox describe`.

```bash
dox add audit
dox build_runner:build
dox audit
```

`dox add audit` adds the package and writes `lib/config/audit.dart`.

```
lib/app/http/controllers/post.controller.dart:27  [write-auth] POST /api/posts has no auth middleware.
  Fix: Add AuthMiddleware() to the route or its group. If the route is public, ignore it in lib/config/audit.dart.

1 problem found.
```

| Exit code | Meaning |
| --- | --- |
| 0 | The audit found no problems. |
| 1 | The audit found problems. |
| 2 | The audit did not run. For example, the app does not compile, or the generated files are older than the code. |

Run `dox build_runner:build` before the audit, also in CI.

Use `dox audit --json` to get the result as JSON. `unchecked` lists the routes that a rule could not check. These are the write routes whose controller code was not found, each `Route.mount`, and `Route.fallback` with `when`. Check these routes yourself.

## Rules

| Rule | What it finds |
| --- | --- |
| `write-auth` | A POST, PUT, PATCH or DELETE route with no auth middleware. |
| `hidden-secret` | A text field with a name like `password`, `token` or `secret` that is in the JSON of the model. |
| `body-validation` | A controller method of a write route that reads the input with no DTO and no validation. |
| `raw-sql` | SQL that contains a value, like `'id = $id'`, and not a binding, like `'id = @id'`. |
| `cors-origin` | A `CORSConfig` with the origin `'*'`. |

## Configure

```dart title="lib/config/audit.dart"
const AuditConfig auditConfig = AuditConfig(
  authMiddleware: <String>['ApiKeyMiddleware'],
  ignore: <AuditIgnore>[
    AuditIgnore(rule: 'write-auth', route: 'POST /api/login'),
  ],
  disabled: <String>['cors-origin'],
);
```

- `authMiddleware`: the names of your own middleware that refuse a request with no user. The audit already knows `AuthMiddleware`, `Can`, `HasRole` and `ValidateSignature`. It also knows your classes that implement `IAuthMiddleware`.
- `ignore`: one rule for one route. Write the route as `dox route:list` shows it.
- `disabled`: the rules that do not run.

To ignore one line of code, put a comment at its end, or alone on the line above it:

```dart
// dox-audit: ignore raw-sql
query.orderByRaw('$column desc');
```

If a call has many lines, put the comment at the line of the method name, like `.orderByRaw(`.

A comment on a controller method does not ignore `write-auth`, because one method can have many routes. Use `ignore` in the config for a route. For `AuthMiddleware(optional: true)` in the call of a route, put the comment above that call.

## Write your own rule

Extend `AuditRule`. A rule reads an `AuditApp`, which has the routes, the models and the Dart files:

```dart
class AdminPathRule extends AuditRule {
  @override
  String get id => 'admin-path';

  @override
  Iterable<AuditFinding> check(AuditApp app) sync* {
    for (AuditRoute route in app.routes) {
      if (!route.path.startsWith('/admin')) continue;
      if (route.middleware.contains('HasRole')) continue;
      yield AuditFinding(
        rule: id,
        message: '${route.label} has no role check.',
        fix: 'Add HasRole to the route.',
        file: route.file,
        line: app.lineOf(route),
        route: route.label,
      );
    }
  }
}
```

Then add it to the config: `rules: <AuditRule>[AdminPathRule()]`. A config with a rule that is not `const` must be `final`.

## Limits

A result with no problems does not prove that the app is safe. The audit does not find these problems:

- Code that is not in `lib/`, like the migrations in `db/`.
- A route that a provider adds, because `dox describe` does not show it.
- Input that a closure reads, or that a service reads from the request.
- Input that a method reads after a check of other input. One check is sufficient for the full method.
- SQL that is all in a parameter or in a field of a DTO, or that comes from another function or from a pattern like `var (a, b) = ...`.
- SQL from a list that another function or method fills, like `fill(names, input)`.
- SQL that starts with an unusual word, in a method like `query()` that other classes can also have.
- `AuthMiddleware(optional: true)` on a group or a router, or in a variable. The audit finds it only in the call of the route.
- A CORS origin that comes from a variable or from the environment.
- `CORSConfig(enabled: false)` with CORS on for one route.

A route that redirects write methods also gets a `write-auth` finding. Ignore it if the redirect is public.
