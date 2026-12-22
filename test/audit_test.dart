import 'dart:convert';
import 'dart:io';

import 'package:dox_annotation/command.dart';
import 'package:dox_audit/commands.dart';
import 'package:dox_audit/dox_audit.dart';
import 'package:test/test.dart';

const String controllerFile = 'lib/post.controller.dart';

AuditRoute route(
  String method,
  String handler, [
  List<String> middleware = const <String>[],
]) {
  return AuditRoute(
    method: method,
    path: '/posts',
    handler: 'PostController.$handler',
    middleware: middleware,
    file: controllerFile,
  );
}

AuditModel model({
  List<String>? hidden = const <String>[],
  List<String>? visible = const <String>[],
}) {
  return AuditModel(
    name: 'User',
    file: 'lib/user.dart',
    hidden: hidden,
    visible: visible,
    fields: const <AuditField>[
      AuditField(name: 'apiToken', column: 'api_token', type: 'String'),
      AuditField(name: 'tokenCount', column: 'token_count', type: 'int'),
      AuditField(name: 'author', column: 'author', type: 'String'),
    ],
  );
}

class NoPutRule extends AuditRule {
  @override
  String get id => 'no-put';

  @override
  Iterable<AuditFinding> check(AuditApp app) sync* {
    for (AuditRoute route in app.routes) {
      if (route.method != 'PUT') continue;
      yield AuditFinding(rule: id, message: 'PUT', fix: 'PATCH');
    }
  }
}

void main() {
  List<AuditFinding> only(AuditRule rule, AuditApp app) {
    return rule.check(app).toList();
  }

  /// the lines of the raw SQL findings in the body of a function
  List<int?> sql(String body) {
    AuditApp app = AuditApp(
      sources: <DartSource>[
        DartSource('lib/a.dart', "const String t = 'x';\nf(p) {\n$body\n}"),
      ],
    );
    return <int?>[for (AuditFinding f in only(const RawSqlRule(), app)) f.line];
  }

  List<AuditFinding> body(String code) {
    return only(
      const BodyValidationRule(),
      AuditApp(
        routes: <AuditRoute>[route('POST', 'store')],
        sources: <DartSource>[
          DartSource(controllerFile, 'class PostController {\n$code\n}'),
          DartSource('lib/dto.dart', '@Dto()\nclass SavePost {}'),
        ],
      ),
    );
  }

  List<AuditFinding> cors(String arguments) {
    return only(
      const CorsOriginRule(),
      AuditApp(
        sources: <DartSource>[
          DartSource('lib/a.dart', 'var cors = CORSConfig($arguments);'),
        ],
      ),
    );
  }

  group('write-auth', () {
    test('finds a write route with no auth middleware', () {
      List<AuditFinding> found = only(
        const WriteAuthRule(authMiddleware: <String>['Mine']),
        AuditApp(
          routes: <AuditRoute>[
            route('GET', 'index'),
            route('POST', 'store', <String>['RateLimit', 'GuestMiddleware']),
            route('PUT', 'update', <String>['AuthMiddleware']),
            route('PATCH', 'update', <String>['Mine']),
            route('DELETE', 'destroy', <String>['Tenant<User>']),
          ],
          sources: <DartSource>[
            DartSource(controllerFile, 'class PostController {\nstore() {}\n}'),
            DartSource(
              'lib/tenant.dart',
              'class Tenant<T> implements IAuthMiddleware {}',
            ),
          ],
        ),
      );
      expect(found.single.route, 'POST /posts');
      expect(found.single.line, 2);
    });
  });

  group('hidden-secret', () {
    List<AuditFinding> check(AuditModel model, [String code = '']) {
      return only(
        const HiddenSecretRule(),
        AuditApp(
          models: <AuditModel>[model],
          sources: <DartSource>[
            DartSource(
              'lib/user.dart',
              "class User {\n@Column(name: 'api_token')\nString? apiToken;\n"
                  '$code}',
            ),
          ],
        ),
      );
    }

    test('finds a text field that is in the JSON', () {
      expect(check(model()).single.line, 3);
    });

    test('hidden must have the column, not the field name', () {
      expect(check(model(hidden: <String>['apiToken'])), hasLength(1));
      expect(check(model(hidden: <String>['api_token'])), isEmpty);
    });

    test('visible leaves the field out', () {
      expect(check(model(visible: <String>['author'])), isEmpty);
      expect(check(model(visible: <String>['api_token'])), hasLength(1));
    });

    test('a calculated list must name the column', () {
      expect(check(model(hidden: null)), hasLength(1));
      expect(
        check(model(hidden: null), "User() { hidden = ['api_token']; }\n"),
        isEmpty,
      );
    });
  });

  group('body-validation', () {
    test('finds input that nothing validates', () {
      expect(body("store(DoxRequest req) => req.input('a');"), hasLength(1));
      expect(body("store(DoxRequest r) { r.body['a']; }").single.line, 2);
      expect(
        body("store(DoxRequest req) => int.parse(req.input('a'));"),
        hasLength(1),
      );
    });

    test('accepts a DTO, a validate call and no input', () {
      expect(body('store(DoxRequest req, SavePost b) => req.all();'), isEmpty);
      expect(
        body(
          'store(DoxRequest req) async { await req.validate<A>(); req.all(); }',
        ),
        isEmpty,
      );
      expect(body("store(DoxRequest req) => req.header('a');"), isEmpty);
    });
  });

  group('raw-sql', () {
    test('finds a value in the text', () {
      expect(sql("q.whereRaw('id = \$p');"), <int>[3]);
      expect(sql("q.orderByRaw('a ' + p.b);"), <int>[3]);
      expect(sql("db.query('select * from a where b = \${p.c}');"), <int>[3]);
    });

    test('follows a local variable', () {
      expect(sql("var s = 'select \$p';\ndb.query(s);"), <int>[4]);
      expect(sql("var s = 'select 1 ';\ns += p;\ndb.query(s);"), <int>[5]);
      expect(sql("var s = 'select 1';\ndb.query(s);"), isEmpty);
    });

    test('accepts bindings, constants and text that is not SQL', () {
      expect(sql("q.whereRaw('id = @id', {'id': p});"), isEmpty);
      expect(sql("db.query('select * from \$t');"), isEmpty);
      expect(sql("search.query('cats \$p');"), isEmpty);
      expect(sql("q.selectRaw('a, ' 'b');"), isEmpty);
    });
  });

  group('cors-origin', () {
    test('finds an origin that is always *', () {
      expect(cors("origin: '*'"), hasLength(1));
      expect(cors("origin: <String>['https://a.b', '*']"), hasLength(1));
    });

    test('accepts a list, CORS that is off and a calculated origin', () {
      expect(cors("origin: <String>['https://a.b']"), isEmpty);
      expect(cors("enabled: false, origin: '*'"), isEmpty);
      expect(cors("origin: local ? '*' : 'https://a.b'"), isEmpty);
    });
  });

  group('config', () {
    AuditApp app = AuditApp(routes: <AuditRoute>[route('PUT', 'update')]);

    List<String> ids(AuditConfig config, [AuditApp? other, StringSink? err]) {
      return <String>[
        for (AuditFinding f in Audit(
          config: config,
          err: err ?? StringBuffer(),
        ).check(other ?? app))
          f.rule,
      ];
    }

    test('runs your own rules', () {
      expect(ids(AuditConfig(rules: <AuditRule>[NoPutRule()])), <String>[
        'write-auth',
        'no-put',
      ]);
    });

    test('ignores a route and turns off a rule', () {
      expect(
        ids(
          const AuditConfig(
            ignore: <AuditIgnore>[
              AuditIgnore(rule: 'write-auth', route: 'PUT /posts'),
            ],
          ),
        ),
        isEmpty,
      );
      expect(ids(const AuditConfig(disabled: <String>['write-auth'])), isEmpty);
    });

    test('an unknown rule is an error, an unknown route a warning', () {
      expect(
        () => ids(const AuditConfig(disabled: <String>['write-auht'])),
        throwsA(isA<AuditException>()),
      );
      StringBuffer err = StringBuffer();
      ids(
        const AuditConfig(
          ignore: <AuditIgnore>[
            AuditIgnore(rule: 'write-auth', route: 'PUT /gone'),
          ],
        ),
        null,
        err,
      );
      expect('$err', contains('PUT /gone'));
    });

    test('a comment ignores one finding of one rule', () {
      AuditApp code(String rule) {
        return AuditApp(
          sources: <DartSource>[
            DartSource(
              'lib/a.dart',
              "f(p) {\n// dox-audit: ignore $rule\nq.whereRaw('\$p');\n\n"
                  "q.whereRaw('\$p');\n}",
            ),
          ],
        );
      }

      expect(ids(const AuditConfig(), code('raw-sql')), <String>['raw-sql']);
      expect(ids(const AuditConfig(), code('raw-sql-x')), hasLength(2));
    });
  });

  group('run', () {
    late Directory folder;
    late Directory before;

    setUp(() {
      before = Directory.current;
      folder = Directory.systemTemp.createTempSync('dox_audit_');
      Directory.current = folder;
    });

    tearDown(() {
      Directory.current = before;
      folder.deleteSync(recursive: true);
    });

    /// runs with a command that prints [json]
    Future<(int, String, String)> run(
      Map<String, Object?> json, [
      List<String> args = const <String>[],
    ]) async {
      File('fake.dart')
          .writeAsStringSync("main() => print(r'${jsonEncode(json)}');");
      StringBuffer out = StringBuffer();
      StringBuffer err = StringBuffer();
      int code = await Audit(
        describe: <String>[Platform.resolvedExecutable, 'fake.dart'],
        out: out,
        err: err,
      ).run(args);
      return (code, '$out', '$err');
    }

    test('gives 0 for no findings and 1 for findings', () async {
      Map<String, Object?> json = <String, Object?>{
        'routes': <Object?>[],
        'models': <Object?>[],
      };
      expect((await run(json)).$1, 0);
      json['routes'] = <Object?>[
        <String, Object?>{
          'method': 'POST',
          'path': '/a',
          'handler': 'Closure',
          'middleware': <String>[],
        },
      ];
      var (int code, String out, _) = await run(json, <String>['--json']);
      expect(code, 1);
      List<dynamic> found =
          (jsonDecode(out) as Map<String, dynamic>)['findings']
              as List<dynamic>;
      expect((found.single as Map<String, dynamic>)['route'], 'POST /a');
    });

    test('gives 2 when a part of the app did not load', () async {
      var (int code, _, String err) = await run(<String, Object?>{
        'routes': <Object?>[],
        'models': null,
      });
      expect(code, 2);
      expect(err, contains('did not run'));
      expect((await run(<String, Object?>{}, <String>['--nope'])).$1, 2);
    });
  });

  test('the package has the commands', () {
    expect(commands.map((Command command) => command.name), <String>[
      'audit',
      'audit:install',
    ]);
  });
}
