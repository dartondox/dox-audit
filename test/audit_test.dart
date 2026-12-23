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

/// the findings of a POST route with the middleware `M`
List<AuditFinding> _writeAuthOf(String code) {
  return const WriteAuthRule()
      .check(
        AuditApp(
          routes: <AuditRoute>[
            route('POST', 'store', <String>['M']),
          ],
          sources: <DartSource>[DartSource('lib/m.dart', code)],
        ),
      )
      .toList();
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

  test('write-auth: a class with an auth middleware as grandparent', () {
    AuditApp app = AuditApp(
      routes: <AuditRoute>[
        route('POST', 'store', <String>['B']),
      ],
      sources: <DartSource>[
        DartSource(
          'lib/b.dart',
          'class B extends A {}\nclass A implements IAuthMiddleware {}',
        ),
      ],
    );
    expect(only(const WriteAuthRule(), app), isEmpty);
  });

  test('write-auth: an optional auth middleware is not enough', () {
    AuditApp app = AuditApp(
      sources: <DartSource>[
        DartSource(
          'lib/r.dart',
          "r() {\nRoute.post('/', [AuthMiddleware(optional: true), c]);\n"
              "Route.post('/', [AuthMiddleware(), c]);\n"
              "Route.get('/', [AuthMiddleware(optional: true), c]);\n}",
        ),
      ],
    );
    expect(only(const WriteAuthRule(), app).single.line, 2);
  });

  test('write-auth: finds the optional middleware in each write route', () {
    int count(String call) {
      return only(
        const WriteAuthRule(authMiddleware: <String>['Mine']),
        AuditApp(
          sources: <DartSource>[DartSource('lib/r.dart', 'r() { $call; }')],
        ),
      ).length;
    }

    for (String name in <String>['post', 'put', 'patch', 'delete', 'any']) {
      expect(
        count("Route.$name('/', [AuthMiddleware(optional: true), c])"),
        1,
        reason: name,
      );
    }
    for (String auth in <String>[
      'AuthMiddleware(guard: g(), optional: true)',
      'const AuthMiddleware(optional: true)',
      'AuthMiddleware(optional: a)',
      'AuthMiddleware().asOptional()',
    ]) {
      expect(count("Route.post('/', [$auth, c])"), 1, reason: auth);
      for (String other in <String>["Can('x')", "HasRole('x')", 'Mine()']) {
        expect(count("Route.post('/', [$auth, $other, c])"), 0, reason: other);
      }
    }
    expect(count("Route.post('/', [AuthMiddleware(optional: false), c])"), 0);
    String list = "'/', [AuthMiddleware(optional: true), c]";
    expect(count("Route.match(['GET', 'POST'], $list)"), 1);
    expect(count("Route.match(['GET'], $list)"), 0);
    expect(count('Route.match(methods, $list)'), 1);
  });

  test('write-auth: knows the middleware of Dox and its subclasses', () {
    for (String name in <String>[...WriteAuthRule.known, 'Mine', 'A', 'B']) {
      AuditApp app = AuditApp(
        routes: <AuditRoute>[
          route('POST', 'store', <String>[name]),
        ],
        sources: <DartSource>[
          DartSource(
            'lib/m.dart',
            'class A extends HasRole {}\nclass B extends Mine {}',
          ),
        ],
      );
      expect(
        only(const WriteAuthRule(authMiddleware: <String>['Mine']), app),
        isEmpty,
        reason: name,
      );
    }
    expect(WriteAuthRule.known, <String>[
      'AuthMiddleware', 'Can', 'HasRole', 'ValidateSignature', //
    ]);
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

    test('knows the names of secrets', () {
      List<AuditFinding> named(String name) {
        return only(
          const HiddenSecretRule(),
          AuditApp(
            models: <AuditModel>[
              AuditModel(
                name: 'U',
                file: 'lib/u.dart',
                fields: <AuditField>[
                  AuditField(name: name, column: name, type: 'String'),
                ],
              ),
            ],
          ),
        );
      }

      for (String name in <String>[
        'password', 'passwd', 'pwd', 'passcode', 'passphrase', 'secret', //
        'token', 'otp', 'credential', 'api_key', 'apikey', 'private_key',
        'credentials', 'password_hash', 'encryption_key', 'access_key',
        'signing_key', 'recovery_codes', 'access_token2',
      ]) {
        expect(named(name), hasLength(1), reason: name);
      }
      for (String name in <String>[
        'token_type', 'token_name', 'password_reset_url', 'token_expires_in', //
      ]) {
        expect(named(name), isEmpty, reason: name);
      }
    });

    test('says when the list of visible fields is not known', () {
      expect(check(model(visible: null)).single.message, contains('can be in'));
    });

    test('a name in another method does not count as hidden', () {
      expect(
        check(model(hidden: null), "f(m) => m['api_token'];\n"),
        hasLength(1),
      );
    });

    test('a calculated list must name the column', () {
      expect(check(model(hidden: null)), hasLength(1));
      expect(
        check(model(hidden: null), "User() { hidden = ['api_token']; }\n"),
        isEmpty,
      );
      expect(
        check(model(hidden: null), "get hidden => ['api_token', ...x];\n"),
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

    test('knows each type of the request', () {
      expect(body("store(IDoxRequest r) => r.input('a');"), hasLength(1));
      expect(body("store(r) => r.input('a');"), hasLength(1));
    });

    test('a parse of one field is not a validation', () {
      expect(
        body("store(DoxRequest r) => f(r.all(), Decimal.parse(r.input('a')));"),
        hasLength(1),
      );
      expect(body('store(DoxRequest r) => s.parse(r.all());'), isEmpty);
    });

    test('only a check of all the input is a validation', () {
      for (String code in <String>[
        "DateFormat('y').parse(r.input('d')); f(r.all());",
        "var d = r.input('d'); DateFormat('y').parse(d); f(r.all());",
        'f(r.all()); token.validate();',
      ]) {
        expect(body('store(DoxRequest r) { $code }'), hasLength(1));
      }
      for (String code in <String>[
        'var d = r.all(); s.safeParse(d);',
        'var d = await r.body as Map; s.parse(d);',
        'var b = SavePost.fromMap(r.all()); b.validate();',
        's.validateMap(r.only([1]));',
        'r.validateSchema(s); f(r.all());',
      ]) {
        expect(body('store(DoxRequest r) { $code }'), isEmpty, reason: code);
      }
    });

    test('finds each way to read the input', () {
      for (String code in <String>[
        'f(r.query);',
        'f(r.requestBody.map);',
        "r..all()..input('a');",
        'final q = r; f(q.all());',
        'var {"a": a} = r.body;',
        "r.file('a');",
        "r.integer('a');",
        'f(r.requestBody.json);',
        'f(r.requestBody.text);',
        'final b = r.requestBody; f(b.map);',
        '_log(r); f(r.all()); }\n_log(DoxRequest q) { q.ip();',
        "r.boolean('a');",
        "r.except(['a']);",
      ]) {
        expect(
          body('store(DoxRequest r) { $code }'),
          hasLength(1),
          reason: code,
        );
      }
    });

    test('reads the methods of the class that get the request', () {
      expect(
        body(
          'store(DoxRequest r) => _save(r);\n_save(DoxRequest q) => f(q.all());',
        ).single.line,
        3,
      );
      expect(
        body(
          'store(DoxRequest r) { _check(r); f(r.all()); }\n'
          '_check(DoxRequest q) => q.validate<A>();',
        ),
        isEmpty,
      );
      expect(
        body('store(DoxRequest r) => again(r);\nagain(r) => again(r);'),
        isEmpty,
      );
    });

    test('follows the request to each helper of the app', () {
      List<AuditFinding> check(String store, String help) {
        return only(
          const BodyValidationRule(),
          AuditApp(
            routes: <AuditRoute>[route('POST', 'store')],
            sources: <DartSource>[
              DartSource(
                controllerFile,
                'class PostController extends B {\n$store\n}',
              ),
              DartSource('lib/b.dart', help),
            ],
          ),
        );
      }

      Map<String, String> calls = <String, String>{
        'save(req: r)': 'class B { save({DoxRequest req}) => @; }',
        'save(r)': 'class B { save(req) => @; }',
        'super.save(r)': 'class B { save(req) => @; }',
        'top(r)': 'top(req) => @;',
        'H.make(r)': 'class H { factory H.make(req) => @; }',
        'H(r)': 'class H { H(req) : a = @; }',
        'const H(r)': 'class H { H(req) { @; } }',
        'new H.make(r)': 'class H { H.make(req) { @; } }',
        'H.save(r)': 'class H { static save(req) => @; }',
      };
      for (MapEntry<String, String> item in calls.entries) {
        String store = 'store(DoxRequest r) => ${item.key};';
        List<AuditFinding> found = check(
          store,
          item.value.replaceFirst('@', 'f(req.all())'),
        );
        expect(found.single.file, 'lib/b.dart', reason: item.key);
        expect(
          check(store, item.value.replaceFirst('@', 'req.validate<A>()')),
          isEmpty,
          reason: item.key,
        );
      }
      // the class of the route has the method, not the parent
      expect(
        check(
          'save(req) => f(req.all());',
          'class B { store(DoxRequest r) => save(r); save(req) => 1; }',
        ),
        hasLength(1),
      );
    });

    test('a private helper is the one of the same file', () {
      List<AuditFinding> check(String other) {
        return only(
          const BodyValidationRule(),
          AuditApp(
            routes: <AuditRoute>[route('POST', 'store')],
            sources: <DartSource>[
              DartSource('lib/a.dart', '_save(q) => $other;\nclass H {}'),
              DartSource(
                controllerFile,
                'class PostController { store(DoxRequest r) => _save(r); }\n'
                '_save(q) => q.all();',
              ),
            ],
          ),
        );
      }

      expect(check('q.ip()'), hasLength(1));
      expect(check('q.validate<A>()'), hasLength(1));
    });

    test('a helper can give the input back', () {
      for (String code in <String>[
        'store(DoxRequest r) { var d = _in(r); return s.parse(d); }\n'
            '_in(DoxRequest q) => q.only([1]);',
        'store(DoxRequest r) => s.parse(_in(r));\n'
            '_in(DoxRequest q) { var d = q.all(); return d; }',
      ]) {
        expect(body(code), isEmpty, reason: code);
      }
      expect(
        body(
          'store(DoxRequest r) { s.parse(_id(r)); f(r.all()); }\n'
          "_id(DoxRequest q) => q.input('id');",
        ),
        hasLength(1),
      );
      // the names of the helper are not names of the method
      expect(
        body('store(DoxRequest r) { _a(r.all()); s.parse(d); }\n_a(d) => 1;'),
        hasLength(1),
      );
    });

    test('knows a DTO only by its annotation', () {
      expect(
        body('store(DoxRequest r, SaveOther b) => r.all();'),
        hasLength(1),
      );
      expect(
        body('store(DoxRequest r) { var d; d = r.all(); s.parse({...d}); }'),
        isEmpty,
      );
      expect(
        body('store(DoxRequest r) => SaveX(data: r.all()).validate();'),
        isEmpty,
      );
    });

    test('the last mixin wins', () {
      AuditApp app = AuditApp(
        routes: <AuditRoute>[route('POST', 'store')],
        sources: <DartSource>[
          DartSource(
            controllerFile,
            'class PostController with A, B {}\n'
            'mixin A { store(DoxRequest r) => 1; }\n'
            'mixin B { store(DoxRequest r) => r.all(); }',
          ),
        ],
      );
      expect(only(const BodyValidationRule(), app).single.line, 3);
    });

    test('reads a method of a parent class or a mixin', () {
      for (String code in <String>[
        'class PostController extends B {}|class B {@}',
        'class PostController with B {}|mixin B {@}',
      ]) {
        List<String> files = code
            .replaceFirst('@', "store(DoxRequest r) => r.input('a');")
            .split('|');
        AuditApp app = AuditApp(
          routes: <AuditRoute>[route('POST', 'store')],
          sources: <DartSource>[
            DartSource(controllerFile, files.first),
            DartSource('lib/b.dart', files.last),
          ],
        );
        expect(
          only(const BodyValidationRule(), app).single.file,
          'lib/b.dart',
          reason: code,
        );
      }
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

  group('raw-sql, from the review', () {
    test('checks rawQuery', () {
      expect(sql("q.rawQuery('select * from a where id = \$p');"), <int>[3]);
    });

    test('finds a value in ??, a ternary, a cast and parentheses', () {
      for (String part in <String>[
        "'n = \${p.a ?? ''}'",
        "'n = ' + (p.a ?? '')",
        "'\${p.b ? p.a : 'id'} desc'",
        "'id = ' + (p)",
        "'id = ' + (p.a as String)",
      ]) {
        expect(sql('q.whereRaw($part);'), <int>[3], reason: part);
      }
    });

    test('finds input of the request that is the whole SQL', () {
      expect(sql("q.orderByRaw(p.input('sort'));"), <int>[3]);
      expect(sql("var s = p.input('a') as String;\nq.orderByRaw(s);"), <int>[
        4,
      ]);
      expect(sql('q.orderByRaw(p);'), isEmpty);
    });

    test('accepts text that is always the same', () {
      expect(
        sql("final c = 'id, name';\ndb.query('select \$c from a');"),
        isEmpty,
      );
      expect(
        sql("var s = 'select 1';\ns = s + ' limit 1';\ndb.query(s);"),
        isEmpty,
      );
      AuditApp app = AuditApp(
        sources: <DartSource>[
          DartSource('lib/t.dart', "class T { static const String u = 'u'; }"),
          DartSource(
            'lib/a.dart',
            "final String t = 'users';\n"
                "f() { q.whereRaw('\${T.u} = \$t'); }",
          ),
        ],
      );
      expect(only(const RawSqlRule(), app), isEmpty);
    });

    test('a parameter wins over a const with the same name', () {
      AuditApp app = AuditApp(
        sources: <DartSource>[
          DartSource(
            'lib/a.dart',
            "class A { static const String id = 'id'; }\n"
                "f(id) => q.whereRaw('id = \$id');",
          ),
        ],
      );
      expect(only(const RawSqlRule(), app), hasLength(1));
    });
  });

  group('raw-sql, second review', () {
    /// how many findings [code] has, with [other] files
    int count(String code, [String other = '']) {
      return only(
        const RawSqlRule(),
        AuditApp(
          sources: <DartSource>[
            DartSource('lib/a.dart', code),
            DartSource('lib/b.dart', other),
          ],
        ),
      ).length;
    }

    test('checks each method that gets SQL', () {
      for (String name in <String>[
        'rawQuery', 'whereRaw', 'orWhereRaw', 'havingRaw', 'orHavingRaw', //
        'selectRaw', 'orderByRaw', 'groupByRaw', 'joinRaw', 'leftJoinRaw',
        'rightJoinRaw', 'query', 'queryRows', 'execute', 'stream', 'streamRows',
      ]) {
        expect(sql("q.$name('select \$p');"), hasLength(1), reason: name);
      }
    });

    test('checks each kind of statement', () {
      for (String start in <String>[
        'select ', 'insert ', 'update ', 'delete ', 'with ', 'alter ', //
        'create ', 'drop ', 'truncate ', 'call ', 'set ', 'explain ',
        'replace ', 'merge ', '(select ', '/* a */ select ',
        r'-- a\nselect ',
      ]) {
        expect(sql("q.query('$start\$p');"), hasLength(1), reason: start);
      }
    });

    test('finds a variable that is the whole text and a part', () {
      expect(sql("q.orderByRaw(p.a ? p : '\$p desc');"), hasLength(1));
      expect(count("f(c, a) => q.orderByRaw(a ? c : '\$c desc');"), 1);
      expect(sql("var w = p;\nw = 'a = \$p';\nq.whereRaw(w);"), hasLength(1));
    });

    test('finds a value in text that other methods build', () {
      for (String code in <String>[
        "var s = StringBuffer('select 1');\ns.write(' \$p');\nq.query(s.toString());",
        "q.query((StringBuffer('select 1')..write(p)).toString());",
        "q.query('select \$p'.trim());",
        "q.query(['select 1', 'where \$p'].join(' '));",
        "var l = <String>[];\nl.add('a = \$p');\nq.whereRaw(l.join(' and '));",
        "q.whereRaw('a = %'.replaceAll('%', p));",
        "var b = p.body;\nq.orderByRaw(b['sort']);",
        "var m = {'a': 'b'};\nm['a'] = p;\nq.orderByRaw('\${m['a']} desc');",
      ]) {
        expect(sql(code), hasLength(1), reason: code);
      }
    });

    test('accepts fixed text from other places', () {
      String select = "f() => db.query('select * from \$t');";
      expect(count(select, "const String t = 'users';"), 0);
      expect(count("class R { String get t => 'users'; $select }"), 0);
      expect(
        count('class R extends B { $select }', "class B { final t = 'u'; }"),
        0,
      );
      expect(
        count(
          "import 'b.dart' as c;\n"
              "f() => db.query('select \${c.t} \${c.T.u}');",
          "const t = 'a'; class T { static const u = 'users'; }",
        ),
        0,
      );
      for (String type in <String>[
        "class T { static final String u = 'users'; }",
        "mixin T { static const String u = 'users'; }",
        "enum T { a; static const String u = 'users'; }",
      ]) {
        expect(count("f() => q.whereRaw('a = \${T.u}');", type), 0);
      }
      expect(
        count("f() => q.whereRaw('a = \${S.on.name}');", 'enum S { on }'),
        0,
      );
      expect(sql("q.orderByRaw(const {'a': 'b'}[p] ?? 'id');"), isEmpty);
      expect(sql("q.whereRaw(['a', 'b'].join(' and '));"), isEmpty);
    });

    test('a value with the name of a fixed text is not fixed', () {
      String field =
          'class B { B(this.c); final String c; '
          "f() => q.orderByRaw('\$c desc'); }";
      expect(count("class A { final String c = 'id'; } $field"), 1);
      expect(count(field, "const String c = 'id';"), 1);
      expect(
        count("f() => q.whereRaw('a = \${T.u}');", 'class T { static var u; }'),
        1,
      );
      expect(count("f() => q.whereRaw('a = \$t');", 'final t = read();'), 1);
    });
  });

  group('raw-sql, third review', () {
    test('finds a value in each element of a list', () {
      for (String code in <String>[
        "var l = ['a', if (p.b) 'n = \$p'];\nq.whereRaw(l.join(' '));",
        "q.whereRaw(['a', if (p.b) 'c' else 'n = \$p'].join(' '));",
        "q.whereRaw([for (var n in p) 'n = \$n'].join(' '));",
        "q.whereRaw(['a', ...['n = \$p']].join(' '));",
        "q.whereRaw(p.map((n) => 'n = \$n').join(' '));",
        "q.whereRaw(p.map((n) { return 'n = \$n'; }).toList().join(' '));",
        "q.whereRaw(p.map(quote).join(' '));",
        "var c = switch (p) { 1 => 'a', _ => p };\nq.orderByRaw('\$c desc');",
      ]) {
        expect(sql(code), hasLength(1), reason: code);
      }
    });

    test('accepts a fixed list, numbers and placeholders', () {
      for (String code in <String>[
        "const m = {'new': 'id desc'};\nq.orderByRaw(m[p.input('s')] ?? 'id');",
        "const m = {'new': 'id'};\nq.orderByRaw('\${m[p.query['s']]} desc');",
        "q.whereRaw('a = \${int.parse(p)}');",
        "q.whereRaw('a in (\${p.map((_) => '?').join(',')})');",
        "q.whereRaw('a in (\${List.filled(p, '?').join(',')})');",
        "q.whereRaw('a in (\${List.generate(p, (i) => '@a\$i').join(',')})');",
        "q.orderByRaw(column(p.input('s')));",
        "q.whereRaw(['a', if (p) 'b'].join(' and '));",
      ]) {
        expect(sql(code), isEmpty, reason: code);
      }
      AuditApp app = AuditApp(
        sources: <DartSource>[
          DartSource(
            'lib/a.dart',
            "class A { final t = 'u'; f() => q.whereRaw('\${this.t} = 1'); }",
          ),
        ],
      );
      expect(only(const RawSqlRule(), app), isEmpty);
    });

    test('reads the new value of a parameter', () {
      expect(sql("p += 'n = \$p';\nq.whereRaw(p);"), hasLength(1));
      expect(sql("p = 'n = \$p';\nq.whereRaw(p);"), hasLength(1));
      expect(
        sql("final w = 'n = \$p';\nlog((w) => 1);\nq.whereRaw(w);"),
        hasLength(1),
      );
    });
  });

  group('raw-sql, fourth review', () {
    test('follows the text through the methods of a text or a list', () {
      for (String code in <String>[
        "var w = '';\nw += ' AND n = \$p';\nq.whereRaw(w.substring(5));",
        "q.whereRaw(['n = \$p'].where((s) => s.isNotEmpty).join(' '));",
        "q.whereRaw(['n = \$p'].whereType<String>().join(' '));",
        "q.whereRaw(['n = \$p'].nonNulls.join(' '));",
        "q.whereRaw(['n = \$p', 'b'].reduce((a, b) => '\$a and \$b'));",
        "q.whereRaw(['b'].fold('n = \$p', (a, b) => '\$a and \$b'));",
        "q.whereRaw(['n = \$p'].first);",
        "q.whereRaw(('n = \$p').unknown().other);",
        "var l = [];\nl.insert(0, 'n = \$p');\nq.whereRaw(l.join(' '));",
        "var s = p.input('s');\nq.orderByRaw(s.split(':').first);",
        "q.orderByRaw(p.header('s'));",
        "q.orderByRaw(p.param['s']);",
        "q.orderByRaw(p.pathParams['s']);",
        "this.s = 'n = \$p';\nq.whereRaw(this.s);",
        "var b = p.body;\nq.orderByRaw(b['s']);",
        "for (var n in p) { q.whereRaw('n = \$n'); }",
      ]) {
        expect(sql(code), hasLength(1), reason: code);
      }
    });

    test('accepts text that comes from a fixed list', () {
      for (String code in <String>[
        "const c = ['id', 'n'];\nq.selectRaw(c.map((c) => 't.\$c').join(','));",
        "const c = ['id', 'n'];\nq.selectRaw([for (final x in c) 't.\$x'].join());",
        "for (final x in ['a', 'b']) { q.execute('truncate \$x '); }",
        "q.whereRaw(['a', 'b'].reduce((a, b) => '\$a and \$b'));",
        'q.orderByRaw(sort.column);',
      ]) {
        expect(sql(code), isEmpty, reason: code);
      }
    });

    test('a const is fixed, and a closure sees the variables outside', () {
      AuditApp app = AuditApp(
        sources: <DartSource>[
          DartSource(
            'lib/a.dart',
            "const t = 'a \${A.x}';\n"
                "f(p) { q.whereRaw('b = \$t'); }",
          ),
          DartSource(
            'lib/b.dart',
            "f(p) { var w = 'n = \$p';\nrun(() { q.whereRaw(w); }); }",
          ),
        ],
      );
      expect(only(const RawSqlRule(), app).single.file, 'lib/b.dart');
    });
  });

  group('raw-sql, fifth review', () {
    List<AuditFinding> inClass(String code, [String other = '']) {
      return only(
        const RawSqlRule(),
        AuditApp(
          sources: <DartSource>[
            DartSource('lib/a.dart', 'class R { $code }'),
            DartSource('lib/b.dart', other),
          ],
        ),
      );
    }

    test('a parameter of a closure is not a fixed value with its name', () {
      const String loop =
          "f(p, q) { var w = ''; p.forEach((k, v) { w += '\$k = 1'; }); "
          'q.whereRaw(w); }';
      expect(inClass(loop, "const String k = 'id';"), hasLength(1));
      expect(inClass("final String k = 'id'; $loop"), hasLength(1));
      for (String code in <String>[
        "final k = 'x'; var w = ''; p.forEach((k) { w += '\$k = 1'; }); q.whereRaw(w);",
        "var w = ''; for (final k in ['a']) { w += k; } p.forEach((k, v) { w += '\$k = 1'; }); q.whereRaw(w);",
        "var w = ''; void add(String t) { w += '\$t = 1'; } add(p); q.whereRaw(w);",
      ]) {
        expect(sql(code), hasLength(1), reason: code);
      }
    });

    test('this.name is the field, not a variable', () {
      expect(
        inClass(
          "String t; f(q) { final t = 'x'; q.whereRaw('\${this.t}.id = 1'); }",
        ),
        hasLength(1),
      );
      expect(
        inClass(
          "final String t = 'x'; f(q, t) { q.whereRaw('\${this.t}.id = 1'); }",
        ),
        isEmpty,
      );
    });

    test('reads a list field as a whole and as parts', () {
      expect(
        inClass(
          'final List l = [build()]; '
          "f(q, x) { q.whereRaw(x ? l.first : l.join(' or ')); }",
        ),
        hasLength(1),
      );
    });

    test('accepts a list of whole statements', () {
      for (String code in <String>[
        'for (final s in [buildA(), buildB()]) { q.rawQuery(s); }',
        "for (final s in [p, 'id']) { q.orderByRaw(s); }",
        'final l = [buildA()]; q.rawQuery(l.first);',
        'final l = <String>[]; l.add(buildA()); q.rawQuery(l.last);',
        'final l = files.map((f) => f.read()).toList(); for (final s in l) { q.rawQuery(s); }',
        "final l = file.readAsLinesSync(); q.rawQuery(l.join(' '));",
        "const c = ['a', 'b']; q.selectRaw(['id', ...c].join(', '));",
        "var w = ''; ['a', 'b'].forEach((k) { w += '\$k = 1'; }); q.whereRaw(w);",
      ]) {
        expect(sql(code), isEmpty, reason: code);
      }
    });

    test('finds a value in a list that becomes one text', () {
      for (String code in <String>[
        "final l = ['a = 1', p]; q.whereRaw(l.join(' and '));",
        "final l = []; l.add(p); q.whereRaw(l.join(' and '));",
        "q.whereRaw([...['a', p]].join(' and '));",
        "q.selectRaw(['id', ...p].join(', '));",
        "final c = ['id', if (x) ...p.keys]; q.selectRaw(c.join(', '));",
        "q.whereRaw([...conds(p)].join(' and '));",
        "final l = [p]; q.whereRaw(x ? l.first : l.join(' and '));",
        "q.whereRaw(p.reduce((a, b) => '\$a and \$b'));",
        'q.whereRaw(p.reduce(both));',
        "q.whereRaw(p.fold('', (a, b) => both(a, b)));",
        "q.whereRaw(p.fold('', (a, b) { a += '\$b = 1'; return a; }));",
        "q.whereRaw(p.fold(StringBuffer(), (a, b) { a.write(' and \$b'); return a; }).toString());",
        "var w = ''; final m = {p: 1}; m.forEach((k, v) { w += '\$k = 1'; }); q.whereRaw(w);",
        "var w = ''; p.forEach((k) { w += '\$k = 1'; }); q.whereRaw(w);",
        "for (final s in ['a = \$p']) { q.whereRaw(s); }",
        "q.whereRaw(p.map((x) => x).join(' and '));",
        "q.orderByRaw('\${['id'].firstWhere((x) => x == p, orElse: () => p)} desc');",
        "q.whereRaw('a = \${p.substring(1)}');",
        "final s = 'a = \$p'; q.whereRaw(s.substring(1));",
        "final l = ['a = \$p', null]; for (final s in l.nonNulls) { q.whereRaw(s); }",
      ]) {
        expect(sql(code), hasLength(1), reason: code);
      }
    });

    test('a deep nest of maps is fast', () {
      String code = 'p';
      for (int i = 0; i < 24; i++) {
        code = "$code.map((a) => '\$a \$a')";
      }
      Stopwatch watch = Stopwatch()..start();
      expect(sql('q.whereRaw($code.join());'), hasLength(1));
      expect(watch.elapsed, lessThan(const Duration(seconds: 2)));
    });
  });

  group('body-validation, fifth review', () {
    const String form =
        'class SaveForm { SaveForm(DoxRequest q) : data = q.all(), '
        "id = q.input('id'); SaveForm._(this.data); "
        'factory SaveForm.of(DoxRequest q) => SaveForm._(q.all()); '
        'final Map data; final String id; Map get map => data; '
        'toMap() => data; }';
    int count(String code, [String more = '']) {
      return only(
        const BodyValidationRule(),
        AuditApp(
          routes: <AuditRoute>[route('POST', 'store')],
          sources: <DartSource>[
            DartSource(
              controllerFile,
              '$more class PostController { store(DoxRequest r) { $code } } $form',
            ),
          ],
        ),
      ).length;
    }

    test('an object made from the request can validate itself', () {
      for (String code in <String>[
        'var f = SaveForm(r); f.validate(); g(f.data);',
        'SaveForm(r).validate();',
        'var f = new SaveForm(r); f.validate();',
        'var f = SaveForm.of(r); f.validate();',
        's.parse(SaveForm(r).data);',
        's.parse(new SaveForm(r).map);',
        'var f = SaveForm.of(r); s.parse(f.data);',
        'var f = SaveForm(r); check(f);',
        'var f = SaveForm(r); s.parse(f.toMap());',
        "s.parse({'t': r.input('t')});",
      ]) {
        expect(count(code, 'check(x) { s.parse(x.data); }'), 0, reason: code);
      }
      for (String code in <String>[
        'var f = SaveForm(r); g(f.data);',
        // this converts one field
        'var f = SaveForm(r); int.parse(f.id);',
        // this reads a text
        'var f = SaveForm(r); f.parse();',
      ]) {
        expect(count(code), 1, reason: code);
      }
    });

    test('a method of the object counts only when something calls it', () {
      const String more =
          'check(d) { s.parse(d); return d; } class F { '
          'F(DoxRequest q) : data = q.all(); final Map data; '
          'validated() => check(data); Map get safe => check(data); }';
      expect(count('var f = F(r); save(f.data);', more), 1);
      expect(count('var f = F(r); check(f.data);', more), 0);
    });

    test('the kind of the body is not input', () {
      expect(count('if (r.requestBody.kind == k) throw 1;'), 0);
      expect(count('g(r.requestBody.parts);'), 1);
      expect(count('g(r.requestBody);'), 1);
    });

    test('a helper that is called again gives the same answer', () {
      expect(count('g(all(r)); s.parse(all(r));', 'all(q) => q.all();'), 0);
      expect(
        count(
          'all(r); var f = F(r); f.validate();',
          'all(q) => q.all(); class F { F(DoxRequest q) { all(q); } }',
        ),
        0,
      );
    });

    test('a deep nest of calls is fast', () {
      String code = 'r.all()';
      for (int i = 0; i < 18; i++) {
        code = 'Box(child: $code)';
      }
      Stopwatch watch = Stopwatch()..start();
      expect(count('g($code);', 'class Box { Box({this.child}); }'), 1);
      expect(watch.elapsed, lessThan(const Duration(seconds: 2)));
    });

    test('finds a helper in its library or in an import', () {
      int find(String directive, String name, String path, String other) {
        return only(
          const BodyValidationRule(),
          AuditApp(
            routes: <AuditRoute>[route('POST', 'store')],
            sources: <DartSource>[
              DartSource('lib/a.dart', '$name(q) => q.validate();'),
              DartSource(
                controllerFile,
                '$directive class PostController { store(DoxRequest r) { $name(r); } }',
              ),
              DartSource(path, other),
            ],
          ),
        ).length;
      }

      expect(
        find(
          "part 'x/p.dart';",
          '_in',
          'lib/x/p.dart',
          "part of '../post.controller.dart'; _in(q) => q.all();",
        ),
        1,
      );
      for (String uri in <String>['x/p.dart', 'package:app/x/p.dart']) {
        expect(
          find("import '$uri';", 'save', 'lib/x/p.dart', 'save(q) => q.all();'),
          1,
          reason: uri,
        );
      }
      // a private name of another library is not the same helper
      expect(find('', '_in', 'lib/z.dart', '_in(q) => q.all();'), 0);
    });
  });

  test('write-auth: a primary constructor can make a class optional', () {
    expect(
      _writeAuthOf(
        'class M({super.optional = true}) extends AuthMiddleware {}',
      ),
      hasLength(1),
    );
  });

  test('write-auth: asOptional does not make the class optional', () {
    for (String code in <String>[
      'asOptional() => M()..optional = true;',
      'asOptional() { optional = true; return this; }',
    ]) {
      expect(
        _writeAuthOf('class M implements IAuthMiddleware { $code }'),
        isEmpty,
        reason: code,
      );
    }
    for (String code in <String>[
      'bool get optional { return true; }',
      'bool get optional => true;',
      'M() : super.guard(optional: true);',
    ]) {
      expect(
        _writeAuthOf('class M extends AuthMiddleware { $code }'),
        hasLength(1),
        reason: code,
      );
    }
  });

  test('write-auth: a class that is always optional is not auth', () {
    for (String code in <String>[
      'class M extends AuthMiddleware { M() : super(optional: true); }',
      'class M extends AuthMiddleware { M({super.optional = true}); }',
      'class N extends AuthMiddleware { N() : super(guard: g(), optional: true);'
          ' }\nclass M extends N {}',
    ]) {
      expect(_writeAuthOf(code), hasLength(1), reason: code);
    }
    for (String code in <String>[
      'class M extends AuthMiddleware { M({super.optional}); }',
      'class M = AuthMiddleware with X;',
      'class M with IAuthMiddleware {}',
    ]) {
      expect(_writeAuthOf(code), isEmpty, reason: code);
    }
  });

  group('cors-origin', () {
    test('reads const', () {
      AuditApp app = AuditApp(
        sources: <DartSource>[
          DartSource('lib/a.dart', "var c = const CORSConfig(origin: '*');"),
        ],
      );
      expect(only(const CorsOriginRule(), app), hasLength(1));
    });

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

    test('a comment on a method does not hide its routes', () {
      AuditApp app = AuditApp(
        routes: <AuditRoute>[route('POST', 'store')],
        sources: <DartSource>[
          DartSource(
            controllerFile,
            'class PostController {\n// dox-audit: ignore write-auth\n'
            'store() {}\n}',
          ),
        ],
      );
      expect(ids(const AuditConfig(), app), <String>['write-auth']);
    });

    test('a comment after code is only for its own line', () {
      AuditApp app = AuditApp(
        sources: <DartSource>[
          DartSource(
            'lib/a.dart',
            "f(p) {\nq.whereRaw('\$p'); // dox-audit: ignore raw-sql\n"
                "q.whereRaw('\$p');\n}",
          ),
        ],
      );
      expect(ids(const AuditConfig(), app), hasLength(1));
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

    test('gives 2 when the generated files are old', () async {
      var (int code, _, String err) = await run(<String, Object?>{
        'dox': <String, Object?>{'stale': true},
        'routes': <Object?>[],
        'models': <Object?>[],
      });
      expect(code, 2);
      expect(err, contains('did not run'));
    });

    test('a controller that is not known is never a silent pass', () async {
      Map<String, Object?> json = <String, Object?>{
        'routes': <Object?>[
          <String, Object?>{
            'method': 'POST',
            'path': '/a',
            'handler': 'store',
            'middleware': <String>['AuthMiddleware'],
          },
        ],
        'models': <Object?>[],
      };
      // the route can be a function, and then the build writes no file
      var (int code, String out, String err) = await run(json, <String>[
        '--json',
      ]);
      expect(code, 0);
      expect(out, contains('"unchecked":["POST /a"]'));
      expect(err, contains('could not check POST /a'));
      expect(err, contains('run `dox build_runner:build`'));

      File('lib/a.dart')
        ..createSync(recursive: true)
        ..writeAsStringSync(
          'class AController { store(r) {} } '
          "f(a) { Route.post('/a', a.store); }",
        );
      expect((await run(json)).$1, 2);
    });

    test('a static folder is not a finding', () async {
      // `dox describe` gives a `Route.staticFiles` folder the method STATIC
      var (int code, String out, String err) = await run(
        <String, Object?>{
          'routes': <Object?>[
            <String, Object?>{
              'method': 'STATIC',
              'path': '/',
              'name': null,
              'handler': 'public',
              'middleware': <String>[],
            },
          ],
          'models': <Object?>[],
        },
        <String>['--json'],
      );
      expect(code, 0);
      Map<String, dynamic> json = jsonDecode(out) as Map<String, dynamic>;
      expect(json['findings'], isEmpty);
      expect(json['unchecked'], anyOf(isNull, isEmpty));
      expect(err, isEmpty);
    });

    test('says which routes can answer a write', () async {
      Map<String, Object?> json = <String, Object?>{
        'routes': <Object?>[
          for (String method in <String>['MOUNT', 'FALLBACK'])
            <String, Object?>{
              'method': method,
              'path': '/a',
              'handler': 'Closure',
              'middleware': <String>[],
            },
        ],
        'models': <Object?>[],
      };
      File file = File('lib/r.dart')
        ..createSync(recursive: true)
        ..writeAsStringSync('r() { Route.fallback(c); }');
      var (int code, String out, _) = await run(json, <String>['--json']);
      expect(code, 0);
      expect(out, contains('"unchecked":["MOUNT /a"]'));
      file.writeAsStringSync(
        'r() { Route.fallback((r) { a; }, when: isPost); }',
      );
      expect((await run(json)).$3, contains('could not check FALLBACK /a'));
    });

    test('a file that is newer than the generated files gives 2', () async {
      Map<String, Object?> json = <String, Object?>{
        'dox': <String, Object?>{'stale': true},
        'routes': <Object?>[],
        'models': <Object?>[],
      };
      DateTime now = DateTime.now();
      void write(String path, Duration age) {
        File(path)
          ..createSync(recursive: true)
          ..setLastModifiedSync(now.subtract(age));
      }

      write('lib/generated/openapi.g.dart', const Duration(hours: 2));
      write('lib/a.dart', const Duration(hours: 3));
      write('lib/config/audit.dart', Duration.zero);
      expect((await run(json)).$1, 0);
      write('lib/a.dart', const Duration(hours: 1));
      expect((await run(json)).$1, 2);
    });

    test(
      'runs describe with the CLI that started it, with no dox on PATH',
      () async {
        File('fake.dart').writeAsStringSync(
          "main() => print('{\"routes\":[],\"models\":[]}');",
        );
        File('run.dart').writeAsStringSync(
          "import 'dart:io';\n"
          "import 'package:dox_audit/dox_audit.dart';\n"
          'main() async => exitCode = await Audit().run(<String>[]);\n',
        );
        // no folder on PATH, so there is no `dox`
        ProcessResult got = await Process.run(
          Platform.resolvedExecutable,
          <String>[
            '--packages=${before.path}/.dart_tool/package_config.json',
            'run.dart',
          ],
          environment: <String, String>{
            'PATH': folder.path,
            'DOX_CLI': jsonEncode(<String>[
              Platform.resolvedExecutable,
              'fake.dart',
            ]),
          },
        );
        // `describe` goes to fake.dart as an argument, which it ignores
        expect(got.exitCode, 0, reason: '${got.stdout}${got.stderr}');
        expect('${got.stdout}', contains('No problems found.'));
      },
    );

    test('uses `dox` from PATH when no CLI is named', () {
      List<String> dox = <String>['dox', 'describe'];
      expect(Audit.describeCommand(<String, String>{}), dox);
      expect(Audit.describeCommand(<String, String>{'DOX_CLI': 'x'}), dox);
      expect(Audit.describeCommand(<String, String>{'DOX_CLI': '[]'}), dox);
      expect(
        Audit.describeCommand(<String, String>{'DOX_CLI': '["a","b"]'}),
        <String>['a', 'b', 'describe'],
      );
    });

    test('the command gives the exit code of the script', () async {
      addTearDown(() => exitCode = 0);
      File('pubspec.yaml').writeAsStringSync(
        'name: app\nenvironment:\n  sdk: ^3.13.0\n'
        'dependencies:\n  dox_audit:\n    path: ${before.path}\n',
      );
      ProcessResult got = await Process.run(
        Platform.resolvedExecutable,
        <String>['pub', 'get', '--offline'],
      );
      expect(got.exitCode, 0, reason: '${got.stderr}');
      File config = File('lib/config/audit.dart')
        ..createSync(recursive: true)
        ..writeAsStringSync(
          "import 'package:dox_audit/dox_audit.dart';\n"
          'const AuditConfig auditConfig = AuditConfig();\n',
        );
      await AuditCommand().run(<String>['--nope']);
      expect(exitCode, 2);
      exitCode = 0;
      config.writeAsStringSync('broken');
      await AuditCommand().run(<String>[]);
      expect(exitCode, 2);
    });

    test('a route that the config ignores is not in unchecked', () async {
      File('fake.dart').writeAsStringSync(
        "main() => print('{\"models\":[],\"routes\":[{\"method\":\"MOUNT\",'\n"
        "'\"path\":\"/a\",\"handler\":\"Closure\",\"middleware\":[]}]}');",
      );
      for (AuditConfig config in const <AuditConfig>[
        AuditConfig(disabled: <String>['write-auth']),
        AuditConfig(
          ignore: <AuditIgnore>[
            AuditIgnore(rule: 'write-auth', route: 'MOUNT /a'),
          ],
        ),
      ]) {
        StringBuffer err = StringBuffer();
        await Audit(
          config: config,
          describe: <String>[Platform.resolvedExecutable, 'fake.dart'],
          out: StringBuffer(),
          err: err,
        ).run(const <String>[]);
        expect('$err', isEmpty);
      }
    });

    test('the command gives the exit code of the audit', () async {
      addTearDown(() => exitCode = 0);
      await AuditCommand().run(<String>['--nope']);
      expect(exitCode, 2);
      expect(AuditCommand.codeOf(0), 0);
      expect(AuditCommand.codeOf(1), 1);
      expect(AuditCommand.codeOf(254), 2);
    });

    test('gives 2 when the build did not write the controllers', () async {
      Map<String, Object?> json = <String, Object?>{
        'routes': <Object?>[
          <String, Object?>{
            'method': 'POST',
            'path': '/a',
            'handler': 'Closure',
            'middleware': <String>['AuthMiddleware'],
          },
        ],
        'models': <Object?>[],
      };
      File('lib/a.dart')
        ..createSync(recursive: true)
        ..writeAsStringSync(
          'class AController { int n = 0; store(r) {} static id() {} }',
        );
      // the route is a real closure, so the build has nothing to write
      expect((await run(json)).$1, 0);
      for (String code in <String>[
        "Route.post('/a', (AController c) => c.store);",
        "Route.post('/a', <dynamic>[M(), (AController c) => c.store]);",
        "dox.Route.post('/a', (AController().store));",
        "Route.resource('a', AController);",
        "Route.resource('a', AController());",
      ]) {
        File('lib/b.dart').writeAsStringSync('f() { $code }');
        expect((await run(json)).$1, 2, reason: code);
      }
      for (String code in <String>[
        "Route.post('/a', (r) => AController().store(r));",
        "Route.post('/a', (r) => AController().n);",
        "Route.post('/a', handlers.save);",
        // dox_builder does not read these
        "Route.group('/a', AController().store);",
        "Route.websocket('/a', AController().store);",
        "Route.post('/a', Hook.store);",
        "Route.post('/a', (r) => r.id);",
        "Route.post('/a', store);",
      ]) {
        File('lib/b.dart').writeAsStringSync('f() { $code }');
        expect((await run(json)).$1, 0, reason: code);
      }
      File('lib/b.dart').writeAsStringSync(
        "import 'a.dart' as hooks; f() { Route.post('/a', hooks.store); }",
      );
      expect((await run(json)).$1, 0);
      File('lib/b.dart').writeAsStringSync('@DoxController() class B {}');
      expect((await run(json)).$1, 2);
      File('lib/b.dart').writeAsStringSync(
        "f() { Route.post('/a', (AController c) => c.store); }",
      );
      File('lib/generated/openapi.g.dart').createSync(recursive: true);
      expect((await run(json)).$1, 0);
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
