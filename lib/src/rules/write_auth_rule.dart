import 'package:analyzer/dart/ast/ast.dart';

import '../audit_app.dart';
import '../audit_finding.dart';
import '../audit_rule.dart';
import '../dart_source.dart';

/// `write-auth`: a POST, PUT, PATCH or DELETE route that has no auth
/// middleware.
class WriteAuthRule extends AuditRule {
  const WriteAuthRule({this.authMiddleware = const <String>[]});

  /// more names, from `AuditConfig.authMiddleware`
  final List<String> authMiddleware;

  /// the ones of dox_auth, dox_permission and dox_core
  static const List<String> known = <String>[
    'AuthMiddleware',
    'Can',
    'HasRole',
    'ValidateSignature',
  ];

  @override
  String get id => 'write-auth';

  @override
  Iterable<AuditFinding> check(AuditApp app) sync* {
    Set<String> names = <String>{
      ...known,
      ...authMiddleware,
      ..._ownClasses(app),
    };
    for (AuditRoute route in app.routes) {
      if (!route.isWrite || _hasAuth(route, names)) continue;
      yield AuditFinding(
        rule: id,
        message: '${route.label} has no auth middleware.',
        fix:
            'Add AuthMiddleware() to the route or its group. If the route is '
            'public, ignore it in lib/config/audit.dart.',
        file: route.file,
        line: app.lineOf(route),
        route: route.label,
      );
    }
  }

  bool _hasAuth(AuditRoute route, Set<String> names) {
    for (String name in route.middleware) {
      // a generic class has the name `Tenant<User>`
      if (names.contains(name.split('<').first)) return true;
    }
    return false;
  }

  /// the classes of the app that say that they are an auth middleware
  Iterable<String> _ownClasses(AuditApp app) sync* {
    for (DartSource source in app.sources) {
      for (ClassDeclaration type in source.classes) {
        List<NamedType> parents = <NamedType>[
          ?type.extendsClause?.superclass,
          ...?type.implementsClause?.interfaces,
        ];
        for (NamedType parent in parents) {
          String name = parent.name.lexeme;
          if (name == 'IAuthMiddleware' || name == 'AuthMiddleware') {
            yield type.namePart.typeName.lexeme;
          }
        }
      }
    }
  }
}
