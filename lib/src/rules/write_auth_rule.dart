import 'package:analyzer/dart/ast/ast.dart';
import 'package:analyzer/dart/ast/visitor.dart';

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
    for (DartSource source in app.sources) {
      _OptionalAuthVisitor visitor = _OptionalAuthVisitor();
      source.unit.accept(visitor);
      for (AstNode call in visitor.found) {
        yield AuditFinding(
          rule: id,
          message: 'The auth middleware of this write route is optional.',
          fix: 'Use AuthMiddleware() with no `optional: true`.',
          file: source.path,
          line: source.lineAt(call.offset),
        );
      }
    }
  }

  bool _hasAuth(AuditRoute route, Set<String> names) {
    for (String name in route.middleware) {
      // a generic class has the name `Tenant<User>`
      if (names.contains(name.split('<').first)) return true;
    }
    return false;
  }

  /// The classes of the app that are an auth middleware, also through a
  /// parent class of the app.
  Set<String> _ownClasses(AuditApp app) {
    Set<String> names = <String>{'IAuthMiddleware', 'AuthMiddleware'};
    int before = 0;
    while (names.length != before) {
      before = names.length;
      for (DartSource source in app.sources) {
        for (ClassDeclaration type in source.classes) {
          for (NamedType parent in <NamedType>[
            ?type.extendsClause?.superclass,
            ...?type.implementsClause?.interfaces,
          ]) {
            if (names.contains(parent.name.lexeme)) {
              names.add(type.namePart.typeName.lexeme);
            }
          }
        }
      }
    }
    return names;
  }
}

/// Finds `Route.post(..., [AuthMiddleware(optional: true), ...])`. The
/// middleware of a group is not in the call, so it is not found.
class _OptionalAuthVisitor extends RecursiveAstVisitor<void> {
  final List<AstNode> found = <AstNode>[];

  static final RegExp _optional = RegExp(
    r'\bAuthMiddleware\([^()]*\boptional: true|\.asOptional\(',
  );

  @override
  void visitMethodInvocation(MethodInvocation node) {
    Expression? target = node.target;
    if (target is SimpleIdentifier &&
        target.name == 'Route' &&
        const <String>{
          'post',
          'put',
          'patch',
          'delete',
        }.contains(node.methodName.name) &&
        _optional.hasMatch(node.argumentList.toSource())) {
      found.add(node);
    }
    super.visitMethodInvocation(node);
  }
}
