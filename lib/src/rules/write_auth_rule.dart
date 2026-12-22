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
    Set<String> names = <String>{...known, ...authMiddleware};
    _addOwnClasses(app, names);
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
      _OptionalAuthVisitor visitor = _OptionalAuthVisitor(names);
      source.unit.accept(visitor);
      for (AstNode call in visitor.found) {
        yield AuditFinding(
          rule: id,
          message: 'The auth middleware of this write route is optional.',
          fix:
              'Use AuthMiddleware() with no `optional: true`. If the route is '
              'public, put `// dox-audit: ignore write-auth` above this line.',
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

  /// Adds the classes of the app that extend or implement one of [names],
  /// also through a parent class of the app.
  void _addOwnClasses(AuditApp app, Set<String> names) {
    names.add('IAuthMiddleware');
    int before = 0;
    while (names.length != before) {
      before = names.length;
      for (DartSource source in app.sources) {
        for (CompilationUnitMember type in source.unit.declarations) {
          var (String? name, List<NamedType?> parents) = switch (type) {
            ClassDeclaration() => (
              type.namePart.typeName.lexeme,
              <NamedType?>[
                type.extendsClause?.superclass,
                ...?type.withClause?.mixinTypes,
                ...?type.implementsClause?.interfaces,
              ],
            ),
            ClassTypeAlias() => (
              type.name.lexeme,
              <NamedType?>[
                type.superclass,
                ...type.withClause.mixinTypes,
                ...?type.implementsClause?.interfaces,
              ],
            ),
            _ => (null, const <NamedType?>[]),
          };
          if (name == null || _isOptionalClass(type)) continue;
          for (NamedType? parent in parents) {
            if (names.contains(parent?.name.lexeme)) names.add(name);
          }
        }
      }
    }
  }

  static bool _isOptionalClass(CompilationUnitMember type) {
    // `class M({super.optional = true}) extends AuthMiddleware {}`
    if (type is ClassDeclaration &&
        _optional.hasMatch(type.namePart.toSource())) {
      return true;
    }
    for (ClassMember member
        in DartSource.membersOf(type) ?? const <ClassMember>[]) {
      // this method makes an optional copy, the class itself is not optional
      if (member is MethodDeclaration && member.name.lexeme == 'asOptional') {
        continue;
      }
      if (_optional.hasMatch(member.toSource())) return true;
    }
    return false;
  }

  /// a class that is always optional, or optional by default
  static final RegExp _optional = RegExp(
    r'\bsuper(\.\w+)?\([^;{]*\boptional: true\b|\boptional\s*(=|=>|\{\s*return) true\b',
  );
}

/// Finds `Route.post(..., [AuthMiddleware(optional: true), ...])`, with no
/// other auth in the list. The middleware of a group is not in the call,
/// so it is not found.
class _OptionalAuthVisitor extends RecursiveAstVisitor<void> {
  _OptionalAuthVisitor(this.names);

  /// the auth middleware
  final Set<String> names;
  final List<AstNode> found = <AstNode>[];

  @override
  void visitMethodInvocation(MethodInvocation node) {
    Expression? target = node.target;
    if (target is SimpleIdentifier && target.name == 'Route' && _writes(node)) {
      for (Argument argument in node.argumentList.arguments) {
        if (argument is ListLiteral && _isOptional(argument)) found.add(node);
      }
    }
    super.visitMethodInvocation(node);
  }

  static bool _writes(MethodInvocation node) {
    String name = node.methodName.name;
    if (name != 'match') {
      return const <String>{
        'post',
        'put',
        'patch',
        'delete',
        'any',
      }.contains(name);
    }
    Argument? methods = node.argumentList.arguments.firstOrNull;
    // a list from another place can have a write method
    return methods is! ListLiteral ||
        RegExp(
          'post|put|patch|delete',
          caseSensitive: false,
        ).hasMatch(methods.toSource());
  }

  bool _isOptional(ListLiteral middleware) {
    bool optional = false;
    for (CollectionElement item in middleware.elements) {
      if (item is MethodInvocation && item.methodName.name == 'asOptional') {
        optional = true;
        continue;
      }
      // `Can('x')` with no `new` or `const` is a call in the tree
      var (String? name, ArgumentList? arguments) = switch (item) {
        MethodInvocation() => (item.methodName.name, item.argumentList),
        InstanceCreationExpression() => (
          item.constructorName.type.name.lexeme,
          item.argumentList,
        ),
        _ => (null, null),
      };
      if (!names.contains(name)) continue;
      bool isThis = false;
      for (Argument argument in arguments?.arguments ?? const <Argument>[]) {
        if (argument is! NamedArgument) continue;
        Expression value = argument.argumentExpression;
        if (argument.name.lexeme == 'optional' &&
            !(value is BooleanLiteral && !value.value)) {
          isThis = true;
        }
      }
      if (!isThis) return false;
      optional = true;
    }
    return optional;
  }
}
