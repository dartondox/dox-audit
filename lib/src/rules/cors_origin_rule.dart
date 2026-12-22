import 'package:analyzer/dart/ast/ast.dart';
import 'package:analyzer/dart/ast/visitor.dart';

import '../audit_app.dart';
import '../audit_finding.dart';
import '../audit_rule.dart';
import '../dart_source.dart';

/// `cors-origin`: a `CORSConfig` that always allows every origin.
///
/// An origin that the code picks when it runs, like
/// `env.isLocal ? '*' : 'https://my.app'`, is not checked.
class CorsOriginRule extends AuditRule {
  const CorsOriginRule();

  @override
  String get id => 'cors-origin';

  @override
  Iterable<AuditFinding> check(AuditApp app) sync* {
    for (DartSource source in app.sources) {
      _CorsVisitor visitor = _CorsVisitor();
      source.unit.accept(visitor);
      for (Expression origin in visitor.found) {
        yield AuditFinding(
          rule: id,
          message: "CORS allows every origin ('*').",
          fix: "List your sites: origin: <String>['https://my.app'].",
          file: source.path,
          line: source.lineAt(origin.offset),
        );
      }
    }
  }
}

class _CorsVisitor extends RecursiveAstVisitor<void> {
  /// the origins that have `*`
  final List<Expression> found = <Expression>[];

  /// `CORSConfig(...)` with no `new` or `const` is a call in the tree
  @override
  void visitMethodInvocation(MethodInvocation node) {
    if (node.methodName.name == 'CORSConfig') _check(node.argumentList);
    super.visitMethodInvocation(node);
  }

  @override
  void visitInstanceCreationExpression(InstanceCreationExpression node) {
    if (node.constructorName.type.name.lexeme == 'CORSConfig') {
      _check(node.argumentList);
    }
    super.visitInstanceCreationExpression(node);
  }

  void _check(ArgumentList arguments) {
    Expression? origin;
    for (Argument argument in arguments.arguments) {
      if (argument is! NamedArgument) continue;
      Expression value = argument.argumentExpression;
      String name = argument.name.lexeme;
      if (name == 'origin') origin = value;
      if (name == 'enabled' && value is BooleanLiteral && !value.value) return;
    }
    if (origin == null) return;
    if (_isStar(origin) ||
        origin is ListLiteral && origin.elements.any(_isStar)) {
      found.add(origin);
    }
  }

  bool _isStar(AstNode node) {
    return node is SimpleStringLiteral && node.value.trim() == '*';
  }
}
