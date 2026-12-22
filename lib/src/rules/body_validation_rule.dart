import 'package:analyzer/dart/ast/ast.dart';
import 'package:analyzer/dart/ast/visitor.dart';

import '../audit_app.dart';
import '../audit_finding.dart';
import '../audit_rule.dart';
import '../dart_source.dart';

/// `body-validation`: a controller method of a write route that reads the
/// input from the request, and has no DTO and no validation.
///
/// It reads only the controller method. A closure, and a request that the
/// method gives to a service, are not checked.
class BodyValidationRule extends AuditRule {
  const BodyValidationRule();

  @override
  String get id => 'body-validation';

  @override
  Iterable<AuditFinding> check(AuditApp app) sync* {
    Set<String> dtos = _dtos(app);
    for (AuditRoute route in app.routes) {
      if (!route.isWrite) continue;
      MethodDeclaration? method = app.handlerOf(route);
      if (method == null) continue;
      String? request;
      bool hasDto = false;
      for (FormalParameter parameter
          in method.parameters?.parameters ?? const <FormalParameter>[]) {
        TypeAnnotation? type = parameter.type;
        // Dox gives the request to a parameter with no type too
        if (type == null) request ??= parameter.name?.lexeme;
        if (type is! NamedType) continue;
        if (const <String>{
          'DoxRequest',
          'IDoxRequest',
        }.contains(type.name.lexeme)) {
          request = parameter.name?.lexeme;
        }
        if (dtos.contains(type.name.lexeme)) hasDto = true;
      }
      if (request == null || hasDto) continue;
      _InputVisitor visitor = _InputVisitor(request);
      method.body.accept(visitor);
      if (visitor.read == null || visitor.validates) continue;
      yield AuditFinding(
        rule: id,
        message: '${route.label} reads input that nothing validates.',
        fix:
            'Take a @Dto class as a parameter of ${route.handler}, or call '
            '$request.validate().',
        file: app.sourceOf(method)!.path,
        line: app.sourceOf(method)!.lineAt(visitor.read!),
        route: route.label,
      );
    }
  }

  /// the names of the `@Dto` classes
  Set<String> _dtos(AuditApp app) {
    return <String>{
      for (DartSource source in app.sources)
        for (ClassDeclaration type in source.classes)
          for (Annotation annotation in type.metadata)
            if (annotation.name.name == 'Dto') type.namePart.typeName.lexeme,
    };
  }
}

/// Finds where a method reads the input, and if it validates.
class _InputVisitor extends RecursiveAstVisitor<void> {
  _InputVisitor(this.request);

  /// the name of the `DoxRequest` parameter
  final String request;

  /// where the first read is
  int? read;
  bool validates = false;

  static const Set<String> _reads = <String>{
    'all',
    'boolean',
    'except',
    'file',
    'input',
    'integer',
    'only',
  };

  static const Set<String> _validators = <String>{
    'validate',
    'validateSchema',
    'validateMap',
    'safeValidateMap',
    'parse',
    'safeParse',
    'parseAsync',
    'safeParseAsync',
  };

  /// `int.parse` only converts
  static const Set<String> _converters = <String>{
    'int',
    'double',
    'num',
    'bool',
    'BigInt',
    'DateTime',
    'Uri',
  };

  @override
  void visitMethodInvocation(MethodInvocation node) {
    String name = node.methodName.name;
    Expression? target = node.target;
    String? on = target is SimpleIdentifier ? target.name : null;
    // `Decimal.parse(req.input('a'))` only converts one field
    if (_validators.contains(name) &&
        !_converters.contains(on) &&
        !node.argumentList.toSource().contains('$request.input(')) {
      validates = true;
    }
    if (on == request && _reads.contains(name)) read ??= node.offset;
    super.visitMethodInvocation(node);
  }

  @override
  void visitPrefixedIdentifier(PrefixedIdentifier node) {
    if (node.prefix.name == request && node.identifier.name == 'body') {
      read ??= node.offset;
    }
    super.visitPrefixedIdentifier(node);
  }
}
