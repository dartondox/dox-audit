import 'package:analyzer/dart/ast/ast.dart';
import 'package:analyzer/dart/ast/visitor.dart';

import '../audit_app.dart';
import '../audit_finding.dart';
import '../audit_rule.dart';
import '../dart_source.dart';

/// `body-validation`: a controller method of a write route that reads the
/// input from the request, and has no DTO and no validation.
///
/// It reads the controller method, and the methods of the class and the
/// functions of the app that get the request. A closure, and a request that the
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
      _InputVisitor visitor = _InputVisitor(
        app,
        route.handler.split('.').first,
        request,
      );
      method.body.accept(visitor);
      AstNode? read = visitor.read;
      if (read == null || visitor.validates) continue;
      DartSource? source = app.sourceOf(read);
      yield AuditFinding(
        rule: id,
        message: '${route.label} reads input that nothing validates.',
        fix:
            'Take a @Dto class as a parameter of ${route.handler}, or call '
            '$request.validate().',
        file: source?.path,
        line: source?.lineAt(read.offset),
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
  _InputVisitor(this.app, this.controller, String request)
    : _requests = <String>{request};

  final AuditApp app;

  /// the class of the route
  final String controller;

  /// the names of the `DoxRequest`, in the method that is read now
  Set<String> _requests;

  /// the variables that have all the input
  Set<String> _inputs = <String>{};
  final Set<FunctionBody> _seen = <FunctionBody>{};

  /// the first read
  AstNode? read;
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

  bool _isRequest(AstNode? node) {
    if (node is NamedArgument) return _isRequest(node.argumentExpression);
    return node is SimpleIdentifier && _requests.contains(node.name);
  }

  /// true for `req.all()`, `req.body` and a variable that has one of them
  bool _isInput(AstNode? node) {
    return switch (node) {
      SimpleIdentifier() => _inputs.contains(node.name),
      NamedArgument() => _isInput(node.argumentExpression),
      SpreadElement() => _isInput(node.expression),
      SetOrMapLiteral() => node.elements.any(_isInput),
      ParenthesizedExpression() => _isInput(node.expression),
      AsExpression() => _isInput(node.expression),
      AwaitExpression() => _isInput(node.expression),
      CascadeExpression() => _isInput(node.target),
      PrefixedIdentifier() =>
        _isRequest(node.prefix) &&
            const <String>{'body', 'query'}.contains(node.identifier.name),
      PropertyAccess() =>
        node.propertyName.name == 'map' && _isRequestBody(node.target),
      MethodInvocation() =>
        _isRequest(node.realTarget) &&
            const <String>{
              'all',
              'only',
              'except',
            }.contains(node.methodName.name),
      _ => false,
    };
  }

  bool _isRequestBody(Expression? node) {
    return node is PrefixedIdentifier &&
        _isRequest(node.prefix) &&
        node.identifier.name == 'requestBody';
  }

  @override
  void visitVariableDeclaration(VariableDeclaration node) {
    Expression? value = node.initializer;
    if (_isRequest(value)) _requests.add(node.name.lexeme);
    // `SaveUser.fromMap(req.all())` also holds the input, for `validate()`
    if (_isInput(value) || _argumentsOf(value).any(_isInput)) {
      _inputs.add(node.name.lexeme);
    }
    super.visitVariableDeclaration(node);
  }

  @override
  void visitAssignmentExpression(AssignmentExpression node) {
    Expression target = node.leftHandSide;
    if (target is SimpleIdentifier && _isInput(node.rightHandSide)) {
      _inputs.add(target.name);
    }
    super.visitAssignmentExpression(node);
  }

  static Iterable<Argument> _argumentsOf(Expression? call) {
    return switch (call) {
      MethodInvocation() => call.argumentList.arguments,
      InstanceCreationExpression() => call.argumentList.arguments,
      _ => const <Argument>[],
    };
  }

  @override
  void visitMethodInvocation(MethodInvocation node) {
    String name = node.methodName.name;
    Expression? target = node.realTarget;
    // `Decimal.parse(req.input('a'))` only converts one field
    if (_validators.contains(name) &&
        (_isRequest(target) ||
            _isInput(target) ||
            _argumentsOf(target).any(_isInput) ||
            node.argumentList.arguments.any(_isInput))) {
      validates = true;
    }
    if (_isRequest(target) && _reads.contains(name)) read ??= node;
    _follow(node, target);
    super.visitMethodInvocation(node);
  }

  /// Reads a method of the controller, a static method or a function that
  /// gets the request. A method of another object is not known.
  void _follow(MethodInvocation call, Expression? target) {
    List<Argument> arguments = call.argumentList.arguments;
    if (!arguments.any(_isRequest) && !arguments.any(_isInput)) return;
    String name = call.methodName.name;
    MethodDeclaration? method;
    FunctionDeclaration? function;
    if (target == null || target is ThisExpression) {
      method = app.methodOf(controller, name);
      if (method == null && target == null) function = app.functionNamed(name);
    } else if (target is SuperExpression) {
      String? parent = call
          .thisOrAncestorOfType<ClassDeclaration>()
          ?.extendsClause
          ?.superclass
          .name
          .lexeme;
      if (parent != null) method = app.methodOf(parent, name);
    } else if (target is SimpleIdentifier) {
      method = app.methodOf(target.name, name);
    }
    FunctionBody? body = method?.body ?? function?.functionExpression.body;
    if (body == null) return;
    List<FormalParameter> parameters =
        (method?.parameters ?? function?.functionExpression.parameters)
            ?.parameters ??
        const <FormalParameter>[];
    Set<String> requests = <String>{};
    Set<String> inputs = <String>{};
    for (int i = 0; i < arguments.length; i++) {
      Argument argument = arguments[i];
      String? name = argument is NamedArgument
          ? argument.name.lexeme
          : i < parameters.length
          ? parameters[i].name?.lexeme
          : null;
      if (name == null) continue;
      if (_isRequest(argument)) requests.add(name);
      if (_isInput(argument)) inputs.add(name);
    }
    if (requests.isEmpty && inputs.isEmpty || !_seen.add(body)) return;
    Set<String> oldRequests = _requests;
    Set<String> oldInputs = _inputs;
    _requests = requests;
    _inputs = inputs;
    body.accept(this);
    _requests = oldRequests;
    _inputs = oldInputs;
  }

  @override
  void visitPrefixedIdentifier(PrefixedIdentifier node) {
    if (_isInput(node)) read ??= node;
    super.visitPrefixedIdentifier(node);
  }

  @override
  void visitPropertyAccess(PropertyAccess node) {
    if (_isInput(node)) read ??= node;
    super.visitPropertyAccess(node);
  }
}
