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
      _InputVisitor visitor = _InputVisitor(app, route, request);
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
  _InputVisitor(this.app, this.route, String request)
    : _requests = <String>{request};

  final AuditApp app;

  final AuditRoute route;

  /// the names of the `DoxRequest`, in the method that is read now
  Set<String> _requests;

  /// the variables that have all the input
  Set<String> _inputs = <String>{};

  /// the helpers that were read, and if they give the input back
  final Map<FunctionBody, bool> _seen = <FunctionBody, bool>{};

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
        _isRequest(node.prefix)
            ? const <String>{
                'body',
                'query',
                'requestBody',
              }.contains(node.identifier.name)
            : _isInput(node.prefix) && _isContent(node.identifier.name),
      PropertyAccess() =>
        _isInput(node.target) && _isContent(node.propertyName.name),
      MethodInvocation() =>
        _isRequest(node.realTarget) &&
                const <String>{
                  'all',
                  'only',
                  'except',
                }.contains(node.methodName.name) ||
            _isInput(node.realTarget) && _isContent(node.methodName.name) ||
            _follow(node, node.realTarget),
      _ => false,
    };
  }

  /// the content of `req.requestBody`
  static bool _isContent(String name) {
    return const <String>{'map', 'json', 'text', 'bytes'}.contains(name);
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

  /// `P(req)` with no `new` or `const` is a call in the tree
  @override
  void visitInstanceCreationExpression(InstanceCreationExpression node) {
    NamedType type = node.constructorName.type;
    DartSource? near = app.sourceOf(node);
    // with no types, `new P.make(req)` looks like the class `make` of an
    // import with the prefix `P`
    String? prefix = type.importPrefix?.name.lexeme;
    ConstructorDeclaration? found =
        app.constructorOf(
          type.name.lexeme,
          node.constructorName.name?.name,
          near: near,
        ) ??
        (prefix == null
            ? null
            : app.constructorOf(prefix, type.name.lexeme, near: near));
    if (found != null) {
      _read(
        node.argumentList.arguments,
        found.parameters,
        found.body,
        found.initializers,
      );
    }
    super.visitInstanceCreationExpression(node);
  }

  /// Reads a method of the controller, a static method, a constructor or a
  /// function that gets the request. A method of another object is not
  /// known. Gives true when the helper gives the input back.
  bool _follow(MethodInvocation call, Expression? target) {
    List<Argument> arguments = call.argumentList.arguments;
    if (!arguments.any(_isRequest) && !arguments.any(_isInput)) return false;
    String name = call.methodName.name;
    DartSource? near = app.sourceOf(call);
    MethodDeclaration? method;
    FunctionDeclaration? function;
    ConstructorDeclaration? constructor;
    if (target == null || target is ThisExpression) {
      method = app.methodOf(
        route.handler.split('.').first,
        name,
        near: app.source(route.file),
      );
      if (method == null && target == null) {
        function = app.functionNamed(name, near: near);
        constructor = app.constructorOf(name, null, near: near);
      }
    } else if (target is SuperExpression) {
      String? parent = call
          .thisOrAncestorOfType<ClassDeclaration>()
          ?.extendsClause
          ?.superclass
          .name
          .lexeme;
      if (parent != null) method = app.methodOf(parent, name, near: near);
    } else if (target is SimpleIdentifier) {
      method = app.methodOf(target.name, name, near: near);
      constructor = app.constructorOf(target.name, name, near: near);
    }
    FunctionExpression? code = function?.functionExpression;
    FunctionBody? body = method?.body ?? code?.body ?? constructor?.body;
    if (body == null) return false;
    return _read(
      arguments,
      method?.parameters ?? code?.parameters ?? constructor?.parameters,
      body,
      constructor?.initializers ?? const <AstNode>[],
    );
  }

  bool _read(
    List<Argument> arguments,
    FormalParameterList? list,
    FunctionBody body,
    Iterable<AstNode> initializers,
  ) {
    List<FormalParameter> parameters =
        list?.parameters ?? const <FormalParameter>[];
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
    if (requests.isEmpty && inputs.isEmpty) return false;
    bool? before = _seen[body];
    if (before != null) return before;
    _seen[body] = false;
    Set<String> oldRequests = _requests;
    Set<String> oldInputs = _inputs;
    _requests = requests;
    _inputs = inputs;
    for (AstNode initializer in initializers) {
      initializer.accept(this);
    }
    body.accept(this);
    bool gives = DartSource.returnsOf(body).any(_isInput);
    _seen[body] = gives;
    _requests = oldRequests;
    _inputs = oldInputs;
    return gives;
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
