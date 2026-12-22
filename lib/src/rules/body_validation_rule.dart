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

  /// the variables that have an object made from the input, like
  /// `SaveForm(req)` => its fields that have all the input
  Map<String, Set<String>> _forms = <String, Set<String>>{};

  /// the helpers that were read
  final Map<FunctionBody, _Helper> _seen = <FunctionBody, _Helper>{};

  /// the answer for each call, until a variable gets a new value. Without
  /// this, calls in calls take very long.
  final Map<AstNode, _Helper?> _calls = <AstNode, _Helper?>{};

  /// the first read
  AstNode? read;
  int _reads = 0;
  bool validates = false;

  static const Set<String> _readers = <String>{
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
      // `{'title': req.input('title')}` is for a schema, not one value
      MapLiteralEntry() => _isInput(node.value) || _isField(node.value),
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
            : _isPartOf(node.prefix, node.identifier.name),
      PropertyAccess() => _isPartOf(node.target, node.propertyName.name),
      MethodInvocation() =>
        _isRequest(node.realTarget) &&
                const <String>{
                  'all',
                  'only',
                  'except',
                }.contains(node.methodName.name) ||
            _isPartOf(node.realTarget, node.methodName.name) ||
            (_follow(node, node.realTarget)?.gives ?? false),
      InstanceCreationExpression() => _create(node)?.gives ?? false,
      _ => false,
    };
  }

  /// true for `req.input('a')`
  bool _isField(Expression value) {
    return value is MethodInvocation &&
        _isRequest(value.realTarget) &&
        _readers.contains(value.methodName.name);
  }

  /// true when the field [name] of [target] has all the input
  bool _isPartOf(Expression? target, String name) {
    Set<String>? form = _formOf(target);
    if (form != null) return form.contains(name);
    return _isInput(target) && _isContent(name);
  }

  /// The fields with the input, of an object that a constructor made from
  /// it. Null for another value.
  Set<String>? _formOf(AstNode? node) {
    return switch (node) {
      SimpleIdentifier() => _forms[node.name],
      NamedArgument() => _formOf(node.argumentExpression),
      ParenthesizedExpression() => _formOf(node.expression),
      AwaitExpression() => _formOf(node.expression),
      CascadeExpression() => _formOf(node.target),
      MethodInvocation() => _follow(node, node.realTarget)?.form,
      InstanceCreationExpression() => _create(node)?.form,
      _ => null,
    };
  }

  /// the content of `req.requestBody`
  static bool _isContent(String name) {
    return const <String>{'map', 'json', 'text', 'parts'}.contains(name);
  }

  @override
  void visitVariableDeclaration(VariableDeclaration node) {
    Expression? value = node.initializer;
    if (_isRequest(value)) _requests.add(node.name.lexeme);
    // `SaveUser.fromMap(req.all())` also holds the input, for `validate()`
    if (_isInput(value) || _argumentsOf(value).any(_isInput)) {
      _addInput(node.name.lexeme);
    }
    Set<String>? form = _formOf(value);
    if (form != null) _addForm(node.name.lexeme, form);
    super.visitVariableDeclaration(node);
  }

  /// `SaveForm(DoxRequest req) : data = req.all()`
  @override
  void visitConstructorFieldInitializer(ConstructorFieldInitializer node) {
    if (_isInput(node.expression)) _addInput(node.fieldName.name);
    super.visitConstructorFieldInitializer(node);
  }

  @override
  void visitAssignmentExpression(AssignmentExpression node) {
    Expression target = node.leftHandSide;
    String? name = switch (target) {
      SimpleIdentifier() => target.name,
      PropertyAccess(target: ThisExpression()) => target.propertyName.name,
      _ => null,
    };
    if (name != null) {
      if (_isInput(node.rightHandSide)) _addInput(name);
      Set<String>? form = _formOf(node.rightHandSide);
      if (form != null) _addForm(name, form);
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
            _isInput(target) &&
                // `Csv(req).parse()` reads the text, it does not validate
                (name.startsWith('validate') || _formOf(target) == null) ||
            _argumentsOf(target).any(_isInput) ||
            node.argumentList.arguments.any(_isInput))) {
      validates = true;
    }
    if (_isRequest(target) && _readers.contains(name)) _addRead(node);
    _follow(node, target);
    super.visitMethodInvocation(node);
  }

  /// `P(req)` with no `new` or `const` is a call in the tree
  @override
  void visitInstanceCreationExpression(InstanceCreationExpression node) {
    _create(node);
    super.visitInstanceCreationExpression(node);
  }

  void _addInput(String name) {
    if (_inputs.add(name)) _calls.clear();
  }

  void _addForm(String name, Set<String> form) {
    _forms[name] = form;
    _calls.clear();
  }

  void _addRead(AstNode node) {
    read ??= node;
    _reads++;
  }

  /// Reads the constructor of `new P(req)`.
  _Helper? _create(InstanceCreationExpression node) {
    if (_calls.containsKey(node)) return _calls[node];
    return _calls[node] = _readCreation(node);
  }

  _Helper? _readCreation(InstanceCreationExpression node) {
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
    return found == null
        ? null
        : _read(
            node.argumentList.arguments,
            found.parameters,
            found.body,
            found,
          );
  }

  /// Reads a method of the controller, a static method, a constructor or a
  /// function that gets the request. A method of another object is not
  /// known, and gives null.
  _Helper? _follow(MethodInvocation call, Expression? target) {
    if (_calls.containsKey(call)) return _calls[call];
    return _calls[call] = _readCall(call, target);
  }

  _Helper? _readCall(MethodInvocation call, Expression? target) {
    List<Argument> arguments = call.argumentList.arguments;
    if (!arguments.any(_isRequest) && !arguments.any(_isInput)) return null;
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
    if (body == null) return null;
    return _read(
      arguments,
      method?.parameters ?? code?.parameters ?? constructor?.parameters,
      body,
      constructor,
    );
  }

  _Helper? _read(
    List<Argument> arguments,
    FormalParameterList? list,
    FunctionBody body,
    ConstructorDeclaration? constructor,
  ) {
    List<FormalParameter> parameters =
        list?.parameters ?? const <FormalParameter>[];
    Set<String> requests = <String>{};
    Set<String> inputs = <String>{};
    Map<String, Set<String>> forms = <String, Set<String>>{};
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
      Set<String>? form = _formOf(argument);
      if (form != null) forms[name] = form;
    }
    if (requests.isEmpty && inputs.isEmpty) return null;
    _Helper? before = _seen[body];
    if (before != null) {
      if (before.reads) _reads++;
      return before;
    }
    _Helper helper = _seen[body] = _Helper();
    int reads = _reads;
    Set<String> oldRequests = _requests;
    Set<String> oldInputs = _inputs;
    Map<String, Set<String>> oldForms = _forms;
    _requests = requests;
    _inputs = inputs;
    _forms = forms;
    _calls.clear();
    constructor?.initializers.accept(this);
    body.accept(this);
    List<Expression> returns = DartSource.returnsOf(body);
    helper.reads = _reads > reads;
    if (constructor != null && constructor.factoryKeyword == null) {
      helper.gives = helper.reads || inputs.isNotEmpty;
      if (helper.gives) helper.form = _fieldsOf(constructor);
    } else {
      helper.gives = returns.any(_isInput);
      helper.form = returns.map(_formOf).nonNulls.firstOrNull;
    }
    _requests = oldRequests;
    _inputs = oldInputs;
    _forms = oldForms;
    _calls.clear();
    return helper;
  }

  /// The fields, getters and methods with all the input, after [constructor] ran.
  Set<String> _fieldsOf(ConstructorDeclaration constructor) {
    ClassDeclaration? type = constructor
        .thisOrAncestorOfType<ClassDeclaration>();
    // nothing calls these methods here, so what they read or validate does
    // not count
    AstNode? oldRead = read;
    int oldReads = _reads;
    bool oldValidates = validates;
    Map<FunctionBody, _Helper> oldSeen = Map<FunctionBody, _Helper>.of(_seen);
    for (ClassMember member in type?.body.members ?? const <ClassMember>[]) {
      if (member is MethodDeclaration &&
          DartSource.returnsOf(member.body).any(_isInput)) {
        _addInput(member.name.lexeme);
      }
    }
    read = oldRead;
    _reads = oldReads;
    validates = oldValidates;
    _seen
      ..clear()
      ..addAll(oldSeen);
    return _inputs;
  }

  @override
  void visitPrefixedIdentifier(PrefixedIdentifier node) {
    AstNode? parent = node.parent;
    // `req.requestBody.kind` is not the content
    bool isOther =
        parent is PropertyAccess &&
        node.identifier.name == 'requestBody' &&
        !_isContent(parent.propertyName.name);
    if (_isInput(node) && !isOther) _addRead(node);
    super.visitPrefixedIdentifier(node);
  }

  @override
  void visitPropertyAccess(PropertyAccess node) {
    if (_isInput(node)) _addRead(node);
    super.visitPropertyAccess(node);
  }
}

/// What is known of a helper that gets the request.
class _Helper {
  /// true when it reads the input
  bool reads = false;

  /// true when it gives the input back
  bool gives = false;

  /// see [_InputVisitor._formOf]
  Set<String>? form;
}
