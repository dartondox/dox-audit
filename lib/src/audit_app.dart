import 'dart:io';

import 'package:analyzer/dart/ast/ast.dart';
import 'package:analyzer/dart/ast/visitor.dart';

import 'dart_source.dart';

/// What the rules read: the routes and models of `dox describe`, and the
/// Dart code in `lib/`.
class AuditApp {
  AuditApp({
    this.routes = const <AuditRoute>[],
    this.models = const <AuditModel>[],
    this.sources = const <DartSource>[],
  });

  /// [json] is the output of `dox describe`. [root] is the app folder.
  factory AuditApp.fromDescribe(Map<String, dynamic> json, Directory root) {
    return AuditApp(
      routes: <AuditRoute>[
        for (Object? route in json['routes'] as List<dynamic>)
          AuditRoute.fromJson(route as Map<String, dynamic>),
      ],
      models: <AuditModel>[
        for (Object? model in json['models'] as List<dynamic>)
          AuditModel.fromJson(model as Map<String, dynamic>),
      ],
      sources: DartSource.readAll(root),
    );
  }

  final List<AuditRoute> routes;
  final List<AuditModel> models;

  /// the files of `lib/`, without the generated ones, sorted by path
  final List<DartSource> sources;

  /// The source with this [path], like `lib/routes/api.dart`.
  DartSource? source(String? path) {
    for (DartSource source in sources) {
      if (source.path == path) return source;
    }
    return null;
  }

  /// The code of the controller method of [route], also when it comes from
  /// a parent class or a mixin. Null when it is not known.
  MethodDeclaration? handlerOf(AuditRoute route) {
    List<String> names = route.handler.split('.');
    if (names.length != 2) return null;
    ClassDeclaration? type = source(route.file)?.classNamed(names.first);
    return type == null
        ? null
        : _method(type, names.last, <String>{}, source(route.file));
  }

  MethodDeclaration? _method(
    ClassDeclaration type,
    String name,
    Set<String> seen,
    DartSource? near,
  ) {
    if (!seen.add(type.namePart.typeName.lexeme)) return null;
    MethodDeclaration? own = DartSource.methodIn(type.body.members, name);
    if (own != null) return own;
    for (NamedType parent in <NamedType>[
      // the last mixin wins
      ...?type.withClause?.mixinTypes.reversed,
      ?type.extendsClause?.superclass,
    ]) {
      String parentName = parent.name.lexeme;
      for (DartSource source in _nearFirst(near, parentName)) {
        MixinDeclaration? mixin = source.mixinNamed(parentName);
        ClassDeclaration? base = source.classNamed(parentName);
        MethodDeclaration? found = mixin != null
            ? DartSource.methodIn(mixin.body.members, name)
            : base != null
            ? _method(base, name, seen, source)
            : null;
        if (found != null) return found;
      }
    }
    return null;
  }

  /// The method [name] that an object of the class [type] has. Two files
  /// can have the same class name, so the file [near] comes first.
  MethodDeclaration? methodOf(String type, String name, {DartSource? near}) {
    for (DartSource source in _nearFirst(near, type)) {
      ClassDeclaration? found = source.classNamed(type);
      if (found != null) return _method(found, name, <String>{}, source);
    }
    return null;
  }

  /// The constructor `Type.name(...)`, or `Type(...)` for no [name].
  ConstructorDeclaration? constructorOf(
    String type,
    String? name, {
    DartSource? near,
  }) {
    for (DartSource source in _nearFirst(near, type)) {
      ClassDeclaration? found = source.classNamed(type);
      if (found == null) continue;
      for (ClassMember member in found.body.members) {
        if (member is ConstructorDeclaration && member.name?.lexeme == name) {
          return member;
        }
      }
      return null;
    }
    return null;
  }

  /// The function [name] that is not in a class.
  FunctionDeclaration? functionNamed(String name, {DartSource? near}) {
    for (DartSource source in _nearFirst(near, name)) {
      for (CompilationUnitMember item in source.unit.declarations) {
        if (item is FunctionDeclaration && item.name.lexeme == name) {
          return item;
        }
      }
    }
    return null;
  }

  /// The files that can have [name]: first [near] and the other parts of its
  /// library, then its imports, then the rest. A private name is only in its
  /// own library.
  Iterable<DartSource> _nearFirst(DartSource? near, String name) sync* {
    if (near != null) {
      yield near;
      String library = near.libraryPath;
      for (DartSource source in sources) {
        if (source.libraryPath == library) yield source;
      }
      if (name.startsWith('_')) return;
      Set<String> imports = source(library)?.imports ?? near.imports;
      for (DartSource source in sources) {
        if (imports.contains(source.path)) yield source;
      }
    }
    yield* sources;
  }

  /// True when a route of the code names a method of a controller, so
  /// dox_builder writes `openapi.g.dart` for the app.
  bool get routesController {
    _ControllerVisitor visitor = _ControllerVisitor(this);
    for (DartSource source in sources) {
      source.unit.accept(visitor);
    }
    return visitor.found;
  }

  /// The file that has [node].
  DartSource? sourceOf(AstNode node) {
    for (DartSource source in sources) {
      if (identical(source.unit, node.root)) return source;
    }
    return null;
  }

  /// The line of the controller method of [route], when it is in the file
  /// of the route.
  int? lineOf(AuditRoute route) {
    MethodDeclaration? method = handlerOf(route);
    DartSource? file = method == null ? null : sourceOf(method);
    return file == null || file.path != route.file
        ? null
        : file.lineAt(method!.name.offset);
  }

  /// The routes that can answer a write, but `dox describe` does not show
  /// if they do: `Route.mount`, and `Route.fallback` with `when`.
  List<AuditRoute> get unknownWrites {
    _FallbackVisitor fallbacks = _FallbackVisitor();
    for (DartSource source in sources) {
      source.unit.accept(fallbacks);
    }
    return <AuditRoute>[
      for (AuditRoute route in routes)
        if (route.method == 'MOUNT' ||
            route.method == 'FALLBACK' && fallbacks.hasWhen)
          route,
    ];
  }

  /// The write routes with a named handler whose code is not known. The
  /// rules can not read the code of these.
  List<AuditRoute> get unknownHandlers {
    return <AuditRoute>[
      for (AuditRoute route in routes)
        if (route.isWrite &&
            route.handler != 'Closure' &&
            handlerOf(route) == null)
          route,
    ];
  }
}

/// Looks for `Route.fallback(..., when: ...)`.
class _FallbackVisitor extends RecursiveAstVisitor<void> {
  bool hasWhen = false;

  @override
  void visitMethodInvocation(MethodInvocation node) {
    Expression? target = node.target;
    if (target is SimpleIdentifier &&
        target.name == 'Route' &&
        node.methodName.name == 'fallback') {
      for (Argument argument in node.argumentList.arguments) {
        if (argument is NamedArgument && argument.name.lexeme == 'when') {
          hasWhen = true;
        }
      }
    }
    super.visitMethodInvocation(node);
  }
}

/// Looks for the routes that dox_builder reads: `(PostController c) =>
/// c.store`, `controller.store` and `Route.resource('posts', PostController)`.
class _ControllerVisitor extends RecursiveAstVisitor<void> {
  _ControllerVisitor(this.app);

  final AuditApp app;
  bool found = false;

  /// the methods of `Route` that dox_builder reads
  static const Set<String> _verbs = <String>{
    'get',
    'post',
    'put',
    'patch',
    'delete',
    'options',
  };

  @override
  void visitAnnotation(Annotation node) {
    if (node.name.name == 'DoxController') found = true;
    super.visitAnnotation(node);
  }

  @override
  void visitMethodInvocation(MethodInvocation node) {
    super.visitMethodInvocation(node);
    Expression? target = node.target;
    String? type = switch (target) {
      SimpleIdentifier() => target.name,
      PrefixedIdentifier() => target.identifier.name,
      _ => null,
    };
    List<Expression> arguments = node.argumentList.arguments
        .whereType<Expression>()
        .toList();
    if (type != 'Route' || arguments.length < 2) return;
    Expression handler = arguments[1].unParenthesized;
    if (node.methodName.name == 'resource') {
      String name = handler.toSource().split('(').first.split('.').last;
      if (_hasMethod(name, null)) found = true;
      return;
    }
    if (!_verbs.contains(node.methodName.name)) return;
    if (handler is ListLiteral) {
      CollectionElement? last = handler.elements.lastOrNull;
      if (last is! Expression) return;
      handler = last.unParenthesized;
    }
    if (handler is FunctionExpression) {
      FunctionBody body = handler.body;
      if (body is! ExpressionFunctionBody) return;
      handler = body.expression.unParenthesized;
    }
    String? method = switch (handler) {
      // `Hook.handle` is static, and `hooks.handle` can be a function
      PrefixedIdentifier(:SimpleIdentifier prefix)
          when RegExp(r'^_*[A-Z]').hasMatch(prefix.name) ||
              _isImportPrefix(prefix) =>
        null,
      PrefixedIdentifier() => handler.identifier.name,
      PropertyAccess() => handler.propertyName.name,
      _ => null,
    };
    if (method != null && _hasMethod(null, method)) found = true;
  }

  static bool _isImportPrefix(SimpleIdentifier name) {
    for (ImportDirective directive
        in (name.root as CompilationUnit).directives
            .whereType<ImportDirective>()) {
      if (directive.prefix?.name == name.name) return true;
    }
    return false;
  }

  /// True when the class [type], or any class for null, has the method
  /// [name], or any method for null.
  bool _hasMethod(String? type, String? name) {
    for (DartSource source in app.sources) {
      for (ClassDeclaration item in source.classes) {
        if (type != null && item.namePart.typeName.lexeme != type) continue;
        for (ClassMember member in item.body.members) {
          if (member is MethodDeclaration &&
              !member.isStatic &&
              !member.isGetter &&
              (name == null || member.name.lexeme == name)) {
            return true;
          }
        }
      }
    }
    return false;
  }
}

/// One route of the app.
class AuditRoute {
  const AuditRoute({
    required this.method,
    required this.path,
    required this.handler,
    this.middleware = const <String>[],
    this.file,
  });

  factory AuditRoute.fromJson(Map<String, dynamic> json) {
    return AuditRoute(
      method: json['method'] as String,
      path: json['path'] as String,
      handler: json['handler'] as String,
      middleware: (json['middleware'] as List<dynamic>).cast<String>(),
      file: json['file'] as String?,
    );
  }

  final String method;
  final String path;

  /// `PostController.store`, or `Closure`
  final String handler;

  /// the class names, with the ones of the groups and the global ones
  final List<String> middleware;

  /// the file of the controller
  final String? file;

  /// `POST /api/posts`
  String get label => '$method $path';

  bool get isWrite {
    return const <String>['POST', 'PUT', 'PATCH', 'DELETE'].contains(method);
  }
}

/// One `@DoxModel` of the app.
class AuditModel {
  const AuditModel({
    required this.name,
    required this.file,
    required this.fields,
    this.hidden = const <String>[],
    this.visible = const <String>[],
  });

  factory AuditModel.fromJson(Map<String, dynamic> json) {
    return AuditModel(
      name: json['name'] as String,
      file: json['file'] as String,
      fields: <AuditField>[
        for (Object? field in json['fields'] as List<dynamic>)
          AuditField.fromJson(field as Map<String, dynamic>),
      ],
      hidden: (json['hidden'] as List<dynamic>?)?.cast<String>(),
      visible: (json['visible'] as List<dynamic>?)?.cast<String>(),
    );
  }

  final String name;
  final String file;
  final List<AuditField> fields;

  /// The JSON keys that the model leaves out. Null when the code
  /// calculates them.
  final List<String>? hidden;

  /// the only JSON keys, or empty for all. Null like [hidden].
  final List<String>? visible;
}

/// One column of a model.
class AuditField {
  const AuditField({
    required this.name,
    required this.column,
    required this.type,
  });

  factory AuditField.fromJson(Map<String, dynamic> json) {
    return AuditField(
      name: json['name'] as String,
      column: json['column'] as String,
      type: json['type'] as String,
    );
  }

  final String name;

  /// the column, which is also the key in the JSON
  final String column;

  /// with no `?`
  final String type;
}
