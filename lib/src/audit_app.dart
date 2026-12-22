import 'dart:io';

import 'package:analyzer/dart/ast/ast.dart';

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

  /// The code of the controller method of [route]. Null for a closure, or
  /// when the class name is in two files.
  MethodDeclaration? handlerOf(AuditRoute route) {
    List<String> names = route.handler.split('.');
    if (names.length != 2) return null;
    return source(route.file)?.method(names.first, names.last);
  }

  /// The line of the controller method of [route].
  int? lineOf(AuditRoute route) {
    MethodDeclaration? method = handlerOf(route);
    return method == null
        ? null
        : source(route.file)!.lineAt(method.name.offset);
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
