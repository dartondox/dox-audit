import 'dart:io';

import 'package:analyzer/dart/analysis/results.dart';
import 'package:analyzer/dart/analysis/utilities.dart';
import 'package:analyzer/dart/ast/ast.dart';
import 'package:analyzer/dart/ast/visitor.dart';

/// One Dart file of the app, as text and as a syntax tree. The tree has
/// no types, because that would need a full (slow) analysis of the app.
class DartSource {
  DartSource(this.path, this.text);

  /// from the app folder, with `/`
  final String path;
  final String text;

  late final ParseStringResult _parsed = parseString(
    content: text,
    path: path,
    throwIfDiagnostics: false,
  );

  CompilationUnit get unit => _parsed.unit;

  /// The file of the library: another file when this one is a part of it.
  late final String libraryPath = _libraryPath();

  String _libraryPath() {
    for (PartOfDirective directive
        in unit.directives.whereType<PartOfDirective>()) {
      return _pathOf(directive.uri) ?? path;
    }
    return path;
  }

  /// the files that this one imports, as paths in the app
  late final Set<String> imports = <String>{
    for (ImportDirective directive
        in unit.directives.whereType<ImportDirective>())
      ?_pathOf(directive.uri),
  };

  /// `package:app/a.dart` gives `lib/a.dart`. The path of another package is
  /// not in the app, so it does no harm.
  String? _pathOf(StringLiteral? uri) {
    Uri? found = Uri.tryParse(uri?.stringValue ?? '');
    if (found == null || found.path.isEmpty) return null;
    return switch (found.scheme) {
      'package' => 'lib/${found.pathSegments.skip(1).join('/')}',
      '' => Uri.parse(path).resolveUri(found).path,
      _ => null,
    };
  }

  /// The files of `lib/` in [root], without the generated ones.
  static List<DartSource> readAll(Directory root) {
    Directory lib = Directory('${root.path}/lib');
    if (!lib.existsSync()) return const <DartSource>[];
    List<DartSource> sources = <DartSource>[
      for (FileSystemEntity entity in lib.listSync(recursive: true))
        if (entity is File &&
            entity.path.endsWith('.dart') &&
            !entity.path.endsWith('.g.dart'))
          DartSource(
            entity.path.substring(root.path.length + 1).replaceAll(r'\', '/'),
            entity.readAsStringSync(),
          ),
    ];
    sources.sort(_byPath);
    return sources;
  }

  static int _byPath(DartSource a, DartSource b) => a.path.compareTo(b.path);

  Iterable<ClassDeclaration> get classes {
    return unit.declarations.whereType<ClassDeclaration>();
  }

  ClassDeclaration? classNamed(String name) {
    for (ClassDeclaration type in classes) {
      if (type.namePart.typeName.lexeme == name) return type;
    }
    return null;
  }

  MixinDeclaration? mixinNamed(String name) {
    for (MixinDeclaration type
        in unit.declarations.whereType<MixinDeclaration>()) {
      if (type.name.lexeme == name) return type;
    }
    return null;
  }

  /// The members of a class, mixin or enum. Null for another node.
  static List<ClassMember>? membersOf(AstNode? node) {
    return switch (node) {
      ClassDeclaration() => node.body.members,
      MixinDeclaration() => node.body.members,
      EnumDeclaration() => node.body.members,
      _ => null,
    };
  }

  /// The values that a function with this [body] returns.
  static List<Expression> returnsOf(FunctionBody body) {
    if (body is ExpressionFunctionBody) return <Expression>[body.expression];
    _ReturnVisitor returns = _ReturnVisitor();
    body.accept(returns);
    return returns.values;
  }

  static MethodDeclaration? methodIn(
    Iterable<ClassMember> members,
    String name,
  ) {
    for (ClassMember member in members) {
      if (member is MethodDeclaration && member.name.lexeme == name) {
        return member;
      }
    }
    return null;
  }

  /// The line of the field [name] of [className], else of the class.
  int? lineOfField(String className, String name) {
    ClassDeclaration? type = classNamed(className);
    if (type == null) return null;
    for (ClassMember member in type.body.members) {
      if (member is! FieldDeclaration) continue;
      for (VariableDeclaration field in member.fields.variables) {
        if (field.name.lexeme == name) return lineAt(field.name.offset);
      }
    }
    return lineAt(type.namePart.typeName.offset);
  }

  /// The line of a character, from 1.
  int lineAt(int offset) => _parsed.lineInfo.getLocation(offset).lineNumber;

  /// True when [line] has the comment `// dox-audit: ignore <rule>`, or
  /// the line above it is only that comment.
  bool ignores(String rule, int line) {
    RegExp comment = RegExp(
      '//\\s*dox-audit:\\s*ignore\\s+${RegExp.escape(rule)}(?![\\w-])',
    );
    List<String> lines = text.split('\n');
    return comment.hasMatch(lines[line - 1]) ||
        (line > 1 &&
            lines[line - 2].trimLeft().startsWith('//') &&
            comment.hasMatch(lines[line - 2]));
  }
}

class _ReturnVisitor extends RecursiveAstVisitor<void> {
  final List<Expression> values = <Expression>[];

  @override
  void visitReturnStatement(ReturnStatement node) {
    Expression? value = node.expression;
    if (value != null) values.add(value);
    super.visitReturnStatement(node);
  }

  /// a closure in the function has its own values
  @override
  void visitFunctionExpression(FunctionExpression node) {}
}
