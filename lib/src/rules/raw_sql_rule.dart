import 'package:analyzer/dart/ast/ast.dart';
import 'package:analyzer/dart/ast/token.dart';
import 'package:analyzer/dart/ast/visitor.dart';

import '../audit_app.dart';
import '../audit_finding.dart';
import '../audit_rule.dart';
import '../dart_source.dart';

/// `raw-sql`: SQL with a value in the text (`'... $id'` or `'...' + id`)
/// in place of a binding (`@id`).
class RawSqlRule extends AuditRule {
  const RawSqlRule();

  @override
  String get id => 'raw-sql';

  @override
  Iterable<AuditFinding> check(AuditApp app) sync* {
    for (DartSource source in app.sources) {
      _SqlVisitor visitor = _SqlVisitor();
      source.unit.accept(visitor);
      for (MethodInvocation call in visitor.found) {
        yield AuditFinding(
          rule: id,
          message:
              '${call.methodName.name}() gets SQL with a value in its text.',
          fix:
              'Write @name in the SQL and give the value in the map. For a '
              'column or table name, use only names from a fixed list.',
          file: source.path,
          line: source.lineAt(call.methodName.offset),
        );
      }
    }
  }
}

class _SqlVisitor extends RecursiveAstVisitor<void> {
  final List<MethodInvocation> found = <MethodInvocation>[];

  /// these methods of dox_orm always get SQL
  static const Set<String> _raw = <String>{
    'whereRaw',
    'orWhereRaw',
    'havingRaw',
    'orHavingRaw',
    'selectRaw',
    'orderByRaw',
    'groupByRaw',
    'joinRaw',
    'leftJoinRaw',
    'rightJoinRaw',
  };

  /// other classes can have these too, so the text must look like SQL
  static const Set<String> _maybe = <String>{'query', 'execute'};

  static final RegExp _sql = RegExp(
    r'^\s*(select|insert|update|delete|with|alter|create|drop|truncate|call)\s',
    caseSensitive: false,
  );

  @override
  void visitMethodInvocation(MethodInvocation node) {
    super.visitMethodInvocation(node);
    String name = node.methodName.name;
    bool maybe = _maybe.contains(name);
    if (!maybe && !_raw.contains(name)) return;
    Argument? first = node.argumentList.arguments.firstOrNull;
    if (first is! Expression) return;
    _SqlText text = _SqlText(node)..add(first);
    if (!text.hasValue || maybe && !_sql.hasMatch('${text.start}')) return;
    found.add(node);
  }
}

/// Reads the text that a call gets. It follows a local variable to its
/// values, but not a parameter or a call.
class _SqlText {
  _SqlText(this.call);

  final MethodInvocation call;

  /// the text that the code shows
  final StringBuffer start = StringBuffer();

  /// true when a value that is not a constant is in the text
  bool hasValue = false;

  final Set<String> _seen = <String>{};

  void add(Expression value) {
    if (value is ParenthesizedExpression) {
      add(value.expression);
    } else if (value is SimpleStringLiteral) {
      start.write(value.value);
    } else if (value is AdjacentStrings) {
      value.strings.forEach(add);
    } else if (value is StringInterpolation) {
      _addInterpolation(value);
    } else if (value is BinaryExpression &&
        value.operator.type == TokenType.PLUS) {
      _addPart(value.leftOperand);
      _addPart(value.rightOperand);
    } else if (value is ConditionalExpression) {
      add(value.thenExpression);
      add(value.elseExpression);
    } else if (value is SimpleIdentifier) {
      _addVariable(value.name);
    }
  }

  void _addInterpolation(StringInterpolation value) {
    for (InterpolationElement element in value.elements) {
      if (element is InterpolationString) {
        start.write(element.value);
      } else if (element is InterpolationExpression) {
        _addPart(element.expression);
      }
    }
  }

  /// one part of a longer text
  void _addPart(Expression part) {
    if (part is StringLiteral ||
        part is ParenthesizedExpression ||
        part is BinaryExpression ||
        part is ConditionalExpression) {
      add(part);
    } else if (part is! IntegerLiteral &&
        !(part is SimpleIdentifier && _isConst(part.name))) {
      hasValue = true;
      start.write('?');
    }
  }

  void _addVariable(String name) {
    if (!_seen.add(name)) return;
    FunctionBody? body = call.thisOrAncestorOfType<FunctionBody>();
    // the outermost function also has the variables that a closure uses
    while (body != null) {
      FunctionBody? outer = body.parent?.thisOrAncestorOfType<FunctionBody>();
      if (outer == null) break;
      body = outer;
    }
    if (body == null) return;
    _ValueVisitor values = _ValueVisitor(name);
    body.accept(values);
    values.values.forEach(add);
    values.added.forEach(_addPart);
  }

  /// true for a `const` of this file with the name [name]
  bool _isConst(String name) {
    _ConstVisitor visitor = _ConstVisitor(name);
    call.root.accept(visitor);
    return visitor.found;
  }
}

/// the values that a function gives to a local variable
class _ValueVisitor extends RecursiveAstVisitor<void> {
  _ValueVisitor(this.name);

  final String name;
  final List<Expression> values = <Expression>[];

  /// from `sql += value`
  final List<Expression> added = <Expression>[];

  @override
  void visitVariableDeclaration(VariableDeclaration node) {
    Expression? value = node.initializer;
    if (node.name.lexeme == name && value != null) values.add(value);
    super.visitVariableDeclaration(node);
  }

  @override
  void visitAssignmentExpression(AssignmentExpression node) {
    Expression target = node.leftHandSide;
    if (target is SimpleIdentifier && target.name == name) {
      bool adds = node.operator.type == TokenType.PLUS_EQ;
      (adds ? added : values).add(node.rightHandSide);
    }
    super.visitAssignmentExpression(node);
  }
}

class _ConstVisitor extends RecursiveAstVisitor<void> {
  _ConstVisitor(this.name);

  final String name;
  bool found = false;

  @override
  void visitVariableDeclarationList(VariableDeclarationList node) {
    if (node.isConst) {
      for (VariableDeclaration variable in node.variables) {
        if (variable.name.lexeme == name) found = true;
      }
    }
    super.visitVariableDeclarationList(node);
  }
}
