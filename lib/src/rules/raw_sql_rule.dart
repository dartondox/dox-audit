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
    Set<String> constants = _constants(app);
    for (DartSource source in app.sources) {
      _SqlVisitor visitor = _SqlVisitor(constants);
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

  Set<String> _constants(AuditApp app) {
    return <String>{
      for (DartSource source in app.sources)
        for (ClassDeclaration type in source.classes)
          for (ClassMember member in type.body.members)
            if (member is FieldDeclaration && member.fields.isConst)
              for (VariableDeclaration field in member.fields.variables)
                '${type.namePart.typeName.lexeme}.${field.name.lexeme}',
    };
  }
}

class _SqlVisitor extends RecursiveAstVisitor<void> {
  _SqlVisitor(this.constants);

  final Set<String> constants;
  final List<MethodInvocation> found = <MethodInvocation>[];

  /// these methods of dox_orm always get SQL
  static const Set<String> _raw = <String>{
    'rawQuery',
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
  static const Set<String> _maybe = <String>{
    'query',
    'queryRows',
    'execute',
    'stream',
    'streamRows',
  };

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
    _SqlText text = _SqlText(node, constants)..add(first);
    if (!text.hasValue || maybe && !_sql.hasMatch('${text.start}')) return;
    found.add(node);
  }
}

/// Reads the text that a call gets. It follows a variable to its values,
/// but not a parameter or a call.
class _SqlText {
  _SqlText(this.call, this.constants);

  final MethodInvocation call;

  /// `Class.name` of each `static const` of the app
  final Set<String> constants;

  /// the text that the code shows
  final StringBuffer start = StringBuffer();

  /// true when a value that is not a constant is in the text
  bool hasValue = false;

  final Set<String> _seen = <String>{};

  /// The members of a request that give the input of the client.
  static final RegExp _input = RegExp(
    r'\.(input|all|only|header|cookie)\(|\.(body|query|param)\[',
  );

  /// Reads [value]. With [isPart], it is a part of a longer text. A value
  /// that is the whole text can be SQL from another place, so it counts
  /// only when it comes from the request.
  void add(Expression value, {bool isPart = false}) {
    switch (value) {
      case ParenthesizedExpression():
        add(value.expression, isPart: isPart);
      case AsExpression():
        add(value.expression, isPart: isPart);
      case PostfixExpression():
        add(value.operand, isPart: isPart);
      case SimpleStringLiteral():
        start.write(value.value);
      case AdjacentStrings():
        value.strings.forEach(add);
      case StringInterpolation():
        _addInterpolation(value);
      case BinaryExpression() when value.operator.type == TokenType.PLUS:
        add(value.leftOperand, isPart: true);
        add(value.rightOperand, isPart: true);
      case BinaryExpression()
          when value.operator.type == TokenType.QUESTION_QUESTION:
        add(value.leftOperand, isPart: isPart);
        add(value.rightOperand, isPart: isPart);
      case ConditionalExpression():
        add(value.thenExpression, isPart: isPart);
        add(value.elseExpression, isPart: isPart);
      case SwitchExpression():
        for (SwitchExpressionCase item in value.cases) {
          add(item.expression, isPart: isPart);
        }
      case SimpleIdentifier():
        _addVariable(value.name, isPart);
      case PrefixedIdentifier() when constants.contains(value.name):
      case Literal():
        break;
      default:
        if (isPart || _input.hasMatch(value.toSource())) _addValue();
    }
  }

  void _addValue() {
    hasValue = true;
    start.write('?');
  }

  void _addInterpolation(StringInterpolation value) {
    for (InterpolationElement element in value.elements) {
      if (element is InterpolationString) {
        start.write(element.value);
      } else if (element is InterpolationExpression) {
        add(element.expression, isPart: true);
      }
    }
  }

  void _addVariable(String name, bool isPart) {
    if (!_seen.add(name)) return;
    // the outermost function also has the variables that a closure uses
    AstNode? function;
    for (AstNode? node = call; node != null; node = node.parent) {
      if (node is FunctionBody) function = node.parent;
    }
    _ValueVisitor values = _ValueVisitor(name);
    function?.accept(values);
    if (values.isEmpty) {
      // not a name of the function: a field or a variable of the file
      _FixedVisitor fixed = _FixedVisitor(name);
      call.root.accept(fixed);
      values.values.addAll(fixed.values);
    }
    if (values.isUnknown || values.isEmpty) {
      if (isPart) _addValue();
      return;
    }
    for (Expression value in values.values) {
      add(value, isPart: isPart);
    }
    for (Expression value in values.added) {
      add(value, isPart: true);
    }
  }
}

/// the values that a function gives to a local variable
class _ValueVisitor extends RecursiveAstVisitor<void> {
  _ValueVisitor(this.name);

  final String name;
  final List<Expression> values = <Expression>[];

  /// from `sql += value`
  final List<Expression> added = <Expression>[];

  /// true for a parameter or the variable of a loop
  bool isUnknown = false;

  bool get isEmpty => values.isEmpty && added.isEmpty && !isUnknown;

  @override
  void visitRegularFormalParameter(RegularFormalParameter node) {
    if (node.name?.lexeme == name) isUnknown = true;
    super.visitRegularFormalParameter(node);
  }

  @override
  void visitDeclaredIdentifier(DeclaredIdentifier node) {
    if (node.name.lexeme == name) isUnknown = true;
    super.visitDeclaredIdentifier(node);
  }

  @override
  void visitDeclaredVariablePattern(DeclaredVariablePattern node) {
    if (node.name.lexeme == name) isUnknown = true;
    super.visitDeclaredVariablePattern(node);
  }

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

/// The value of a `const` or `final` of the file or of a class.
class _FixedVisitor extends RecursiveAstVisitor<void> {
  _FixedVisitor(this.name);

  final String name;
  final List<Expression> values = <Expression>[];

  @override
  void visitVariableDeclarationList(VariableDeclarationList node) {
    // a local variable of another function has nothing to do with it
    if ((node.isConst || node.isFinal) &&
        node.parent is! VariableDeclarationStatement) {
      for (VariableDeclaration variable in node.variables) {
        Expression? value = variable.initializer;
        if (variable.name.lexeme == name && value != null) values.add(value);
      }
    }
    super.visitVariableDeclarationList(node);
  }
}
