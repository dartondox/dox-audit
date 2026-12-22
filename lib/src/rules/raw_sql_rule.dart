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
    Map<String, List<VariableDeclaration>> constants = _constants(app);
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

  /// The fixed values of the app: `Class.name`, and `name` for a value that
  /// is not in a class.
  Map<String, List<VariableDeclaration>> _constants(AuditApp app) {
    Map<String, List<VariableDeclaration>> all =
        <String, List<VariableDeclaration>>{};
    for (DartSource source in app.sources) {
      for (CompilationUnitMember item in source.unit.declarations) {
        if (item is TopLevelVariableDeclaration) {
          _addFixed(all, '', item.variables);
          continue;
        }
        String? type = switch (item) {
          ClassDeclaration() => item.namePart.typeName.lexeme,
          MixinDeclaration() => item.name.lexeme,
          EnumDeclaration() => item.namePart.typeName.lexeme,
          _ => null,
        };
        if (item is EnumDeclaration) {
          all['$type.values'] = const <VariableDeclaration>[];
        }
        for (ClassMember member
            in DartSource.membersOf(item) ?? const <ClassMember>[]) {
          if (member is FieldDeclaration) {
            _addFixed(all, '$type.', member.fields);
          }
        }
      }
    }
    return all;
  }

  void _addFixed(
    Map<String, List<VariableDeclaration>> all,
    String prefix,
    VariableDeclarationList list,
  ) {
    if (!list.isConst && !list.isFinal) return;
    for (VariableDeclaration variable in list.variables) {
      if (variable.initializer == null) continue;
      (all['$prefix${variable.name.lexeme}'] ??= <VariableDeclaration>[]).add(
        variable,
      );
    }
  }
}

class _SqlVisitor extends RecursiveAstVisitor<void> {
  _SqlVisitor(this.constants);

  final Map<String, List<VariableDeclaration>> constants;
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
    // a comment or `(` can be before the first word
    r'^(?:\s|\(|--[^\n]*\n|/\*.*?\*/)*(?:select|insert|update|delete|with|alter|'
    r'create|drop|truncate|call|set|explain|replace|merge|grant|revoke|'
    r'refresh|notify)\s',
    caseSensitive: false,
    dotAll: true,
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

  /// see [RawSqlRule._constants]
  final Map<String, List<VariableDeclaration>> constants;

  /// the text that the code shows
  final StringBuffer start = StringBuffer();

  /// true when a value that is not a constant is in the text
  bool hasValue = false;

  /// what was read, so that a loop in the code ends
  final Set<Object> _seen = <Object>{};

  /// parameter of the function in `names.map((n) => ...)` => the list
  final Map<FormalParameter, Expression> _lists =
      <FormalParameter, Expression>{};

  /// the index in `List.generate`
  final Set<FormalParameter> _numbers = <FormalParameter>{};

  /// true while a list is read that `join` makes into one text
  bool _isJoined = false;

  /// true for `req.input('a')`, `req.body['a']` and what comes from them
  static bool _isInput(Expression? value) {
    return switch (value) {
      ParenthesizedExpression() => _isInput(value.expression),
      AsExpression() => _isInput(value.expression),
      AwaitExpression() => _isInput(value.expression),
      PostfixExpression() => _isInput(value.operand),
      IndexExpression() => _isInput(value.realTarget),
      MethodInvocation(:Expression target) =>
        const <String>{
              'input',
              'all',
              'only',
              'header',
              'cookie',
            }.contains(value.methodName.name) ||
            _isInput(target),
      PrefixedIdentifier() => _inputs.contains(value.identifier.name),
      PropertyAccess() =>
        _inputs.contains(value.propertyName.name) || _isInput(value.target),
      _ => false,
    };
  }

  static const Set<String> _inputs = <String>{
    'body',
    'query',
    'param',
    'pathParams',
  };

  /// the methods of a text or a list that keep the text
  static const Set<String> _keeps = <String>{
    'toString',
    'trim',
    'trimLeft',
    'trimRight',
    'toLowerCase',
    'toUpperCase',
    'replaceAll',
    'replaceFirst',
    'join',
    'toList',
    'toSet',
    'split',
    'substring',
    'where',
    'whereType',
    'nonNulls',
    'reversed',
    'take',
    'skip',
    'first',
    'last',
    'single',
    'firstWhere',
    'elementAt',
    'values',
  };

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
        _addVariable(value, value.name, isPart);
      case PrefixedIdentifier() || PropertyAccess()
          when _addConstant(value, isPart):
        break;
      case PropertyAccess(target: ThisExpression()):
        _addVariable(value, value.propertyName.name, isPart);
      case ListLiteral():
        for (CollectionElement item in value.elements) {
          _addElement(item, isPart);
        }
      case SetOrMapLiteral():
        for (CollectionElement item in value.elements) {
          _addElement(item, isPart);
        }
      case Literal():
        break;
      case CascadeExpression():
        add(value.target, isPart: isPart);
        for (Expression section in value.cascadeSections) {
          _writes(section).forEach(_addPart);
          for (Expression item in _itemsOf(section)) {
            _addItem(item, isPart);
          }
        }
      case MethodInvocation() when value.methodName.name == 'StringBuffer':
        value.argumentList.arguments.whereType<Expression>().forEach(_addPart);
      case MethodInvocation(:Expression target)
          when _keeps.contains(value.methodName.name):
        bool before = _isJoined;
        if (value.methodName.name == 'join') _isJoined = true;
        add(target, isPart: isPart);
        _isJoined = before;
        for (Argument argument in value.argumentList.arguments) {
          // `firstWhere(..., orElse: () => value)`
          if (argument is! NamedArgument) continue;
          Expression other = argument.argumentExpression;
          if (other is! FunctionExpression) continue;
          for (Expression item in DartSource.returnsOf(other.body)) {
            _addItem(item, isPart);
          }
        }
        if (value.methodName.name.startsWith('replace')) {
          value.argumentList.arguments
              .skip(1)
              .whereType<Expression>()
              .forEach(_addPart);
        }
      case MethodInvocation(target: SimpleIdentifier(:String name))
          when const <String>{'int', 'double', 'num'}.contains(name):
        // a number can not change the SQL
        break;
      case MethodInvocation() when _addBuilt(value, isPart):
        break;
      case IndexExpression(:Expression target) when !_isInput(target):
        // a value of a fixed map is fixed
        add(target, isPart: isPart);
      case PrefixedIdentifier()
          when !_isInput(value) &&
              (!isPart || _keeps.contains(value.identifier.name)):
        add(value.prefix, isPart: isPart);
      case PropertyAccess(:Expression target)
          when !_isInput(value) &&
              (!isPart || _keeps.contains(value.propertyName.name)):
        add(target, isPart: isPart);
      case MethodInvocation(:Expression target)
          when !isPart && !_isInput(value):
        // the full text can come from the text before the call
        add(target);
      default:
        if (isPart || _isInput(value)) _addValue();
    }
  }

  void _addPart(Expression value) => add(value, isPart: true);

  /// Reads an item of a list. It is a part of the text only after `join`.
  void _addItem(Expression value, bool isPart) {
    bool before = _isJoined;
    _isJoined = false;
    add(value, isPart: isPart || before);
    _isJoined = before;
  }

  void _addElement(CollectionElement item, bool isPart) {
    switch (item) {
      case Expression():
        _addItem(item, isPart);
      case MapLiteralEntry():
        _addItem(item.value, isPart);
      case IfElement():
        _addElement(item.thenElement, isPart);
        CollectionElement? other = item.elseElement;
        if (other != null) _addElement(other, isPart);
      case ForElement():
        _addElement(item.body, isPart);
      case SpreadElement():
        // `_isJoined` stays on for the items of the other list, and a
        // list that is not known counts as a part
        add(item.expression, isPart: isPart || _isJoined);
      default:
        _addValue();
    }
  }

  /// Reads the function of `names.map((n) => ...)`, `reduce`, `fold` and
  /// `List.generate`, and
  /// the text of `List.filled`. Gives false for another call.
  bool _addBuilt(MethodInvocation call, bool isPart) {
    String name = call.methodName.name;
    Expression? target = call.target;
    bool isList = target is SimpleIdentifier && target.name == 'List';
    if (!isList &&
        !const <String>{'map', 'expand', 'reduce', 'fold'}.contains(name)) {
      return false;
    }
    // These make one text from the list. The function can also build the text
    // in a buffer or call a helper, so each result counts as a part.
    bool isText = name == 'reduce' || name == 'fold';
    Argument? last = call.argumentList.arguments.lastOrNull;
    if (last is! FunctionExpression) {
      if (last is Expression) _addItem(last, isPart || isText);
      return true;
    }
    if (name == 'fold') {
      Argument start = call.argumentList.arguments.first;
      if (start is Expression) _addPart(start);
    }
    for (FormalParameter parameter
        in last.parameters?.parameters ?? const <FormalParameter>[]) {
      if (isList) {
        // the index is a number
        _numbers.add(parameter);
      } else if (target != null) {
        _lists[parameter] = target;
      }
    }
    for (Expression value in DartSource.returnsOf(last.body)) {
      _addItem(value, isPart || isText);
    }
    return true;
  }

  /// What `buffer.write(x)` puts in the text.
  static Iterable<Expression> _writes(Expression call) {
    return _argumentOf(call, const <String>{'write', 'writeln', 'writeAll'});
  }

  /// What `list.add(x)` puts in the list.
  static Iterable<Expression> _itemsOf(Expression call) {
    return _argumentOf(call, const <String>{
      'add',
      'addAll',
      'insert',
      'insertAll',
    });
  }

  static Iterable<Expression> _argumentOf(Expression call, Set<String> names) {
    if (call is! MethodInvocation || !names.contains(call.methodName.name)) {
      return const <Expression>[];
    }
    // the first argument of `insert` is the index
    int skip = call.methodName.name.startsWith('insert') ? 1 : 0;
    return call.argumentList.arguments
        .skip(skip)
        .take(1)
        .whereType<Expression>();
  }

  /// Reads `Class.name`, `prefix.name`, `prefix.Class.name` or
  /// `Enum.value.name`. Gives false when it is not a fixed value.
  bool _addConstant(Expression value, bool isPart) {
    List<String> names = value.toSource().split('.');
    if (names.length == 3 &&
        names.last == 'name' &&
        constants.containsKey('${names.first}.values')) {
      return true;
    }
    if (names.length > 1 && _isImportPrefix(value, names.first)) {
      names.removeAt(0);
    }
    return names.length < 3 && _addFixed(constants[names.join('.')], isPart);
  }

  bool _isImportPrefix(AstNode at, String name) {
    for (Directive directive in (at.root as CompilationUnit).directives) {
      if (directive is ImportDirective && directive.prefix?.name == name) {
        return true;
      }
    }
    return false;
  }

  bool _addFixed(List<VariableDeclaration>? fixed, bool isPart) {
    for (VariableDeclaration variable
        in fixed ?? const <VariableDeclaration>[]) {
      bool before = hasValue;
      // it has its own names
      if (!_seen.add((variable, isPart, _isJoined))) continue;
      add(variable.initializer!, isPart: isPart);
      if (variable.isConst) hasValue = before;
    }
    return fixed != null;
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

  /// Reads a final field with a value, or a getter with a fixed text, of the
  /// class that has [at] in it, or of its parents. Gives null when there is no such
  /// member, and false when its value is not known.
  bool? _addMember(AstNode at, String name, bool isPart) {
    AstNode? type = at;
    while (type != null && DartSource.membersOf(type) == null) {
      type = type.parent;
    }
    for (ClassMember member
        in DartSource.membersOf(type) ?? const <ClassMember>[]) {
      if (member is FieldDeclaration) {
        for (VariableDeclaration field in member.fields.variables) {
          if (field.name.lexeme != name) continue;
          if ((member.fields.isFinal || member.fields.isConst) &&
              field.initializer != null) {
            return _addFixed(<VariableDeclaration>[field], isPart);
          }
          // a constructor or a method gives the value
          return false;
        }
      }
      if (member is MethodDeclaration &&
          member.isGetter &&
          member.name.lexeme == name) {
        FunctionBody body = member.body;
        if (body is! ExpressionFunctionBody) return false;
        add(body.expression, isPart: isPart);
        return true;
      }
    }
    if (type is! ClassDeclaration) return null;
    // ponytail: only the direct parents, a fixed text higher up is a finding
    for (NamedType parent in <NamedType>[
      ?type.extendsClause?.superclass,
      ...?type.withClause?.mixinTypes,
    ]) {
      if (_addFixed(constants['${parent.name.lexeme}.$name'], isPart)) {
        return true;
      }
    }
    return null;
  }

  /// The parameter [name] of a function that has [at] in it.
  static FormalParameter? _parameterOf(AstNode at, String name) {
    for (AstNode? node = at; node != null; node = node.parent) {
      if (node is! FunctionExpression) continue;
      for (FormalParameter parameter
          in node.parameters?.parameters ?? const <FormalParameter>[]) {
        if (parameter.name?.lexeme == name) return parameter;
      }
    }
    return null;
  }

  /// The list of `names.forEach((name) => ...)`. A map has two parameters.
  static Expression? _forEachList(FormalParameter? parameter) {
    AstNode? list = parameter?.parent;
    AstNode? call = list?.parent?.parent?.parent;
    return list is FormalParameterList &&
            list.parameters.length == 1 &&
            call is MethodInvocation &&
            call.methodName.name == 'forEach'
        ? call.realTarget
        : null;
  }

  /// Reads the variable [name] at the place [at], or the field for
  /// `this.name`.
  void _addVariable(Expression at, String name, bool isPart) {
    bool isField = at is PropertyAccess;
    FormalParameter? parameter = isField ? null : _parameterOf(at, name);
    if (_numbers.contains(parameter)) return;
    // the outermost function also has the variables that a closure uses
    AstNode? function;
    for (AstNode? node = at; node != null; node = node.parent) {
      if (node is FunctionBody) function = node.parent;
    }
    // the same variable can be the whole text and a part of it
    Object place = parameter ?? function ?? at.root;
    if (!_seen.add((name, place, isField, isPart, _isJoined))) return;
    Expression? list = _lists[parameter] ?? _forEachList(parameter);
    if (list != null) return add(list, isPart: isPart);
    _ValueVisitor values = _ValueVisitor(name, at);
    function?.accept(values);
    if (values.isEmpty) {
      bool? member = _addMember(at, name, isPart);
      if (member ?? false) return;
      // not a name of the function or the class
      if (member == null && _addFixed(constants[name], isPart)) return;
    }
    // a parameter can also get a new value
    if (isPart && (values.isUnknown || values.isEmpty)) return _addValue();
    for (Expression value in values.values) {
      add(value, isPart: isPart);
    }
    for (Expression value in values.items) {
      _addItem(value, isPart);
    }
    values.added.forEach(_addPart);
  }
}

/// the values that a function gives to a local variable
class _ValueVisitor extends RecursiveAstVisitor<void> {
  _ValueVisitor(this.name, this.at) : isField = at is PropertyAccess;

  final String name;

  /// the place that reads the variable
  final AstNode at;

  /// true for `this.name`, which is never a variable of the function
  final bool isField;
  final List<Expression> values = <Expression>[];

  /// from `sql += value`
  final List<Expression> added = <Expression>[];

  /// from `list.add(value)`
  final List<Expression> items = <Expression>[];

  /// true for a parameter or a pattern
  bool isUnknown = false;

  bool get isEmpty {
    return values.isEmpty && added.isEmpty && items.isEmpty && !isUnknown;
  }

  @override
  void visitRegularFormalParameter(RegularFormalParameter node) {
    // the names of a closure are only for the code in it
    FunctionExpression? function = node
        .thisOrAncestorOfType<FunctionExpression>();
    bool isOther =
        function != null &&
        (at.offset < function.offset || at.end > function.end);
    if (node.name?.lexeme == name && !isOther && !isField) isUnknown = true;
    super.visitRegularFormalParameter(node);
  }

  /// the variable of a loop has the values of the list
  @override
  void visitForEachPartsWithDeclaration(ForEachPartsWithDeclaration node) {
    if (node.loopVariable.name.lexeme == name && !isField) {
      values.add(node.iterable);
    }
    super.visitForEachPartsWithDeclaration(node);
  }

  @override
  void visitDeclaredVariablePattern(DeclaredVariablePattern node) {
    if (node.name.lexeme == name && !isField) isUnknown = true;
    super.visitDeclaredVariablePattern(node);
  }

  @override
  void visitVariableDeclaration(VariableDeclaration node) {
    Expression? value = node.initializer;
    if (node.name.lexeme == name && value != null && !isField) {
      values.add(value);
    }
    super.visitVariableDeclaration(node);
  }

  @override
  void visitMethodInvocation(MethodInvocation node) {
    if (_nameOf(node.realTarget) == name) {
      added.addAll(_SqlText._writes(node));
      items.addAll(_SqlText._itemsOf(node));
    }
    super.visitMethodInvocation(node);
  }

  @override
  void visitAssignmentExpression(AssignmentExpression node) {
    Expression target = node.leftHandSide;
    if (_nameOf(target) == name) {
      bool adds = node.operator.type == TokenType.PLUS_EQ;
      (adds ? added : values).add(node.rightHandSide);
    }
    if (target is IndexExpression && _nameOf(target.realTarget) == name) {
      items.add(node.rightHandSide);
    }
    super.visitAssignmentExpression(node);
  }

  /// `name` or `this.name`
  static String? _nameOf(Expression? target) {
    return switch (target) {
      SimpleIdentifier() => target.name,
      PropertyAccess(target: ThisExpression()) => target.propertyName.name,
      _ => null,
    };
  }
}
