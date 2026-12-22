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

  final Set<String> _seen = <String>{};

  /// parameter of a function that is read now => the list of its values
  Map<String, Expression> _items = <String, Expression>{};

  /// the names of the index in `List.generate`
  final Set<String> _numbers = <String>{};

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
        _addVariable(value.name, isPart);
      case PrefixedIdentifier() || PropertyAccess()
          when _addConstant(value.toSource(), isPart):
        break;
      case PropertyAccess(target: ThisExpression()):
        _addVariable(value.propertyName.name, isPart);
      case ListLiteral():
        // the parts of a text, for `join`
        for (CollectionElement item in value.elements) {
          _addElement(item, true);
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
        }
      case MethodInvocation() when value.methodName.name == 'StringBuffer':
        value.argumentList.arguments.whereType<Expression>().forEach(_addPart);
      case MethodInvocation(:Expression target)
          when _keeps.contains(value.methodName.name):
        add(target, isPart: isPart);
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
      case MethodInvocation() when _addBuilt(value):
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

  void _addElement(CollectionElement item, bool isPart) {
    switch (item) {
      case Expression():
        add(item, isPart: isPart);
      case MapLiteralEntry():
        add(item.value, isPart: isPart);
      case IfElement():
        _addElement(item.thenElement, isPart);
        CollectionElement? other = item.elseElement;
        if (other != null) _addElement(other, isPart);
      case ForElement():
        _addElement(item.body, isPart);
      case SpreadElement():
        add(item.expression, isPart: isPart);
      default:
        _addValue();
    }
  }

  /// Reads the function of `names.map((n) => ...)`, `reduce`, `fold` and
  /// `List.generate`, and
  /// the text of `List.filled`. Gives false for another call.
  bool _addBuilt(MethodInvocation call) {
    String name = call.methodName.name;
    Expression? target = call.target;
    bool isList = target is SimpleIdentifier && target.name == 'List';
    if (!isList &&
        !const <String>{'map', 'expand', 'reduce', 'fold'}.contains(name)) {
      return false;
    }
    Argument? last = call.argumentList.arguments.lastOrNull;
    if (last is! FunctionExpression) {
      if (last is Expression) _addPart(last);
      return true;
    }
    if (isList) {
      // the index is a number
      String? index = last.parameters?.parameters.firstOrNull?.name?.lexeme;
      if (index != null) _numbers.add(index);
    }
    if (name == 'fold') {
      Argument start = call.argumentList.arguments.first;
      if (start is Expression) _addPart(start);
    }
    // a parameter of the function is a value of the list
    Map<String, Expression> before = Map<String, Expression>.of(_items);
    if (!isList && target != null) {
      for (FormalParameter parameter
          in last.parameters?.parameters ?? const <FormalParameter>[]) {
        String? item = parameter.name?.lexeme;
        if (item != null) _items[item] = target;
      }
    }
    DartSource.returnsOf(last.body).forEach(_addPart);
    _items = before;
    return true;
  }

  /// What `buffer.write(x)` or `list.add(x)` puts in the text.
  static Iterable<Expression> _writes(Expression call) {
    if (call is MethodInvocation &&
        const <String>{'insert', 'insertAll'}.contains(call.methodName.name)) {
      return call.argumentList.arguments.skip(1).whereType<Expression>();
    }
    if (call is! MethodInvocation ||
        !const <String>{
          'write',
          'writeln',
          'writeAll',
          'add',
          'addAll',
        }.contains(call.methodName.name)) {
      return const <Expression>[];
    }
    return call.argumentList.arguments.take(1).whereType<Expression>();
  }

  /// Reads `Class.name`, `prefix.name`, `prefix.Class.name` or
  /// `Enum.value.name`. Gives false when it is not a fixed value.
  bool _addConstant(String source, bool isPart) {
    List<String> names = source.split('.');
    if (names.length == 3 &&
        names.last == 'name' &&
        constants.containsKey('${names.first}.values')) {
      return true;
    }
    if (names.length > 1 && _isImportPrefix(names.first)) names.removeAt(0);
    return names.length < 3 && _addFixed(constants[names.join('.')], isPart);
  }

  bool _isImportPrefix(String name) {
    for (Directive directive in (call.root as CompilationUnit).directives) {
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
      if (!_seen.add('$variable ${variable.offset} $isPart')) continue;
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
  /// class of the call or its parents. Gives null when there is no such
  /// member, and false when its value is not known.
  bool? _addMember(String name, bool isPart) {
    AstNode? type = call;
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

  void _addVariable(String name, bool isPart) {
    if (_numbers.contains(name)) return;
    // without the name, because the list can have the same name
    Expression? list = _items.remove(name);
    if (list != null) {
      add(list, isPart: isPart);
      _items[name] = list;
      return;
    }
    // the same variable can be the whole text and a part of it
    if (!_seen.add('$name $isPart')) return;
    // the outermost function also has the variables that a closure uses
    AstNode? function;
    for (AstNode? node = call; node != null; node = node.parent) {
      if (node is FunctionBody) function = node.parent;
    }
    _ValueVisitor values = _ValueVisitor(name, call);
    function?.accept(values);
    if (values.isEmpty) {
      bool? member = _addMember(name, isPart);
      if (member ?? false) return;
      // not a name of the function or the class
      if (member == null && _addFixed(constants[name], isPart)) return;
    }
    // a parameter can also get a new value
    if (isPart && (values.isUnknown || values.isEmpty)) return _addValue();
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
  _ValueVisitor(this.name, this.call);

  final String name;

  /// the call that gets the SQL
  final AstNode call;
  final List<Expression> values = <Expression>[];

  /// from `sql += value`
  final List<Expression> added = <Expression>[];

  /// true for a parameter or a pattern
  bool isUnknown = false;

  bool get isEmpty => values.isEmpty && added.isEmpty && !isUnknown;

  @override
  void visitRegularFormalParameter(RegularFormalParameter node) {
    // a closure that does not have the call in it has its own names
    FunctionExpression? function = node
        .thisOrAncestorOfType<FunctionExpression>();
    bool isOther =
        function != null &&
        (call.offset < function.offset || call.end > function.end);
    if (node.name?.lexeme == name && !isOther) isUnknown = true;
    super.visitRegularFormalParameter(node);
  }

  /// the variable of a loop has the values of the list
  @override
  void visitForEachPartsWithDeclaration(ForEachPartsWithDeclaration node) {
    if (node.loopVariable.name.lexeme == name) values.add(node.iterable);
    super.visitForEachPartsWithDeclaration(node);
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
  void visitMethodInvocation(MethodInvocation node) {
    Expression? target = node.realTarget;
    if (target is SimpleIdentifier && target.name == name) {
      added.addAll(_SqlText._writes(node));
    }
    super.visitMethodInvocation(node);
  }

  @override
  void visitAssignmentExpression(AssignmentExpression node) {
    Expression target = node.leftHandSide;
    String? written = switch (target) {
      SimpleIdentifier() => target.name,
      PropertyAccess(target: ThisExpression()) => target.propertyName.name,
      _ => null,
    };
    if (written == name) {
      bool adds = node.operator.type == TokenType.PLUS_EQ;
      (adds ? added : values).add(node.rightHandSide);
    }
    if (target is IndexExpression) {
      Expression map = target.realTarget;
      if (map is SimpleIdentifier && map.name == name) {
        added.add(node.rightHandSide);
      }
    }
    super.visitAssignmentExpression(node);
  }
}
