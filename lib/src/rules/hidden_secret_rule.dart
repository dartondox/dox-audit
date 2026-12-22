import 'package:analyzer/dart/ast/ast.dart';

import '../audit_app.dart';
import '../audit_finding.dart';
import '../audit_rule.dart';

/// `hidden-secret`: a text column with a name like `password`, `token` or
/// `secret` that is in the JSON of the model.
class HiddenSecretRule extends AuditRule {
  const HiddenSecretRule();

  static final RegExp _secret = RegExp(
    r'(^|_)(password|passwd|pwd|passcode|passphrase|secret|token|otp|'
    r'credential|recovery_?code|(api|private|access|encryption|signing)_?key)'
    r's?\d*(_|$)',
  );

  /// `token_type` or `password_reset_url` describe a secret
  static final RegExp _about = RegExp(
    r'_(type|name|url|hint|expires(_in|_at)?)$',
  );

  static bool _isSecret(String name) {
    return _secret.hasMatch(name) && !_about.hasMatch(name);
  }

  @override
  String get id => 'hidden-secret';

  @override
  Iterable<AuditFinding> check(AuditApp app) sync* {
    for (AuditModel model in app.models) {
      for (AuditField field in model.fields) {
        // `token_count` or `password_changed_at` are not secrets
        if (field.type != 'String' ||
            !_isSecret(_snake(field.name)) &&
                !_isSecret(_snake(field.column)) ||
            _isHidden(app, model, field)) {
          continue;
        }
        yield AuditFinding(
          rule: id,
          message:
              '${model.name}.${field.name} '
              '${model.visible == null ? 'can be' : 'is'} in the JSON of the '
              'model, and '
              'its name looks like a secret.',
          // the ORM compares `hidden` with the column, not the field name
          fix: "Add '${field.column}' to the `hidden` list of ${model.name}.",
          file: model.file,
          line: app.source(model.file)?.lineOfField(model.name, field.name),
        );
      }
    }
  }

  bool _isHidden(AuditApp app, AuditModel model, AuditField field) {
    List<String>? hidden = model.hidden;
    if (hidden == null) {
      // The code calculates the list. The name in quotes, in the `hidden`
      // member or a constructor, is the best sign that is there.
      StringBuffer text = StringBuffer();
      for (ClassMember member
          in app.source(model.file)?.classNamed(model.name)?.body.members ??
              const <ClassMember>[]) {
        if (member is ConstructorDeclaration ||
            member is MethodDeclaration && member.name.lexeme == 'hidden' ||
            member is FieldDeclaration &&
                member.fields.variables.any(_isHiddenField)) {
          text.write(member.toSource());
        }
      }
      if (RegExp('[\'"]${RegExp.escape(field.column)}[\'"]')
          .hasMatch('$text')) {
        return true;
      }
    } else if (hidden.contains(field.column)) {
      return true;
    }
    List<String> visible = model.visible ?? const <String>[];
    return visible.isNotEmpty && !visible.contains(field.column);
  }

  static bool _isHiddenField(VariableDeclaration field) {
    return field.name.lexeme == 'hidden';
  }

  /// `apiToken` gives `api_token`
  String _snake(String name) {
    return name
        .replaceAllMapped(RegExp('([a-z0-9])([A-Z])'), _split)
        .toLowerCase();
  }

  static String _split(Match match) => '${match[1]}_${match[2]}';
}
