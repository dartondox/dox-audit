import '../audit_app.dart';
import '../audit_finding.dart';
import '../audit_rule.dart';

/// `hidden-secret`: a text column with a name like `password`, `token` or
/// `secret` that is in the JSON of the model.
class HiddenSecretRule extends AuditRule {
  const HiddenSecretRule();

  static final RegExp _secret = RegExp(
    r'(^|_)(password|passwd|passcode|secret|token|api_?key|private_?key)(_|$)',
  );

  @override
  String get id => 'hidden-secret';

  @override
  Iterable<AuditFinding> check(AuditApp app) sync* {
    for (AuditModel model in app.models) {
      for (AuditField field in model.fields) {
        // `token_count` or `password_changed_at` are not secrets
        if (field.type != 'String' ||
            !_secret.hasMatch(_snake(field.name)) &&
                !_secret.hasMatch(_snake(field.column)) ||
            _isHidden(app, model, field)) {
          continue;
        }
        yield AuditFinding(
          rule: id,
          message:
              '${model.name}.${field.name} is in the JSON of the model, and '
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
      // The code calculates the list. The name in quotes, other than in an
      // annotation, is the best sign that is there.
      String text = (app.source(model.file)?.text ?? '').replaceAll(
        RegExp(r'@\w+\([^)]*\)'),
        '',
      );
      if (RegExp('[\'"]${RegExp.escape(field.column)}[\'"]').hasMatch(text)) {
        return true;
      }
    } else if (hidden.contains(field.column)) {
      return true;
    }
    List<String> visible = model.visible ?? const <String>[];
    return visible.isNotEmpty && !visible.contains(field.column);
  }

  /// `apiToken` gives `api_token`
  String _snake(String name) {
    return name
        .replaceAllMapped(RegExp('([a-z0-9])([A-Z])'), _split)
        .toLowerCase();
  }

  static String _split(Match match) => '${match[1]}_${match[2]}';
}
