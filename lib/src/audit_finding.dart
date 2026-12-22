/// One problem that a rule found.
class AuditFinding {
  const AuditFinding({
    required this.rule,
    required this.message,
    required this.fix,
    this.file,
    this.line,
    this.route,
  });

  /// the id of the rule, like `write-auth`
  final String rule;
  final String message;

  /// how to correct it
  final String fix;

  /// null when the code of a route is not known, like for a closure
  final String? file;
  final int? line;

  /// `POST /api/posts`, only for a finding of a route
  final String? route;

  Map<String, Object?> toJson() {
    return <String, Object?>{
      'rule': rule,
      'message': message,
      'fix': fix,
      'file': file,
      'line': line,
      'route': route,
    };
  }
}
