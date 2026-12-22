import 'audit_rule.dart';

/// Leaves out the findings of one rule for one route.
class AuditIgnore {
  const AuditIgnore({required this.rule, required this.route});

  /// the id of the rule, like `write-auth`
  final String rule;

  /// the method and the path of `dox route:list`, like `POST /api/login`
  final String route;
}

/// The settings of `dox audit`, in `lib/config/audit.dart`.
class AuditConfig {
  const AuditConfig({
    this.authMiddleware = const <String>[],
    this.ignore = const <AuditIgnore>[],
    this.disabled = const <String>[],
    this.rules = const <AuditRule>[],
  });

  /// The class (or function) names of your own middleware that refuse a
  /// request with no user. The ones of dox_auth and dox_permission, and
  /// your classes that implement `IAuthMiddleware`, already count.
  final List<String> authMiddleware;

  final List<AuditIgnore> ignore;

  /// the ids of the rules that do not run
  final List<String> disabled;

  /// your own rules, they run after the ones of dox_audit
  final List<AuditRule> rules;
}
