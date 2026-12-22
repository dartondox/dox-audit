import 'audit_app.dart';
import 'audit_finding.dart';

/// One check. Extend it to write your own, and add it to
/// `AuditConfig.rules`.
///
/// The same app must always give the same findings, so do not read the
/// clock, the network or the environment.
abstract class AuditRule {
  const AuditRule();

  /// a short name, like `write-auth`. The config and the ignore comments
  /// use it.
  String get id;

  Iterable<AuditFinding> check(AuditApp app);
}
