import 'package:dox_annotation/command.dart';
import 'package:dox_annotation/install.dart';

/// `dox audit:install`: writes `lib/config/audit.dart`.
class AuditInstallCommand extends Command {
  @override
  String get name => 'audit:install';

  @override
  String get description => 'Set up dox_audit in this app';

  static const String configSource = '''
import 'package:dox_audit/dox_audit.dart';

/// Remove the `//` of a setting to use it.
const AuditConfig auditConfig = AuditConfig(
  /// Your own middleware that refuse a request with no user.
  // authMiddleware: <String>['ApiKeyMiddleware'],

  /// Routes that are public on purpose.
  // ignore: <AuditIgnore>[
  //   AuditIgnore(rule: 'write-auth', route: 'POST /api/login'),
  // ],

  /// Rules that do not run.
  // disabled: <String>['cors-origin'],

  /// Your own rules.
  // rules: <AuditRule>[MyRule()],
);
''';

  @override
  Future<void> run(List<String> args) async {
    Installer installer = Installer();
    installer.writeFile('lib/config/audit.dart', configSource);
    installer.printSummary(<String>['Run `dox audit`.']);
  }
}
