/// The `dox` commands of dox_audit. The `dox` CLI finds this library from
/// the `dox: commands:` key in pubspec.yaml.
library;

import 'package:dox_annotation/command.dart';

import 'src/commands/audit_command.dart';
import 'src/commands/audit_install_command.dart';

export 'src/commands/audit_command.dart';
export 'src/commands/audit_install_command.dart';

/// every command of this package
final List<Command> commands = <Command>[AuditCommand(), AuditInstallCommand()];
