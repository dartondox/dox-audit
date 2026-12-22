import 'dart:io';

import 'package:dox_annotation/command.dart';
import 'package:dox_annotation/install.dart';

import '../audit.dart';

/// `dox audit [--json]`: checks the app for security problems.
class AuditCommand extends Command {
  @override
  String get name => 'audit';

  @override
  String get usage => 'audit [--json]';

  @override
  String get description => 'Check the app for security problems';

  @override
  Future<void> run(List<String> args) async {
    if (!File('lib/config/audit.dart').existsSync()) {
      try {
        exitCode = await Audit().run(args);
      } catch (error, stack) {
        // 1 means findings, so a bug must not give 1
        stderr.writeln('$error\n$stack');
        exitCode = 2;
      }
      return;
    }
    // a package can not import the config of the app, so a script does
    File script = File('.dart_tool/dox/audit.dart')
      ..createSync(recursive: true)
      ..writeAsStringSync(scriptSource(Installer().appName));
    Process process = await Process.start(Platform.resolvedExecutable, <String>[
      'run',
      script.path,
      ...args,
    ], mode: ProcessStartMode.inheritStdio);
    exitCode = codeOf(await process.exitCode);
  }

  /// 1 means findings. A script that does not compile gives 254 or 255.
  static int codeOf(int code) => code == 0 || code == 1 ? code : 2;

  static String scriptSource(String app) {
    return '''
// Made by `dox audit`. Do not edit, it is written again each time.
// ignore_for_file: type=lint
import 'dart:io';

import 'package:$app/config/audit.dart';
import 'package:dox_audit/dox_audit.dart';

Future<void> main(List<String> args) async {
  try {
    exitCode = await Audit(config: auditConfig).run(args);
  } catch (error, stack) {
    stderr.writeln('\$error\\n\$stack');
    exitCode = 2;
  }
}
''';
  }
}
