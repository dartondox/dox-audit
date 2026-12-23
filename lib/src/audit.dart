import 'dart:convert';
import 'dart:io';

import 'audit_app.dart';
import 'audit_config.dart';
import 'audit_finding.dart';
import 'audit_rule.dart';
import 'dart_source.dart';
import 'rules/body_validation_rule.dart';
import 'rules/cors_origin_rule.dart';
import 'rules/hidden_secret_rule.dart';
import 'rules/raw_sql_rule.dart';
import 'rules/write_auth_rule.dart';

/// The audit could not run, so nothing is known about the app.
class AuditException implements Exception {
  const AuditException(this.message);

  final String message;

  @override
  String toString() => message;
}

/// Runs the rules on an app.
class Audit {
  Audit({
    this.config = const AuditConfig(),
    List<String>? describe,
    StringSink? out,
    StringSink? err,
  }) : describe = describe ?? describeCommand(Platform.environment),
       _out = out ?? stdout,
       _err = err ?? stderr;

  final AuditConfig config;

  /// the command that prints the app as JSON
  final List<String> describe;
  final StringSink _out;
  final StringSink _err;

  /// The `dox describe` command. The dox CLI that runs a package command
  /// puts its own start command in `DOX_CLI`, as a JSON list. So `dox`
  /// does not have to be on PATH. Without it, `dox` comes from PATH.
  static List<String> describeCommand(Map<String, String> environment) {
    try {
      Object? cli = jsonDecode(environment['DOX_CLI'] ?? '');
      if (cli is List && cli.isNotEmpty) {
        return <String>[...cli.cast<String>(), 'describe'];
      }
    } on FormatException {
      // no usable value
    }
    return const <String>['dox', 'describe'];
  }

  /// Audits the app in the current folder and prints the findings.
  ///
  /// Gives the exit code: 0 for no findings, 1 for findings, and 2 when
  /// the audit could not run.
  Future<int> run(List<String> args) async {
    bool json = args.contains('--json');
    for (String arg in args) {
      if (arg == '--json') continue;
      _err.writeln('Unknown option: $arg. Usage: dox audit [--json]');
      return 2;
    }
    List<AuditFinding> findings;
    Map<String, String> unknown = <String, String>{};
    try {
      AuditApp app = await _read();
      findings = check(app);
      _addUnknown(app, unknown);
    } on AuditException catch (error) {
      _err.writeln(error);
      return 2;
    }
    if (json) {
      _out.writeln(
        jsonEncode(<String, Object?>{
          'findings': findings,
          'unchecked': unknown.keys.toList(),
        }),
      );
    } else {
      _out.writeln(text(findings));
    }
    unknown.values.forEach(_err.writeln);
    return findings.isEmpty ? 0 : 1;
  }

  /// Puts the routes that a rule could not check in [unknown], with a line
  /// that says why.
  void _addUnknown(AuditApp app, Map<String, String> unknown) {
    if (!config.disabled.contains('write-auth')) {
      for (AuditRoute route in app.unknownWrites) {
        if (_ignoresRoute('write-auth', route.label)) continue;
        unknown[route.label] =
            'write-auth could not check ${route.label}: it can answer a '
            'write, but the audit does not know if it needs auth.';
      }
    }
    if (!config.disabled.contains('body-validation')) {
      for (AuditRoute route in app.unknownHandlers) {
        if (_ignoresRoute('body-validation', route.label)) continue;
        unknown[route.label] =
            'body-validation could not check ${route.label}: the code of '
            '${route.handler} was not found.'
            '${_isBuilt ? '' : ' If it is a method of a controller, run '
                      '`dox build_runner:build`.'}';
      }
    }
  }

  /// The findings of every rule that is on, without the ignored ones.
  List<AuditFinding> check(AuditApp app) {
    List<AuditRule> rules = <AuditRule>[
      WriteAuthRule(authMiddleware: config.authMiddleware),
      const HiddenSecretRule(),
      const BodyValidationRule(),
      const RawSqlRule(),
      const CorsOriginRule(),
      ...config.rules,
    ];
    _checkConfig(app, rules);
    return <AuditFinding>[
      for (AuditRule rule in rules)
        if (!config.disabled.contains(rule.id))
          for (AuditFinding finding in rule.check(app))
            if (!_isIgnored(app, finding)) finding,
    ];
  }

  /// Stops for a rule id that does not exist. Without this, a wrong id
  /// would do nothing and give no message.
  void _checkConfig(AuditApp app, List<AuditRule> rules) {
    Set<String> ids = <String>{for (AuditRule rule in rules) rule.id};
    if (ids.length != rules.length) {
      throw const AuditException('Two audit rules have the same id.');
    }
    Set<String> labels = <String>{
      for (AuditRoute route in app.routes) route.label,
    };
    for (String id in <String>[
      ...config.disabled,
      for (AuditIgnore ignore in config.ignore) ignore.rule,
    ]) {
      if (!ids.contains(id)) {
        throw AuditException(
          'lib/config/audit.dart: there is no rule $id. '
          'The rules are ${ids.join(', ')}.',
        );
      }
    }
    for (AuditIgnore ignore in config.ignore) {
      if (!labels.contains(ignore.route)) {
        _err.writeln(
          'lib/config/audit.dart ignores ${ignore.route}, but the app has no '
          'such route.',
        );
      }
    }
  }

  bool _isIgnored(AuditApp app, AuditFinding finding) {
    if (_ignoresRoute(finding.rule, finding.route)) return true;
    // One method can have many routes. A comment there would also hide a
    // route that somebody adds later.
    if (finding.rule == 'write-auth' && finding.route != null) return false;
    DartSource? source = app.source(finding.file);
    int? line = finding.line;
    return source != null && line != null && source.ignores(finding.rule, line);
  }

  bool _ignoresRoute(String rule, String? route) {
    for (AuditIgnore ignore in config.ignore) {
      if (ignore.rule == rule && ignore.route == route) return true;
    }
    return false;
  }

  /// The findings for a person.
  String text(List<AuditFinding> findings) {
    if (findings.isEmpty) return 'No problems found.';
    StringBuffer out = StringBuffer();
    for (AuditFinding finding in findings) {
      String? file = finding.file;
      int? line = finding.line;
      if (file != null) out.write(line == null ? '$file  ' : '$file:$line  ');
      out.writeln('[${finding.rule}] ${finding.message}');
      out.writeln('  Fix: ${finding.fix}\n');
    }
    int count = findings.length;
    out.write(count == 1 ? '1 problem found.' : '$count problems found.');
    return out.toString();
  }

  /// An app that loads only in part would pass with no reason, so that is
  /// an error.
  Future<AuditApp> _read() async {
    ProcessResult result;
    try {
      result = await Process.run(
        describe.first,
        describe.sublist(1),
        // `dox` is a .bat file on Windows. A full path needs no shell,
        // and the shell breaks a path with a space.
        runInShell: Platform.isWindows && describe.first == 'dox',
        stdoutEncoding: utf8,
        stderrEncoding: utf8,
      );
    } on ProcessException catch (error) {
      throw AuditException('Could not run `${describe.join(' ')}`: $error');
    }
    Object? json;
    try {
      json = jsonDecode('${result.stdout}');
    } on FormatException {
      json = null;
    }
    if (json is! Map<String, dynamic> ||
        json['routes'] == null ||
        json['models'] == null) {
      throw AuditException(
        '${result.stderr}\n'
        'Could not read the app, so the audit did not run. '
        '`dox describe` must work first. It needs a dox CLI, dox_core and '
        'dox_builder that have it (3.3.0 or later for the packages).',
      );
    }
    AuditApp app = AuditApp.fromDescribe(json, Directory.current);
    Object? state = json['dox'];
    if (state is Map && state['stale'] == true && _isStale(app)) {
      throw const AuditException(
        'The generated files are older than the code, so the audit did not '
        'run. Run `dox build_runner:build` first.',
      );
    }
    // Without this file, `dox describe` does not know the controllers, or
    // says that their routes are closures. An app with no route to a
    // controller never gets the file.
    if (!_isBuilt && app.routesController) {
      throw const AuditException(
        'There is no lib/generated/openapi.g.dart, so the audit did not run. '
        'Run `dox build_runner:build` and correct its errors.',
      );
    }
    return app;
  }

  static bool get _isBuilt {
    return File('lib/generated/openapi.g.dart').existsSync();
  }

  /// `dox describe` also says stale after a change of the audit config,
  /// which no generated file uses. So look at the other files.
  bool _isStale(AuditApp app) {
    File config = File('lib/config/audit.dart');
    if (!config.existsSync()) return true;
    for (AuditModel model in app.models) {
      if (!File(model.file).existsSync()) return true;
    }
    DateTime? built;
    for (String path in const <String>[
      'lib/generated/describe.g.json',
      'lib/generated/openapi.g.dart',
      '.dart_tool/build/asset_graph.json',
    ]) {
      File file = File(path);
      if (!file.existsSync()) continue;
      DateTime date = file.lastModifiedSync();
      if (built == null || date.isAfter(built)) built = date;
    }
    if (built == null) return true;
    for (DartSource source in app.sources) {
      if (source.path == 'lib/config/audit.dart') continue;
      if (File(source.path).lastModifiedSync().isAfter(built)) return true;
    }
    return false;
  }
}
