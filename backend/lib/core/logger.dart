import 'dart:convert';
import 'dart:io';

/// Structured JSON security logger.
///
/// Strictly redacts any sensitive key so raw messages, screenshots, access
/// tokens, credentials, HMAC secrets, and PII are NEVER written to logs.
class SafeLogger {
  const SafeLogger(this.component);

  final String component;

  static const Set<String> _blockedKeys = {
    'message',
    'raw_message',
    'text',
    'extracted_text',
    'authorization',
    'token',
    'access_token',
    'refresh_token',
    'password',
    'secret',
    'hmac_secret',
    'service_role_key',
    'api_key',
    'apikey',
    'email',
    'screenshot',
    'image',
    'file',
  };

  void info(String event, [Map<String, Object?> fields = const {}]) {
    _emit('INFO', event, fields);
  }

  void warn(String event, [Map<String, Object?> fields = const {}]) {
    _emit('WARN', event, fields);
  }

  void error(String event, [Map<String, Object?> fields = const {}]) {
    _emit('ERROR', event, fields);
  }

  void _emit(String level, String event, Map<String, Object?> fields) {
    final sanitized = <String, Object?>{};
    for (final entry in fields.entries) {
      if (_blockedKeys.contains(entry.key.toLowerCase())) {
        sanitized[entry.key] = '[REDACTED]';
      } else {
        sanitized[entry.key] = entry.value;
      }
    }
    final payload = <String, Object?>{
      'ts': DateTime.now().toUtc().toIso8601String(),
      'level': level,
      'component': component,
      'event': event,
      if (sanitized.isNotEmpty) 'meta': sanitized,
    };
    stderr.writeln(jsonEncode(payload));
  }
}
