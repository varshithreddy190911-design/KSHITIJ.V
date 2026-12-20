import 'package:dart_frog/dart_frog.dart';
import 'package:kshitij_v_backend/core/app_container.dart';
import 'package:kshitij_v_backend/core/exceptions.dart';
import 'package:kshitij_v_backend/core/http_helpers.dart';
import 'package:kshitij_v_backend/core/logger.dart';
import 'package:kshitij_v_backend/models/url_models.dart';
import 'package:kshitij_v_backend/services/url_intel/url_validator.dart';

const _logger = SafeLogger('kshitijv.url_check');

Future<Response> onRequest(RequestContext context) async {
  if (context.request.method != HttpMethod.post) {
    return methodNotAllowed(['POST']);
  }

  final container = context.read<AppContainer>();
  final clientIp = extractClientIp(context);
  enforceRateLimit(
    container.urlLimiter,
    'ip:$clientIp',
    message: 'Too many URL check requests. Please wait before trying again.',
  );

  final body = await readJsonObject(
    context.request,
    maxBytes: container.settings.maxRequestSizeBytes,
  );

  final UrlCheckRequest req;
  try {
    req = UrlCheckRequest.fromJson(
      body,
      maxLength: container.settings.maxUrlLength,
    );
  } on FormatException catch (exc) {
    throw ValidationException(exc.message);
  }

  final outcome = await (() async {
    try {
      return await container.urlIntelService.analyze(req);
    } on UnsafeUrlException catch (exc) {
      throw BadRequestException(
        exc.message,
        errorCode: 'unsafe_or_invalid_url',
      );
    }
  })();

  // Log ONLY redacted URL metadata — never credentials or sensitive query params.
  _logger.info('url_check_completed', {
    'mode': outcome.response.analysisMode,
    'risk_level': outcome.response.riskLevel,
    'risk_score': outcome.response.riskScore,
    'host': outcome.info.hostname,
    'target': outcome.info.redactedForLog,
  });

  return Response.json(body: outcome.response.toJson());
}
