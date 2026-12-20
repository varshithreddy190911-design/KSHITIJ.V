import 'package:dart_frog/dart_frog.dart';
import 'package:kshitij_v_backend/core/app_container.dart';
import 'package:kshitij_v_backend/core/http_helpers.dart';

Response onRequest(RequestContext context) {
  if (context.request.method != HttpMethod.get) {
    return methodNotAllowed(['GET']);
  }
  final container = context.read<AppContainer>();
  final s = container.settings;

  final aiStatus = s.analysisProvider == 'mock' ? 'mock_mode' : 'not_configured';
  final urlStatus = (s.urlIntelEnabled && (s.hasSafeBrowsingKey || s.hasVirusTotalKey))
      ? 'ready'
      : 'heuristic_only';
  final ocrStatus = container.ocrProvider.isAvailable() ? 'ready' : 'not_configured';
  final dbStatus = s.hasSupabaseAuthConfig ? 'ready' : 'not_configured';
  final crowdShieldStatus = s.isCrowdShieldReady ? 'ready' : 'not_configured';

  return Response.json(
    body: {
      'status': 'ok',
      'service': s.appName,
      'tagline': "Don't Trust. Verify.",
      'version': s.appVersion,
      'phase': s.appPhase,
      'environment': s.environment,
      'timestamp': DateTime.now().toUtc().toIso8601String(),
      'checks': {
        'api': 'ok',
        'ai_scanner': aiStatus,
        'database': dbStatus,
        'url_intelligence': urlStatus,
        'screenshot_ocr': ocrStatus,
        'crowdshield': crowdShieldStatus,
      },
    },
  );
}
