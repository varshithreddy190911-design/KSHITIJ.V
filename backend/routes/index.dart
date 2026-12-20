import 'package:dart_frog/dart_frog.dart';
import 'package:kshitij_v_backend/core/app_container.dart';

Response onRequest(RequestContext context) {
  final settings = context.read<AppContainer>().settings;
  return Response.json(
    body: {
      'service': settings.appName,
      'tagline': "Don't Trust. Verify.",
      'version': settings.appVersion,
      'phase': settings.appPhase,
      'health': '/api/v1/health',
    },
  );
}
