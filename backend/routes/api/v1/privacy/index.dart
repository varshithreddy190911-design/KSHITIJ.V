import 'package:dart_frog/dart_frog.dart';
import 'package:kshitij_v_backend/core/app_container.dart';
import 'package:kshitij_v_backend/core/exceptions.dart';
import 'package:kshitij_v_backend/core/http_helpers.dart';

Future<Response> onRequest(RequestContext context) async {
  final container = context.read<AppContainer>();
  final token = extractBearerToken(context.request);
  if (token == null) {
    throw const UnauthorizedException(
      'Sign in with a valid KSHITIJ.V session to manage privacy preferences.',
    );
  }
  final user = await container.authVerifier.verifyBearerToken(token);

  if (context.request.method == HttpMethod.get) {
    final prefs = await container.userDataRepository.getPrivacyPreferences(
      accessToken: token,
      userId: user.userId,
    );
    return Response.json(body: prefs);
  }

  if (context.request.method == HttpMethod.patch) {
    final body = await readJsonObject(
      context.request,
      maxBytes: container.settings.maxRequestSizeBytes,
    );
    final updated = await container.userDataRepository.upsertPrivacyPreferences(
      accessToken: token,
      userId: user.userId,
      saveScanHistoryDefault: body['save_scan_history_default'] == true,
      crowdShieldOptInDefault: body['crowdshield_opt_in_default'] == true,
      offlineModePreferred: body['offline_mode_preferred'] == true,
    );
    return Response.json(body: updated);
  }

  return methodNotAllowed(['GET', 'PATCH']);
}
