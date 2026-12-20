import 'package:dart_frog/dart_frog.dart';
import 'package:kshitij_v_backend/core/app_container.dart';
import 'package:kshitij_v_backend/core/exceptions.dart';
import 'package:kshitij_v_backend/core/http_helpers.dart';

Future<Response> onRequest(RequestContext context) async {
  final container = context.read<AppContainer>();
  final token = extractBearerToken(context.request);
  if (token == null) {
    throw const UnauthorizedException(
      'Sign in with a valid KSHITIJ.V session to view or update your profile.',
    );
  }
  final user = await container.authVerifier.verifyBearerToken(token);

  if (context.request.method == HttpMethod.get) {
    final profile = await container.userDataRepository.getOrCreateProfile(
      accessToken: token,
      userId: user.userId,
    );
    return Response.json(body: profile);
  }

  if (context.request.method == HttpMethod.patch) {
    final body = await readJsonObject(
      context.request,
      maxBytes: container.settings.maxRequestSizeBytes,
    );
    final displayName = body['display_name']?.toString();
    if (displayName != null && displayName.length > 80) {
      throw const ValidationException(
        'Display name must be 80 characters or fewer.',
      );
    }
    final lang = (body['preferred_language']?.toString() ?? 'en').toLowerCase();
    if (!const {'en', 'hi', 'te'}.contains(lang)) {
      throw const ValidationException(
        'Preferred language must be one of: en, hi, te.',
      );
    }
    final updated = await container.userDataRepository.upsertProfile(
      accessToken: token,
      userId: user.userId,
      displayName: displayName,
      preferredLanguage: lang,
    );
    return Response.json(body: updated);
  }

  return methodNotAllowed(['GET', 'PATCH']);
}
