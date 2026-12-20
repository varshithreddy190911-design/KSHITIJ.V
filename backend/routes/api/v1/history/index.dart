import 'package:dart_frog/dart_frog.dart';
import 'package:kshitij_v_backend/core/app_container.dart';
import 'package:kshitij_v_backend/core/exceptions.dart';
import 'package:kshitij_v_backend/core/http_helpers.dart';

Future<Response> onRequest(RequestContext context) async {
  final container = context.read<AppContainer>();
  final token = extractBearerToken(context.request);
  if (token == null) {
    throw const UnauthorizedException(
      'Sign in with a valid KSHITIJ.V session to access scan history.',
    );
  }
  final user = await container.authVerifier.verifyBearerToken(token);

  if (context.request.method == HttpMethod.get) {
    final limit = (int.tryParse(
              context.request.uri.queryParameters['limit'] ?? '',
            ) ??
            50)
        .clamp(1, 100);
    final items = await container.userDataRepository.listScanHistory(
      accessToken: token,
      userId: user.userId,
      limit: limit,
    );
    return Response.json(body: {'items': items});
  }

  if (context.request.method == HttpMethod.delete) {
    final deleted = await container.userDataRepository.clearScanHistory(
      accessToken: token,
      userId: user.userId,
    );
    return Response.json(body: {'deleted_count': deleted});
  }

  return methodNotAllowed(['GET', 'DELETE']);
}
