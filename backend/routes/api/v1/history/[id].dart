import 'package:dart_frog/dart_frog.dart';
import 'package:kshitij_v_backend/core/app_container.dart';
import 'package:kshitij_v_backend/core/exceptions.dart';
import 'package:kshitij_v_backend/core/http_helpers.dart';
import 'package:uuid/uuid.dart';

Future<Response> onRequest(RequestContext context, String id) async {
  if (!Uuid.isValidUUID(fromString: id)) {
    throw const BadRequestException('Invalid scan history record ID.');
  }

  final container = context.read<AppContainer>();
  final token = extractBearerToken(context.request);
  if (token == null) {
    throw const UnauthorizedException(
      'Sign in with a valid KSHITIJ.V session to access scan history.',
    );
  }
  final user = await container.authVerifier.verifyBearerToken(token);

  if (context.request.method == HttpMethod.get) {
    final record = await container.userDataRepository.getScanHistoryById(
      accessToken: token,
      userId: user.userId,
      id: id,
    );
    if (record == null) {
      throw const NotFoundException(
        'Scan record not found or you do not have access.',
      );
    }
    return Response.json(body: record);
  }

  if (context.request.method == HttpMethod.delete) {
    final deleted = await container.userDataRepository.deleteScanHistoryById(
      accessToken: token,
      userId: user.userId,
      id: id,
    );
    if (!deleted) {
      throw const NotFoundException(
        'Scan record not found or you do not have access.',
      );
    }
    return Response.json(body: {'deleted': true, 'id': id});
  }

  return methodNotAllowed(['GET', 'DELETE']);
}
