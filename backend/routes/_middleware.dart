import 'package:dart_frog/dart_frog.dart';
import 'package:kshitij_v_backend/core/app_container.dart';
import 'package:kshitij_v_backend/core/exceptions.dart';
import 'package:kshitij_v_backend/core/http_helpers.dart';
import 'package:kshitij_v_backend/core/logger.dart';

const _logger = SafeLogger('kshitijv.http');

Handler middleware(Handler handler) {
  return (context) async {
    final container = appContainer;
    final request = context.request;
    final origin = request.headers['origin'];
    final allowedOrigins = container.settings.corsOriginList;
    final isAllowedOrigin = origin != null &&
        (allowedOrigins.contains(origin) ||
            (!container.settings.isProduction &&
                (origin.startsWith('http://localhost:') ||
                    origin.startsWith('http://127.0.0.1:'))));

    final corsHeaders = <String, String>{
      if (isAllowedOrigin) 'Access-Control-Allow-Origin': origin,
      'Vary': 'Origin',
      'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Accept, Authorization',
      'Access-Control-Max-Age': '600',
    };

    final securityHeaders = <String, String>{
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'strict-origin-when-cross-origin',
      'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
      if (request.uri.path.startsWith('/api/')) 'Cache-Control': 'no-store',
    };

    if (request.method == HttpMethod.options) {
      return Response(
        statusCode: 204,
        headers: {...corsHeaders, ...securityHeaders},
      );
    }

    // Content-Length pre-check (bounded stream reading also enforced per handler).
    final isUploadPath = request.uri.path == '/api/v1/screenshot-scan';
    final limit = isUploadPath
        ? container.settings.maxScreenshotUploadBytes + 262144
        : container.settings.maxRequestSizeBytes;
    final contentLengthRaw = request.headers['content-length'];
    if (contentLengthRaw != null) {
      final len = int.tryParse(contentLengthRaw.trim());
      if (len == null || len < 0) {
        return errorResponse(
          const BadRequestException(
            'Invalid Content-Length header.',
            errorCode: 'invalid_content_length',
          ),
        ).copyWith(headers: {...corsHeaders, ...securityHeaders});
      }
      if (len > limit) {
        return errorResponse(
          PayloadTooLargeException(
            'Request body exceeds the $limit byte limit.',
          ),
        ).copyWith(headers: {...corsHeaders, ...securityHeaders});
      }
    }

    final enriched = context.provide<AppContainer>(() => container);

    Response response;
    try {
      response = await handler(enriched);
    } on ApiException catch (exc) {
      response = errorResponse(exc);
    } catch (err) {
      // Log safe error metadata only — NEVER log raw request bodies or stack traces to callers.
      _logger.error('unhandled_exception', {
        'method': request.method.value,
        'path': request.uri.path,
        'error_type': err.runtimeType.toString(),
      });
      response = Response.json(
        statusCode: 500,
        body: const {
          'error': 'internal_server_error',
          'message': 'An unexpected error occurred. Please try again later.',
        },
      );
    }

    return response.copyWith(
      headers: {
        ...response.headers,
        ...corsHeaders,
        ...securityHeaders,
      },
    );
  };
}
