/// Base class for safe API exceptions that can be rendered directly to clients
/// without exposing stack traces, credentials, or internal implementation details.
class ApiException implements Exception {
  const ApiException({
    required this.statusCode,
    required this.errorCode,
    required this.message,
    this.headers = const {},
    this.details,
  });

  final int statusCode;
  final String errorCode;
  final String message;
  final Map<String, String> headers;
  final List<Map<String, Object?>>? details;

  @override
  String toString() => 'ApiException($statusCode, $errorCode: $message)';
}

class BadRequestException extends ApiException {
  const BadRequestException(
    String message, {
    super.errorCode = 'bad_request',
  }) : super(statusCode: 400, message: message);
}

class UnauthorizedException extends ApiException {
  const UnauthorizedException(
    String message, {
    super.errorCode = 'authentication_required',
  }) : super(
          statusCode: 401,
          message: message,
          headers: const {'WWW-Authenticate': 'Bearer'},
        );
}

class NotFoundException extends ApiException {
  const NotFoundException(
    String message, {
    super.errorCode = 'not_found',
  }) : super(statusCode: 404, message: message);
}

class ConflictException extends ApiException {
  const ConflictException(
    String message, {
    super.errorCode = 'conflict',
  }) : super(statusCode: 409, message: message);
}

class PayloadTooLargeException extends ApiException {
  const PayloadTooLargeException(String message)
      : super(statusCode: 413, errorCode: 'payload_too_large', message: message);
}

class ValidationException extends ApiException {
  const ValidationException(
    String message, {
    super.errorCode = 'validation_error',
    super.details,
  }) : super(statusCode: 422, message: message);
}

class RateLimitException extends ApiException {
  RateLimitException(String message, {required int retryAfterSeconds})
      : super(
          statusCode: 429,
          errorCode: 'rate_limit_exceeded',
          message: message,
          headers: {'Retry-After': retryAfterSeconds.toString()},
        );
}

class ServiceUnavailableException extends ApiException {
  const ServiceUnavailableException(
    String message, {
    super.errorCode = 'service_unavailable',
    super.headers = const {},
  }) : super(statusCode: 503, message: message);
}

class GatewayTimeoutException extends ApiException {
  const GatewayTimeoutException(
    String message, {
    super.errorCode = 'gateway_timeout',
  }) : super(statusCode: 504, message: message);
}
