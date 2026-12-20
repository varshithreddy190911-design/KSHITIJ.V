import 'dart:collection';

/// Result of a sliding-window rate-limit check.
class RateLimitDecision {
  const RateLimitDecision({
    required this.allowed,
    required this.retryAfterSeconds,
  });

  final bool allowed;
  final int retryAfterSeconds;
}

/// Lightweight in-memory sliding-window rate limiter suitable for single-node
/// deployments and local development.
///
/// For horizontally scaled production environments, back with Redis or similar.
class SlidingWindowRateLimiter {
  SlidingWindowRateLimiter({
    required this.maxRequests,
    required this.windowSeconds,
    DateTime Function()? clock,
  }) : _clock = clock ?? DateTime.now;

  final int maxRequests;
  final int windowSeconds;
  final DateTime Function() _clock;
  final Map<String, Queue<DateTime>> _hits = {};

  RateLimitDecision allow(String key) {
    final now = _clock();
    final cutoff = now.subtract(Duration(seconds: windowSeconds));
    final bucket = _hits.putIfAbsent(key, Queue<DateTime>.new);

    while (bucket.isNotEmpty && !bucket.first.isAfter(cutoff)) {
      bucket.removeFirst();
    }

    if (bucket.length >= maxRequests) {
      final elapsed = now.difference(bucket.first).inSeconds;
      final retryAfter = (windowSeconds - elapsed) + 1;
      return RateLimitDecision(
        allowed: false,
        retryAfterSeconds: retryAfter < 1 ? 1 : retryAfter,
      );
    }

    bucket.addLast(now);
    return const RateLimitDecision(allowed: true, retryAfterSeconds: 0);
  }
}
