import 'dart:convert';
import 'dart:typed_data';

import 'package:image/image.dart' as img;
import 'package:kshitij_v_backend/services/screenshot/screenshot_validator.dart';
import 'package:test/test.dart';

void main() {
  group('validateScreenshotBytes', () {
    test('accepts valid in-memory PNG screenshot', () {
      final image = img.Image(width: 64, height: 32);
      final pngBytes = Uint8List.fromList(img.encodePng(image));
      final meta = validateScreenshotBytes(
        pngBytes,
        filename: 'shot.png',
        declaredContentType: 'image/png',
        maxBytes: 5 * 1024 * 1024,
        maxDimension: 6000,
        maxPixels: 20000000,
      );
      expect(meta.format, equals('PNG'));
      expect(meta.width, equals(64));
      expect(meta.height, equals(32));
    });

    test('rejects SVG, PDF, GIF, and HTML disguised files', () {
      for (final payload in [
        '<svg xmlns="http://www.w3.org/2000/svg"></svg>',
        '%PDF-1.7 fake',
        'GIF89a fake',
        '<!doctype html><script>alert(1)</script>',
      ]) {
        expect(
          () => validateScreenshotBytes(
            Uint8List.fromList(utf8.encode(payload)),
            filename: 'fake.png',
            declaredContentType: 'image/png',
            maxBytes: 5 * 1024 * 1024,
            maxDimension: 6000,
            maxPixels: 20000000,
          ),
          throwsA(isA<InvalidScreenshotException>()),
        );
      }
    });

    test('rejects oversized uploads', () {
      final big = Uint8List(2048);
      expect(
        () => validateScreenshotBytes(
          big,
          filename: 'big.png',
          maxBytes: 1024,
          maxDimension: 6000,
          maxPixels: 20000000,
        ),
        throwsA(isA<ScreenshotTooLargeException>()),
      );
    });
  });
}
