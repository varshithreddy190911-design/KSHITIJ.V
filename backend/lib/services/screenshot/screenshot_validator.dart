import 'dart:convert';
import 'dart:typed_data';

import 'package:image/image.dart' as img;
import 'package:kshitij_v_backend/models/screenshot_models.dart';

class InvalidScreenshotException implements Exception {
  const InvalidScreenshotException(this.message);
  final String message;

  @override
  String toString() => message;
}

class ScreenshotTooLargeException extends InvalidScreenshotException {
  const ScreenshotTooLargeException(super.message);
}

const Map<String, String> _formatToMime = {
  'PNG': 'image/png',
  'JPEG': 'image/jpeg',
  'WEBP': 'image/webp',
};

const Set<String> _allowedExtensions = {'.png', '.jpg', '.jpeg', '.webp'};

const Map<String, String> _extToFormat = {
  '.png': 'PNG',
  '.jpg': 'JPEG',
  '.jpeg': 'JPEG',
  '.webp': 'WEBP',
};

const Map<String, String> _mimeToFormat = {
  'image/png': 'PNG',
  'image/jpeg': 'JPEG',
  'image/jpg': 'JPEG',
  'image/webp': 'WEBP',
};

/// Validates an uploaded screenshot strictly in memory:
/// - Size limit
/// - Extension & MIME agreement with magic bytes
/// - Explicit blocklist for GIF, PDF, EXE/ELF, SVG/XML/HTML
/// - Dimension & pixel-count bomb defense
/// - Structural decode & single-frame verification
ScreenshotMetadata validateScreenshotBytes(
  Uint8List data, {
  String? filename,
  String? declaredContentType,
  required int maxBytes,
  required int maxDimension,
  required int maxPixels,
}) {
  if (data.isEmpty) {
    throw const InvalidScreenshotException('The uploaded file is empty.');
  }
  if (data.length > maxBytes) {
    final limitMb = (maxBytes / (1024 * 1024)).toStringAsFixed(1);
    throw ScreenshotTooLargeException(
      'Uploaded image exceeds the maximum allowed size of $limitMb MB.',
    );
  }

  String? extFormat;
  if (filename != null && filename.trim().isNotEmpty) {
    final lower = filename.trim().toLowerCase();
    final dot = lower.lastIndexOf('.');
    if (dot >= 0) {
      final ext = lower.substring(dot);
      if (!_allowedExtensions.contains(ext)) {
        throw InvalidScreenshotException(
          "Unsupported file extension '$ext'. Only PNG, JPG, JPEG, and WebP images are allowed.",
        );
      }
      extFormat = _extToFormat[ext];
    }
  }

  String? mimeFormat;
  final declaredMime =
      (declaredContentType ?? '').split(';').first.trim().toLowerCase();
  if (declaredMime.isNotEmpty && declaredMime != 'application/octet-stream') {
    mimeFormat = _mimeToFormat[declaredMime];
    if (mimeFormat == null) {
      throw InvalidScreenshotException(
        "Unsupported file type '$declaredMime'. Only PNG, JPG, JPEG, and WebP images are allowed.",
      );
    }
  }

  _rejectDisallowedMagic(data);
  final magicFormat = _detectMagicFormat(data);
  if (magicFormat == null) {
    throw const InvalidScreenshotException(
      'File content is not a valid PNG, JPEG, or WebP image.',
    );
  }

  if (mimeFormat != null && mimeFormat != magicFormat) {
    throw const InvalidScreenshotException(
      'Declared MIME type does not match the actual image content.',
    );
  }
  if (extFormat != null && extFormat != magicFormat) {
    throw const InvalidScreenshotException(
      'File extension does not match the actual image content.',
    );
  }

  // Decode header/pixels safely in memory (checks dimensions & corruption).
  final img.Image? decoded;
  try {
    decoded = img.decodeImage(data);
  } catch (_) {
    throw const InvalidScreenshotException(
      'The uploaded image is corrupted or cannot be decoded safely.',
    );
  }
  if (decoded == null) {
    throw const InvalidScreenshotException(
      'The uploaded image is corrupted or cannot be decoded safely.',
    );
  }
  if (decoded.numFrames > 1) {
    throw const InvalidScreenshotException(
      'Animated or multi-frame images are not supported. Upload a single static screenshot.',
    );
  }
  final width = decoded.width;
  final height = decoded.height;
  if (width <= 0 || height <= 0) {
    throw const InvalidScreenshotException('Image has invalid dimensions.');
  }
  if (width > maxDimension || height > maxDimension) {
    throw InvalidScreenshotException(
      'Image dimensions (${width}x$height) exceed the maximum allowed ${maxDimension}x$maxDimension pixels.',
    );
  }
  if (width * height > maxPixels) {
    throw InvalidScreenshotException(
      'Image pixel count exceeds the maximum allowed $maxPixels pixels.',
    );
  }

  return ScreenshotMetadata(
    format: magicFormat,
    mimeType: _formatToMime[magicFormat]!,
    width: width,
    height: height,
    sizeBytes: data.length,
  );
}

String? _detectMagicFormat(Uint8List data) {
  if (data.length >= 8 &&
      data[0] == 0x89 &&
      data[1] == 0x50 &&
      data[2] == 0x4E &&
      data[3] == 0x47 &&
      data[4] == 0x0D &&
      data[5] == 0x0A &&
      data[6] == 0x1A &&
      data[7] == 0x0A) {
    return 'PNG';
  }
  if (data.length >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF) {
    return 'JPEG';
  }
  if (data.length >= 12 &&
      data[0] == 0x52 &&
      data[1] == 0x49 &&
      data[2] == 0x46 &&
      data[3] == 0x46 &&
      data[8] == 0x57 &&
      data[9] == 0x45 &&
      data[10] == 0x42 &&
      data[11] == 0x50) {
    return 'WEBP';
  }
  return null;
}

void _rejectDisallowedMagic(Uint8List data) {
  final headLen = data.length < 512 ? data.length : 512;
  final headStr = latin1.decode(Uint8List.sublistView(data, 0, headLen));
  final lower = headStr.trimLeft().toLowerCase();

  if (headStr.startsWith('GIF87a') || headStr.startsWith('GIF89a')) {
    throw const InvalidScreenshotException(
      'GIF images are not supported. Upload PNG, JPG, JPEG, or WebP.',
    );
  }
  if (headStr.startsWith('%PDF-')) {
    throw const InvalidScreenshotException(
      'PDF documents are not supported. Upload a PNG, JPG, JPEG, or WebP screenshot.',
    );
  }
  if (headStr.startsWith('MZ') ||
      (data.length >= 4 &&
          data[0] == 0x7F &&
          data[1] == 0x45 &&
          data[2] == 0x4C &&
          data[3] == 0x46)) {
    throw const InvalidScreenshotException(
      'Executable or binary files are not allowed.',
    );
  }
  if (lower.startsWith('<svg') ||
      lower.startsWith('<?xml') ||
      lower.startsWith('<!doctype html') ||
      lower.startsWith('<html') ||
      lower.startsWith('<script')) {
    throw const InvalidScreenshotException(
      'SVG, XML, and HTML files are not allowed for security reasons.',
    );
  }
}
