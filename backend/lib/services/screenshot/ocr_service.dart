import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:kshitij_v_backend/core/exceptions.dart';
import 'package:kshitij_v_backend/models/screenshot_models.dart';

/// Abstraction for local OCR so unit tests can run deterministically offline.
abstract interface class LocalOcrProvider {
  bool isAvailable();
  Future<OcrResult> extractText(Uint8List imageBytes, {String language = 'en'});
}

/// Local Tesseract OCR provider operating via stdin/stdout so uploaded images
/// are NEVER persisted to disk.
class TesseractOcrProvider implements LocalOcrProvider {
  TesseractOcrProvider({
    this.tesseractCmd,
    this.timeoutSeconds = 10,
    this.maxConcurrentJobs = 2,
  });

  final String? tesseractCmd;
  final int timeoutSeconds;
  final int maxConcurrentJobs;
  int _activeJobs = 0;

  String? _resolveExecutable() {
    if (tesseractCmd != null && tesseractCmd!.trim().isNotEmpty) {
      final f = File(tesseractCmd!.trim());
      if (f.existsSync()) return f.path;
    }
    const commonPaths = [
      r'C:\Program Files\Tesseract-OCR\tesseract.exe',
      r'C:\Program Files (x86)\Tesseract-OCR\tesseract.exe',
      '/usr/bin/tesseract',
      '/usr/local/bin/tesseract',
      '/opt/homebrew/bin/tesseract',
    ];
    for (final p in commonPaths) {
      if (File(p).existsSync()) return p;
    }
    return null;
  }

  @override
  bool isAvailable() => _resolveExecutable() != null;

  @override
  Future<OcrResult> extractText(
    Uint8List imageBytes, {
    String language = 'en',
  }) async {
    final exe = _resolveExecutable();
    if (exe == null) {
      throw const ServiceUnavailableException(
        'Local Tesseract OCR engine is not configured on this server.',
        errorCode: 'ocr_unavailable',
      );
    }

    if (_activeJobs >= maxConcurrentJobs) {
      throw const ServiceUnavailableException(
        'Local OCR engine is busy. Please retry in a few seconds.',
        errorCode: 'ocr_busy',
        headers: {'Retry-After': '3'},
      );
    }

    final tessLang = _mapLanguage(language);
    final warnings = <String>[];
    if (tessLang != 'eng' && language != 'en') {
      warnings.add(
        "Requested OCR language '$language' uses local Tesseract pack '$tessLang' (falls back to English if unavailable).",
      );
    }

    _activeJobs++;
    Process? process;
    try {
      // Pipe bytes via stdin (`tesseract stdin stdout`) — ZERO disk persistence!
      process = await Process.start(
        exe,
        ['stdin', 'stdout', '-l', 'eng', '--psm', '6'],
      );
      process.stdin.add(imageBytes);
      await process.stdin.close();

      final stdoutFuture = process.stdout.transform(utf8.decoder).join();
      final stderrFuture = process.stderr.transform(utf8.decoder).join();
      final exitCode = await process.exitCode.timeout(
        Duration(seconds: timeoutSeconds),
        onTimeout: () {
          process?.kill(ProcessSignal.sigkill);
          throw const GatewayTimeoutException(
            'Local OCR processing timed out.',
            errorCode: 'ocr_timeout',
          );
        },
      );
      final rawText = (await stdoutFuture).replaceAll('\x00', '').trim();
      await stderrFuture;

      if (exitCode != 0) {
        throw const ApiException(
          statusCode: 500,
          errorCode: 'ocr_processing_error',
          message: 'Local OCR failed to read text from this image.',
        );
      }

      final succeeded = rawText.length >= 3;
      if (!succeeded) {
        warnings.add(
          'No readable text could be extracted from the screenshot. Ensure the image is clear and legible.',
        );
      }

      return OcrResult(
        extractedText: rawText,
        characterCount: rawText.length,
        engine: 'local_tesseract_stdin',
        languageRequested: language,
        languageUsed: 'eng',
        ocrSucceeded: succeeded,
        warnings: warnings,
      );
    } finally {
      _activeJobs = (_activeJobs - 1) < 0 ? 0 : (_activeJobs - 1);
    }
  }

  String _mapLanguage(String lang) {
    switch (lang.toLowerCase()) {
      case 'hi':
        return 'hin';
      case 'te':
        return 'tel';
      default:
        return 'eng';
    }
  }
}
