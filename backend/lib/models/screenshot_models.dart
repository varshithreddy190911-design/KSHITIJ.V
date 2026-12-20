import 'package:kshitij_v_backend/models/crowdshield_models.dart';
import 'package:kshitij_v_backend/models/scan_models.dart';

class ScreenshotMetadata {
  const ScreenshotMetadata({
    required this.format,
    required this.mimeType,
    required this.width,
    required this.height,
    required this.sizeBytes,
  });

  final String format; // PNG | JPEG | WEBP
  final String mimeType;
  final int width;
  final int height;
  final int sizeBytes;

  Map<String, Object?> toJson() => {
        'format': format,
        'mime_type': mimeType,
        'width': width,
        'height': height,
        'size_bytes': sizeBytes,
      };
}

class OcrResult {
  const OcrResult({
    required this.extractedText,
    required this.characterCount,
    required this.engine,
    required this.languageRequested,
    required this.languageUsed,
    required this.ocrSucceeded,
    this.warnings = const [],
  });

  final String extractedText;
  final int characterCount;
  final String engine;
  final String languageRequested;
  final String languageUsed;
  final bool ocrSucceeded;
  final List<String> warnings;

  Map<String, Object?> toJson() => {
        'extracted_text': extractedText,
        'character_count': characterCount,
        'engine': engine,
        'language_requested': languageRequested,
        'language_used': languageUsed,
        'ocr_succeeded': ocrSucceeded,
        'warnings': warnings,
      };
}

class ScreenshotScanResponse {
  const ScreenshotScanResponse({
    this.analysisSource = 'ocr_extracted_text',
    this.externalAiUsed = false,
    required this.screenshot,
    required this.ocr,
    this.analysis,
    this.crowdShieldContribution,
    this.retentionNotice =
        'Your screenshot was processed in memory only and immediately discarded. '
        'The original image is never stored, logged, or sent to third-party OCR or AI services.',
  });

  final String analysisSource;
  final bool externalAiUsed;
  final ScreenshotMetadata screenshot;
  final OcrResult ocr;
  final ScanResponse? analysis;
  final CrowdShieldContributionResult? crowdShieldContribution;
  final String retentionNotice;

  Map<String, Object?> toJson() => {
        'analysis_source': analysisSource,
        'external_ai_used': externalAiUsed,
        'screenshot': screenshot.toJson(),
        'ocr': ocr.toJson(),
        'analysis': analysis?.toJson(),
        'crowdshield_contribution': crowdShieldContribution?.toJson(),
        'retention_notice': retentionNotice,
      };
}
