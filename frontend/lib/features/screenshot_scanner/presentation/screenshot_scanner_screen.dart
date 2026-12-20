import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:kshitij_v/app/theme/app_tokens.dart';
import 'package:kshitij_v/core/providers/app_providers.dart';

class ScreenshotScannerScreen extends ConsumerStatefulWidget {
  const ScreenshotScannerScreen({super.key});

  @override
  ConsumerState<ScreenshotScannerScreen> createState() =>
      _ScreenshotScannerScreenState();
}

class _ScreenshotScannerScreenState
    extends ConsumerState<ScreenshotScannerScreen> {
  Uint8List? _imageBytes;
  String? _filename;
  bool _loading = false;
  bool _saveToHistory = false;
  String? _error;

  static const int _maxBytes = 5 * 1024 * 1024;

  Future<void> _pickImage() async {
    setState(() => _error = null);
    final res = await FilePicker.platform.pickFiles(
      type: FileType.custom,
      allowedExtensions: const ['png', 'jpg', 'jpeg', 'webp'],
      withData: true,
    );
    if (res == null || res.files.isEmpty) return;
    final file = res.files.first;
    final bytes = file.bytes;
    if (bytes == null || bytes.isEmpty) {
      setState(() => _error = 'Could not read image bytes in memory.');
      return;
    }
    if (bytes.length > _maxBytes) {
      setState(() => _error = 'Image exceeds the 5.0 MB limit.');
      return;
    }
    setState(() {
      _imageBytes = bytes;
      _filename = file.name;
    });
  }

  void _removeImage() {
    if (_imageBytes != null) {
      _imageBytes!.fillRange(0, _imageBytes!.length, 0);
    }
    setState(() {
      _imageBytes = null;
      _filename = null;
      _error = null;
    });
  }

  Future<void> _analyze() async {
    if (_imageBytes == null || _filename == null) return;
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final prefs = ref.read(privacyPrefsProvider);
      final res = await ref.read(apiClientProvider).scanScreenshot(
            bytes: _imageBytes!,
            filename: _filename!,
            language: prefs.language,
          );
      // Clear raw screenshot bytes from memory immediately after OCR completes.
      _removeImage();

      if (!res.ocrSucceeded || res.analysis == null) {
        setState(() => _error = res.warnings.isNotEmpty
            ? res.warnings.join(' ')
            : 'No readable text could be extracted from the screenshot.');
        return;
      }
      if (_saveToHistory) {
        await ref.read(scanHistoryProvider.notifier).addFromResult(res.analysis!);
      }
      ref.read(latestScanResultProvider.notifier).state = res.analysis;
      if (mounted) context.push('/results');
    } catch (e) {
      setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Screenshot Phishing Scanner')),
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(20),
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 760),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(22),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        Text('Scan a Suspicious Screenshot',
                            style: Theme.of(context).textTheme.titleLarge),
                        const SizedBox(height: 6),
                        const Text(
                          'Processed strictly in memory via local stdin/stdout OCR. Screenshots are NEVER stored, logged, or sent to third-party OCR/AI services.',
                          style: TextStyle(fontSize: 12.5, color: AppTokens.cyberCyan),
                        ),
                        const SizedBox(height: 18),
                        if (_imageBytes == null)
                          InkWell(
                            onTap: _pickImage,
                            borderRadius: BorderRadius.circular(AppTokens.rLg),
                            child: Container(
                              height: 200,
                              decoration: BoxDecoration(
                                borderRadius: BorderRadius.circular(AppTokens.rLg),
                                border: Border.all(
                                  color: AppTokens.electricBlue.withValues(alpha: 0.45),
                                  width: 1.5,
                                ),
                                color: AppTokens.electricBlue.withValues(alpha: 0.05),
                              ),
                              child: Column(
                                mainAxisAlignment: MainAxisAlignment.center,
                                children: [
                                  const Icon(Icons.upload_file_rounded,
                                      size: 42, color: AppTokens.cyberCyan),
                                  const SizedBox(height: 12),
                                  Text('Select PNG, JPG, JPEG, or WebP Screenshot',
                                      style: Theme.of(context).textTheme.titleSmall),
                                  const SizedBox(height: 4),
                                  Text('Max 5 MB • In-memory only',
                                      style: Theme.of(context).textTheme.bodySmall),
                                ],
                              ),
                            ),
                          )
                        else ...[
                          ClipRRect(
                            borderRadius: BorderRadius.circular(AppTokens.rMd),
                            child: Container(
                              constraints: const BoxConstraints(maxHeight: 320),
                              color: Colors.black,
                              child: Image.memory(_imageBytes!, fit: BoxFit.contain),
                            ),
                          ),
                          const SizedBox(height: 10),
                          Row(
                            mainAxisAlignment: MainAxisAlignment.spaceBetween,
                            children: [
                              Expanded(
                                child: Text(
                                  '$_filename (${(_imageBytes!.length / 1024).toStringAsFixed(1)} KB)',
                                  overflow: TextOverflow.ellipsis,
                                  style: Theme.of(context).textTheme.bodySmall,
                                ),
                              ),
                              TextButton.icon(
                                onPressed: _removeImage,
                                icon: const Icon(Icons.close_rounded, size: 16),
                                label: const Text('Remove'),
                              ),
                            ],
                          ),
                        ],
                        if (_error != null) ...[
                          const SizedBox(height: 12),
                          Text(
                            _error!,
                            style: const TextStyle(color: AppTokens.riskCritical),
                          ),
                        ],
                        const SizedBox(height: 10),
                        CheckboxListTile(
                          contentPadding: EdgeInsets.zero,
                          value: _saveToHistory,
                          onChanged: (v) => setState(() => _saveToHistory = v ?? false),
                          title: const Text('Save minimal risk metadata (never the image)'),
                        ),
                        const SizedBox(height: 12),
                        FilledButton.icon(
                          onPressed: (_imageBytes == null || _loading) ? null : _analyze,
                          icon: _loading
                              ? const SizedBox(
                                  width: 18,
                                  height: 18,
                                  child: CircularProgressIndicator(
                                    strokeWidth: 2,
                                    color: Colors.white,
                                  ),
                                )
                              : const Icon(Icons.document_scanner_rounded),
                          label: Text(_loading
                              ? 'Extracting text locally...'
                              : 'Analyze Screenshot'),
                        ),
                      ],
                    ),
                  ),
                ),
                const SizedBox(height: 14),
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(16),
                    child: Row(
                      children: [
                        const Icon(Icons.info_outline_rounded, color: AppTokens.cyberCyan),
                        const SizedBox(width: 12),
                        Expanded(
                          child: Text(
                            'If your local backend OCR server is offline, you can paste visible message text directly into the Message Scanner for instant offline analysis.',
                            style: Theme.of(context).textTheme.bodySmall,
                          ),
                        ),
                        TextButton(
                          onPressed: () => context.go('/message-scanner'),
                          child: const Text('Open'),
                        ),
                      ],
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
