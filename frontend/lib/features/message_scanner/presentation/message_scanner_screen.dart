import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:kshitij_v/app/theme/app_tokens.dart';
import 'package:kshitij_v/core/providers/app_providers.dart';
import 'package:kshitij_v/shared/widgets/brand_widgets.dart';

class MessageScannerScreen extends ConsumerStatefulWidget {
  const MessageScannerScreen({super.key});

  @override
  ConsumerState<MessageScannerScreen> createState() => _MessageScannerScreenState();
}

class _MessageScannerScreenState extends ConsumerState<MessageScannerScreen> {
  final _msgCtrl = TextEditingController();
  String _messageType = 'auto';
  String _language = 'en';
  bool _saveToHistory = false;
  bool _loading = false;
  String? _error;

  static const int _maxChars = 10000;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      final prefs = ref.read(privacyPrefsProvider);
      setState(() {
        _saveToHistory = prefs.saveHistoryDefault;
        _language = prefs.language;
      });
    });
  }

  @override
  void dispose() {
    _msgCtrl.dispose();
    super.dispose();
  }

  Future<void> _analyze() async {
    final msg = _msgCtrl.text.trim();
    if (msg.isEmpty) {
      setState(() => _error = 'Paste a suspicious SMS, WhatsApp, email, or message to analyze.');
      return;
    }
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final prefs = ref.read(privacyPrefsProvider);
      final result = await ref.read(apiClientProvider).scanMessage(
            message: msg,
            messageType: _messageType,
            language: _language,
            forceOffline: prefs.offlineModePreferred,
          );
      if (_saveToHistory) {
        await ref.read(scanHistoryProvider.notifier).addFromResult(result);
      }
      ref.read(latestScanResultProvider.notifier).state = result;
      if (mounted) context.push('/results');
    } catch (e) {
      setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final offlinePref = ref.watch(privacyPrefsProvider).offlineModePreferred;
    final charCount = _msgCtrl.text.length;

    return Scaffold(
      appBar: AppBar(title: const Text('Message Phishing Scanner')),
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(20),
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 800),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                if (offlinePref) ...[
                  const OfflineBanner(
                    message: 'Offline Mode active — running deterministic heuristic analysis on-device.',
                  ),
                  const SizedBox(height: 14),
                ],
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(22),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        Text('Analyze Suspicious Text',
                            style: Theme.of(context).textTheme.titleLarge),
                        const SizedBox(height: 4),
                        Text(
                          'All text is treated as untrusted data. Embedded instructions are never followed.',
                          style: Theme.of(context).textTheme.bodySmall,
                        ),
                        const SizedBox(height: 16),
                        Wrap(
                          spacing: 12,
                          runSpacing: 12,
                          children: [
                            SizedBox(
                              width: 220,
                              child: DropdownButtonFormField<String>(
                                isExpanded: true,
                                initialValue: _messageType,
                                decoration: const InputDecoration(labelText: 'Source channel'),
                                items: const [
                                  DropdownMenuItem(value: 'auto', child: Text('Auto-detect', overflow: TextOverflow.ellipsis)),
                                  DropdownMenuItem(value: 'sms', child: Text('SMS', overflow: TextOverflow.ellipsis)),
                                  DropdownMenuItem(value: 'whatsapp', child: Text('WhatsApp', overflow: TextOverflow.ellipsis)),
                                  DropdownMenuItem(value: 'email', child: Text('Email', overflow: TextOverflow.ellipsis)),
                                  DropdownMenuItem(value: 'job_offer', child: Text('Job offer', overflow: TextOverflow.ellipsis)),
                                  DropdownMenuItem(value: 'payment_request', child: Text('Payment request', overflow: TextOverflow.ellipsis)),
                                  DropdownMenuItem(value: 'bank_kyc', child: Text('Bank / KYC', overflow: TextOverflow.ellipsis)),
                                  DropdownMenuItem(value: 'other', child: Text('Other', overflow: TextOverflow.ellipsis)),
                                ],
                                onChanged: (v) => setState(() => _messageType = v ?? 'auto'),
                              ),
                            ),
                            SizedBox(
                              width: 190,
                              child: DropdownButtonFormField<String>(
                                isExpanded: true,
                                initialValue: _language,
                                decoration: const InputDecoration(labelText: 'Language'),
                                items: const [
                                  DropdownMenuItem(value: 'en', child: Text('English', overflow: TextOverflow.ellipsis)),
                                  DropdownMenuItem(value: 'hi', child: Text('Hindi (hi)', overflow: TextOverflow.ellipsis)),
                                  DropdownMenuItem(value: 'te', child: Text('Telugu (te)', overflow: TextOverflow.ellipsis)),
                                ],
                                onChanged: (v) => setState(() => _language = v ?? 'en'),
                              ),
                            ),
                          ],
                        ),
                        const SizedBox(height: 16),
                        TextField(
                          controller: _msgCtrl,
                          maxLines: 8,
                          maxLength: _maxChars,
                          decoration: const InputDecoration(
                            hintText:
                                'Paste suspicious SMS, WhatsApp, email, or social media message here...',
                            alignLabelWithHint: true,
                          ),
                          onChanged: (_) => setState(() {}),
                        ),
                        Row(
                          mainAxisAlignment: MainAxisAlignment.spaceBetween,
                          children: [
                            Text(
                              '$charCount / $_maxChars chars',
                              style: Theme.of(context).textTheme.bodySmall,
                            ),
                            TextButton.icon(
                              onPressed: charCount == 0
                                  ? null
                                  : () => setState(() => _msgCtrl.clear()),
                              icon: const Icon(Icons.delete_outline_rounded, size: 17),
                              label: const Text('Clear'),
                            ),
                          ],
                        ),
                        if (_error != null) ...[
                          const SizedBox(height: 8),
                          Text(_error!,
                              style: const TextStyle(color: AppTokens.riskCritical)),
                        ],
                        CheckboxListTile(
                          contentPadding: EdgeInsets.zero,
                          value: _saveToHistory,
                          onChanged: (v) => setState(() => _saveToHistory = v ?? false),
                          title: const Text('Save minimal risk metadata to Scan History'),
                          subtitle: const Text('Raw message content is NOT saved in local metadata history.'),
                        ),
                        const SizedBox(height: 12),
                        FilledButton.icon(
                          onPressed: _loading ? null : _analyze,
                          icon: _loading
                              ? const SizedBox(
                                  width: 18,
                                  height: 18,
                                  child: CircularProgressIndicator(
                                    strokeWidth: 2,
                                    color: Colors.white,
                                  ),
                                )
                              : const Icon(Icons.analytics_outlined),
                          label: Text(_loading ? 'Analyzing...' : 'Analyze Message'),
                        ),
                      ],
                    ),
                  ),
                ),
                const SizedBox(height: 16),
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(18),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text('Load Safe Demo Scenarios',
                            style: Theme.of(context).textTheme.titleSmall),
                        const SizedBox(height: 10),
                        Wrap(
                          spacing: 8,
                          runSpacing: 8,
                          children: [
                            ActionChip(
                              label: const Text('Bank KYC Phish'),
                              onPressed: () => setState(() {
                                _messageType = 'bank_kyc';
                                _msgCtrl.text =
                                    'URGENT: Dear customer, your SBI account will be blocked immediately! Update your KYC within 2 hours at http://bit.ly/fakekyc or share your OTP.';
                              }),
                            ),
                            ActionChip(
                              label: const Text('Job Fee Scam'),
                              onPressed: () => setState(() {
                                _messageType = 'job_offer';
                                _msgCtrl.text =
                                    'Congratulations! Earn Rs 5000 per day like YouTube videos. Pay Rs 499 registration fee to confirm your guaranteed job. Message HR on Telegram.';
                              }),
                            ),
                            ActionChip(
                              label: const Text('Normal Message'),
                              onPressed: () => setState(() {
                                _messageType = 'whatsapp';
                                _msgCtrl.text =
                                    'Hey, are we still meeting at the college library tomorrow at 4pm to review our project slides?';
                              }),
                            ),
                          ],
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
