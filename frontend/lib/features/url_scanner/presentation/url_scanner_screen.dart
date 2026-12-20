import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:kshitij_v/app/theme/app_tokens.dart';
import 'package:kshitij_v/core/providers/app_providers.dart';
import 'package:kshitij_v/shared/widgets/brand_widgets.dart';

class UrlScannerScreen extends ConsumerStatefulWidget {
  const UrlScannerScreen({super.key});

  @override
  ConsumerState<UrlScannerScreen> createState() => _UrlScannerScreenState();
}

class _UrlScannerScreenState extends ConsumerState<UrlScannerScreen> {
  final _urlCtrl = TextEditingController();
  bool _externalConsent = false;
  bool _saveToHistory = false;
  bool _loading = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      _saveToHistory = ref.read(privacyPrefsProvider).saveHistoryDefault;
      if (mounted) setState(() {});
    });
  }

  @override
  void dispose() {
    _urlCtrl.dispose();
    super.dispose();
  }

  Future<void> _analyze() async {
    final raw = _urlCtrl.text.trim();
    if (raw.isEmpty) {
      setState(() => _error = 'Enter a URL starting with http:// or https://.');
      return;
    }
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final prefs = ref.read(privacyPrefsProvider);
      final result = await ref.read(apiClientProvider).checkUrl(
            url: raw,
            externalLookupConsent: _externalConsent,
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
    return Scaffold(
      appBar: AppBar(title: const Text('Zero-Fetch URL Scanner')),
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(20),
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 760),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                if (offlinePref) ...[
                  const OfflineBanner(
                    message: 'Offline Mode active — analyzing URL structure strictly on-device.',
                  ),
                  const SizedBox(height: 14),
                ],
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(22),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        Row(
                          children: [
                            Container(
                              padding: const EdgeInsets.all(10),
                              decoration: BoxDecoration(
                                color: AppTokens.electricBlue.withValues(alpha: 0.14),
                                borderRadius: BorderRadius.circular(12),
                              ),
                              child: const Icon(Icons.link_rounded, color: AppTokens.cyberCyan),
                            ),
                            const SizedBox(width: 12),
                            Expanded(
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Text('Inspect a Suspicious Link',
                                      style: Theme.of(context).textTheme.titleLarge),
                                  const Text(
                                    'Never opened, fetched, redirected, or DNS-resolved.',
                                    style: TextStyle(fontSize: 12.5, color: AppTokens.cyberCyan),
                                  ),
                                ],
                              ),
                            ),
                          ],
                        ),
                        const SizedBox(height: 18),
                        TextField(
                          controller: _urlCtrl,
                          keyboardType: TextInputType.url,
                          style: const TextStyle(fontFamily: 'monospace'),
                          decoration: InputDecoration(
                            labelText: 'Website URL',
                            hintText: 'https://example-login.xyz/verify',
                            prefixIcon: const Icon(Icons.language_rounded),
                            suffixIcon: _urlCtrl.text.isNotEmpty
                                ? IconButton(
                                    icon: const Icon(Icons.clear_rounded),
                                    onPressed: () => setState(() => _urlCtrl.clear()),
                                  )
                                : null,
                          ),
                          onChanged: (_) => setState(() {}),
                          onSubmitted: (_) => _analyze(),
                        ),
                        if (_error != null) ...[
                          const SizedBox(height: 12),
                          Text(
                            _error!,
                            style: const TextStyle(color: AppTokens.riskCritical, fontSize: 13),
                          ),
                        ],
                        const SizedBox(height: 12),
                        CheckboxListTile(
                          contentPadding: EdgeInsets.zero,
                          value: _saveToHistory,
                          onChanged: (v) => setState(() => _saveToHistory = v ?? false),
                          title: const Text('Save minimal risk metadata to Scan History'),
                          subtitle: const Text('Never stores raw credentials or query secrets.'),
                        ),
                        CheckboxListTile(
                          contentPadding: EdgeInsets.zero,
                          value: _externalConsent,
                          onChanged: (v) => setState(() => _externalConsent = v ?? false),
                          title: const Text('Optional: Allow external threat-intel lookup'),
                          subtitle: const Text(
                            'Disabled on server by default; internal/private IPs are always skipped.',
                          ),
                        ),
                        const SizedBox(height: 16),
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
                              : const Icon(Icons.security_rounded),
                          label: Text(_loading ? 'Inspecting safely...' : 'Analyze URL Safely'),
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
                        Text('Try Sample Phishing Patterns (Safe Offline Test)',
                            style: Theme.of(context).textTheme.titleSmall),
                        const SizedBox(height: 10),
                        Wrap(
                          spacing: 8,
                          runSpacing: 8,
                          children: [
                            for (final sample in const [
                              'http://sbi-kyc.verify-now.xyz/login?otp=1',
                              'https://xn--pypal-4ve.com/account',
                              'https://bit.ly/3xFakeKyc',
                              'http://127.0.0.1:8080/admin',
                            ])
                              ActionChip(
                                label: Text(sample, style: const TextStyle(fontSize: 11.5)),
                                onPressed: () => setState(() => _urlCtrl.text = sample),
                              ),
                          ],
                        ),
                        const SizedBox(height: 12),
                        const Text(
                          'Reminder: HTTPS only encrypts traffic in transit. Phishing websites frequently use valid HTTPS certificates.',
                          style: TextStyle(fontSize: 12, color: AppTokens.riskMedium),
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
