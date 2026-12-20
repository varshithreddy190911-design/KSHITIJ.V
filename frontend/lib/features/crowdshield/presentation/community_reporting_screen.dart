import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:kshitij_v/app/theme/app_tokens.dart';
import 'package:kshitij_v/core/providers/app_providers.dart';

class CommunityReportingScreen extends ConsumerStatefulWidget {
  const CommunityReportingScreen({super.key});

  @override
  ConsumerState<CommunityReportingScreen> createState() =>
      _CommunityReportingScreenState();
}

class _CommunityReportingScreenState
    extends ConsumerState<CommunityReportingScreen> {
  final _msgCtrl = TextEditingController();
  bool _consent = false;
  bool _loading = false;
  String? _error;
  Map<String, dynamic>? _receipt;

  @override
  void initState() {
    super.initState();
    final last = ref.read(latestScanResultProvider);
    if (last?.originalSnippet != null) {
      _msgCtrl.text = last!.originalSnippet!;
    }
  }

  @override
  void dispose() {
    _msgCtrl.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    final auth = ref.read(authProvider);
    if (!auth.isAuthenticated || auth.accessToken == null) {
      context.push('/login');
      return;
    }
    if (!_consent) {
      setState(() => _error = 'Explicit consent is required before contributing.');
      return;
    }
    final msg = _msgCtrl.text.trim();
    if (msg.isEmpty) {
      setState(() => _error = 'Enter the suspicious message text to compute an anonymized HMAC signature.');
      return;
    }
    setState(() {
      _loading = true;
      _error = null;
      _receipt = null;
    });
    try {
      final res = await ref.read(apiClientProvider).contributeToCrowdShield(
            message: msg,
            language: ref.read(privacyPrefsProvider).language,
            accessToken: auth.accessToken!,
          );
      setState(() => _receipt = res);
      ref.invalidate(crowdShieldStatsProvider);
      ref.invalidate(crowdShieldClustersProvider);
    } catch (e) {
      setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final auth = ref.watch(authProvider);
    return Scaffold(
      appBar: AppBar(title: const Text('Report to CrowdShield')),
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(20),
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 740),
            child: Card(
              child: Padding(
                padding: const EdgeInsets.all(22),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Text('Contribute Anonymized Scam Pattern',
                        style: Theme.of(context).textTheme.titleLarge),
                    const SizedBox(height: 6),
                    const Text(
                      'The backend computes an opaque keyed HMAC signature in memory and immediately discards raw text. Public visibility requires >= 2 independent users.',
                      style: TextStyle(fontSize: 12.5, color: AppTokens.cyberCyan),
                    ),
                    const SizedBox(height: 16),
                    if (!auth.isAuthenticated)
                      Container(
                        margin: const EdgeInsets.only(bottom: 14),
                        padding: const EdgeInsets.all(14),
                        decoration: BoxDecoration(
                          color: AppTokens.riskMedium.withValues(alpha: 0.12),
                          borderRadius: BorderRadius.circular(12),
                        ),
                        child: Row(
                          children: [
                            const Expanded(
                              child: Text(
                                'Sign in required to prevent spam and enforce distinct-user corroboration.',
                                style: TextStyle(fontSize: 12.5, color: AppTokens.riskMedium),
                              ),
                            ),
                            TextButton(
                              onPressed: () => context.push('/login'),
                              child: const Text('Sign In'),
                            ),
                          ],
                        ),
                      ),
                    TextField(
                      controller: _msgCtrl,
                      maxLines: 6,
                      decoration: const InputDecoration(
                        hintText: 'Paste suspicious message text (raw text is NEVER stored)...',
                      ),
                    ),
                    const SizedBox(height: 12),
                    CheckboxListTile(
                      contentPadding: EdgeInsets.zero,
                      value: _consent,
                      onChanged: (v) => setState(() => _consent = v ?? false),
                      title: const Text(
                        'I consent to contributing an anonymized HMAC pattern to CrowdShield.',
                      ),
                      subtitle: const Text(
                        'My email and raw message text will never be exposed publicly.',
                      ),
                    ),
                    if (_error != null) ...[
                      const SizedBox(height: 8),
                      Text(_error!, style: const TextStyle(color: AppTokens.riskCritical)),
                    ],
                    if (_receipt != null) ...[
                      const SizedBox(height: 12),
                      Container(
                        padding: const EdgeInsets.all(14),
                        decoration: BoxDecoration(
                          color: AppTokens.riskLow.withValues(alpha: 0.12),
                          borderRadius: BorderRadius.circular(12),
                          border: Border.all(
                            color: AppTokens.riskLow.withValues(alpha: 0.4),
                          ),
                        ),
                        child: Text(
                          _receipt!['note']?.toString() ??
                              'Anonymized pattern recorded.',
                          style: const TextStyle(color: AppTokens.riskLow, fontWeight: FontWeight.w600),
                        ),
                      ),
                    ],
                    const SizedBox(height: 16),
                    FilledButton.icon(
                      onPressed: _loading ? null : _submit,
                      icon: _loading
                          ? const SizedBox(
                              width: 18,
                              height: 18,
                              child: CircularProgressIndicator(strokeWidth: 2, color: Colors.white),
                            )
                          : const Icon(Icons.send_rounded),
                      label: Text(_loading ? 'Submitting securely...' : 'Submit Anonymized Report'),
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}
