import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:kshitij_v/app/theme/app_tokens.dart';
import 'package:kshitij_v/core/providers/app_providers.dart';
import 'package:kshitij_v/shared/widgets/brand_widgets.dart';

class OnboardingScreen extends ConsumerStatefulWidget {
  const OnboardingScreen({super.key});

  @override
  ConsumerState<OnboardingScreen> createState() => _OnboardingScreenState();
}

class _OnboardingScreenState extends ConsumerState<OnboardingScreen> {
  final PageController _controller = PageController();
  int _page = 0;

  static const _slides = [
    (
      icon: Icons.radar_rounded,
      color: AppTokens.electricBlue,
      title: 'Inspect Before You Click',
      body:
          'Analyze suspicious URLs, SMS, WhatsApp messages, emails, and screenshots without ever opening dangerous links or uploading private photos to third parties.',
    ),
    (
      icon: Icons.hub_rounded,
      color: AppTokens.cyberCyan,
      title: 'CrowdShield Intelligence',
      body:
          'See recurring scam patterns corroborated by at least two independent users. Zero Raw Messages. Zero Screenshots. Zero Identities Exposed.',
    ),
    (
      icon: Icons.verified_user_outlined,
      color: AppTokens.riskLow,
      title: 'Honest Risk Assessments',
      body:
          'KSHITIJ.V highlights social-engineering tactics and structural red flags — and never falsely guarantees that any message or website is 100% safe.',
    ),
  ];

  Future<void> _finish() async {
    await ref.read(localStorageProvider).setOnboardingDone(true);
    if (mounted) context.go('/dashboard');
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final isLast = _page == _slides.length - 1;
    return Scaffold(
      body: SafeArea(
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 560),
            child: Padding(
              padding: const EdgeInsets.all(24),
              child: Column(
                children: [
                  Row(
                    mainAxisAlignment: MainAxisAlignment.spaceBetween,
                    children: [
                      const KshitijBrandLogo(size: 30),
                      TextButton(
                        onPressed: _finish,
                        child: const Text('Skip'),
                      ),
                    ],
                  ),
                  Expanded(
                    child: PageView.builder(
                      controller: _controller,
                      itemCount: _slides.length,
                      onPageChanged: (i) => setState(() => _page = i),
                      itemBuilder: (context, i) {
                        final s = _slides[i];
                        return Column(
                          mainAxisAlignment: MainAxisAlignment.center,
                          children: [
                            Container(
                              width: 96,
                              height: 96,
                              decoration: BoxDecoration(
                                color: s.color.withValues(alpha: 0.14),
                                borderRadius: BorderRadius.circular(28),
                                border: Border.all(
                                  color: s.color.withValues(alpha: 0.35),
                                ),
                              ),
                              child: Icon(s.icon, size: 46, color: s.color),
                            ),
                            const SizedBox(height: 28),
                            Text(
                              s.title,
                              style: Theme.of(context).textTheme.headlineMedium,
                              textAlign: TextAlign.center,
                            ),
                            const SizedBox(height: 14),
                            Text(
                              s.body,
                              style: Theme.of(context).textTheme.bodyLarge,
                              textAlign: TextAlign.center,
                            ),
                          ],
                        );
                      },
                    ),
                  ),
                  Row(
                    mainAxisAlignment: MainAxisAlignment.center,
                    children: List.generate(
                      _slides.length,
                      (i) => AnimatedContainer(
                        duration: const Duration(milliseconds: 220),
                        margin: const EdgeInsets.symmetric(horizontal: 4),
                        width: i == _page ? 24 : 8,
                        height: 8,
                        decoration: BoxDecoration(
                          color: i == _page
                              ? AppTokens.cyberCyan
                              : AppTokens.darkBorder,
                          borderRadius: BorderRadius.circular(999),
                        ),
                      ),
                    ),
                  ),
                  const SizedBox(height: 24),
                  SizedBox(
                    width: double.infinity,
                    child: FilledButton(
                      onPressed: isLast
                          ? _finish
                          : () => _controller.nextPage(
                                duration: const Duration(milliseconds: 280),
                                curve: Curves.easeOut,
                              ),
                      child: Text(isLast ? 'Launch Command Center' : 'Continue'),
                    ),
                  ),
                  const SizedBox(height: 10),
                  SizedBox(
                    width: double.infinity,
                    child: OutlinedButton(
                      onPressed: () async {
                        await ref.read(localStorageProvider).setOnboardingDone(true);
                        if (context.mounted) context.go('/login');
                      },
                      child: const Text('Sign In with Supabase Account'),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
