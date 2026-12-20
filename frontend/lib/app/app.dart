import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:kshitij_v/app/router.dart';
import 'package:kshitij_v/app/theme/app_theme.dart';
import 'package:kshitij_v/core/constants/app_config.dart';
import 'package:kshitij_v/core/providers/app_providers.dart';

class KshitijVApp extends ConsumerStatefulWidget {
  const KshitijVApp({super.key, this.initialLocation = '/'});

  final String initialLocation;

  @override
  ConsumerState<KshitijVApp> createState() => _KshitijVAppState();
}

class _KshitijVAppState extends ConsumerState<KshitijVApp> {
  late final GoRouter _router;

  @override
  void initState() {
    super.initState();
    _router = createAppRouter(initialLocation: widget.initialLocation);
  }

  @override
  void dispose() {
    _router.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final themeMode = ref.watch(themeModeProvider);
    return MaterialApp.router(
      title: AppConfig.appName,
      debugShowCheckedModeBanner: false,
      theme: AppTheme.light,
      darkTheme: AppTheme.dark,
      themeMode: themeMode,
      routerConfig: _router,
    );
  }
}
