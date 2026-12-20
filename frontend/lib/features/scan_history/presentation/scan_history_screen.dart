import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:intl/intl.dart';
import 'package:kshitij_v/app/theme/app_tokens.dart';
import 'package:kshitij_v/core/providers/app_providers.dart';
import 'package:kshitij_v/shared/widgets/brand_widgets.dart';

class ScanHistoryScreen extends ConsumerStatefulWidget {
  const ScanHistoryScreen({super.key});

  @override
  ConsumerState<ScanHistoryScreen> createState() => _ScanHistoryScreenState();
}

class _ScanHistoryScreenState extends ConsumerState<ScanHistoryScreen> {
  String _query = '';
  String _filterType = 'all';

  @override
  Widget build(BuildContext context) {
    final all = ref.watch(scanHistoryProvider);
    final filtered = all.where((e) {
      if (_filterType != 'all' && e.scanType != _filterType) return false;
      if (_query.isNotEmpty) {
        final q = _query.toLowerCase();
        return e.summary.toLowerCase().contains(q) ||
            e.riskLabel.toLowerCase().contains(q) ||
            e.indicators.any((i) => i.toLowerCase().contains(q));
      }
      return true;
    }).toList();

    return Scaffold(
      appBar: AppBar(
        title: const Text('Scan History'),
        actions: [
          if (all.isNotEmpty)
            IconButton(
              tooltip: 'Clear all history',
              onPressed: () async {
                final ok = await showDialog<bool>(
                  context: context,
                  builder: (ctx) => AlertDialog(
                    title: const Text('Clear scan history?'),
                    content: const Text(
                      'All saved metadata records on this device will be permanently deleted.',
                    ),
                    actions: [
                      TextButton(
                          onPressed: () => Navigator.pop(ctx, false),
                          child: const Text('Cancel')),
                      FilledButton(
                          onPressed: () => Navigator.pop(ctx, true),
                          child: const Text('Clear All')),
                    ],
                  ),
                );
                if (ok == true) {
                  await ref.read(scanHistoryProvider.notifier).clearAll();
                }
              },
              icon: const Icon(Icons.delete_sweep_outlined),
            ),
        ],
      ),
      body: Padding(
        padding: const EdgeInsets.all(20),
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 900),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                TextField(
                  decoration: const InputDecoration(
                    hintText: 'Search indicators, summary, or risk label...',
                    prefixIcon: Icon(Icons.search_rounded),
                  ),
                  onChanged: (v) => setState(() => _query = v.trim()),
                ),
                const SizedBox(height: 12),
                Wrap(
                  spacing: 8,
                  children: [
                    for (final f in const ['all', 'url', 'message', 'screenshot'])
                      ChoiceChip(
                        label: Text(f.toUpperCase()),
                        selected: _filterType == f,
                        onSelected: (_) => setState(() => _filterType = f),
                      ),
                  ],
                ),
                const SizedBox(height: 12),
                const Text(
                  'Privacy Guarantee: Only minimal risk metadata is stored here — zero raw messages and zero screenshots.',
                  style: TextStyle(fontSize: 12, color: AppTokens.cyberCyan),
                ),
                const SizedBox(height: 12),
                Expanded(
                  child: filtered.isEmpty
                      ? EmptyStateView(
                          icon: Icons.history_rounded,
                          title: all.isEmpty
                              ? 'No saved scans yet'
                              : 'No matching history items',
                          subtitle: all.isEmpty
                              ? 'Opt in when scanning a URL, message, or screenshot to save minimal risk metadata privately.'
                              : 'Try clearing your search or changing the type filter.',
                          action: FilledButton(
                            onPressed: () => context.go('/message-scanner'),
                            child: const Text('Start a Scan'),
                          ),
                        )
                      : ListView.separated(
                          itemCount: filtered.length,
                          separatorBuilder: (_, __) => const SizedBox(height: 10),
                          itemBuilder: (context, i) {
                            final item = filtered[i];
                            final dateStr = DateFormat('MMM d, HH:mm')
                                .format(item.createdAt.toLocal());
                            return Card(
                              child: ListTile(
                                contentPadding: const EdgeInsets.symmetric(
                                  horizontal: 16,
                                  vertical: 8,
                                ),
                                leading: CircleAvatar(
                                  backgroundColor: AppTokens.riskColor(item.riskLevel)
                                      .withValues(alpha: 0.14),
                                  child: Icon(
                                    item.scanType == 'url'
                                        ? Icons.link_rounded
                                        : item.scanType == 'screenshot'
                                            ? Icons.document_scanner_rounded
                                            : Icons.chat_bubble_outline_rounded,
                                    color: AppTokens.riskColor(item.riskLevel),
                                    size: 20,
                                  ),
                                ),
                                title: Text(
                                  '${item.riskLabel} • Score ${item.riskScore}',
                                  style: const TextStyle(fontWeight: FontWeight.w700),
                                ),
                                subtitle: Text(
                                  '${item.scanType.toUpperCase()} • $dateStr${item.isOffline ? " • Offline" : ""}\n${item.summary}',
                                  maxLines: 2,
                                  overflow: TextOverflow.ellipsis,
                                ),
                                trailing: IconButton(
                                  icon: const Icon(Icons.delete_outline_rounded),
                                  onPressed: () => ref
                                      .read(scanHistoryProvider.notifier)
                                      .removeById(item.id),
                                ),
                                onTap: () {
                                  ref.read(latestScanResultProvider.notifier).state =
                                      item.toScanResult();
                                  context.push('/results');
                                },
                              ),
                            );
                          },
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
