import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../app/app_strings.dart';
import '../../app/app_tokens.dart';
import '../../core/api/diagnostics_api.dart';
import '../../core/platform/exit_system_proxy.dart';
import '../../shared/widgets/desktop_card.dart';

class ExitPage extends StatefulWidget {
  const ExitPage({super.key, required this.api, required this.diagnosticsUrl});

  final DiagnosticsApi api;
  final String diagnosticsUrl;

  @override
  State<ExitPage> createState() => ExitPageState();
}

class ExitPageState extends State<ExitPage> {
  final _password = TextEditingController();
  List<Map<String, dynamic>> _exits = const [];
  Map<String, dynamic>? _status;
  String? _next;
  String? _failure;
  Timer? _poll;
  bool _share = false;
  bool _busy = false;
  bool _reading = false;
  bool _systemProxy = false;
  bool _tun = true;
  int _generation = 0;

  String _t(String zh, String en) => AppStringsScope.of(context).isZh ? zh : en;

  @override
  void initState() {
    super.initState();
    unawaited(refresh());
    _poll = Timer.periodic(
      const Duration(seconds: 3),
      (_) => refresh(updateCatalog: _exits.isEmpty),
    );
  }

  @override
  void dispose() {
    _poll?.cancel();
    _password.dispose();
    super.dispose();
  }

  Future<Map<String, dynamic>> _request(
    String action, {
    String? gateway,
    String? password,
    String? mode,
    String? after,
  }) => widget.api.exitRequest(
    widget.diagnosticsUrl,
    action,
    gateway: gateway,
    password: password,
    mode: mode,
    after: after,
  );

  List<Map<String, dynamic>> _entries(Object? value) =>
      value is List ? value.whereType<Map<String, dynamic>>().toList() : [];

  Future<void> refresh({bool more = false, bool updateCatalog = true}) async {
    if (_reading || _busy) return;
    _reading = true;
    final generation = _generation;
    try {
      final managed = await ExitSystemProxy.isManaged();
      if (!mounted || generation != _generation) return;
      if (_systemProxy != managed) setState(() => _systemProxy = managed);
      final status = await _request('status');
      if (!mounted || generation != _generation) return;
      final catalog = status['role'] == 'idle' && !_share && updateCatalog
          ? await _request('catalog', after: more ? _next : null)
          : null;
      if (!mounted || generation != _generation) return;
      setState(() {
        _status = status;
        if (catalog != null) {
          final entries = _entries(catalog['nodes']);
          _exits = more ? [..._exits, ...entries] : entries;
          _next = catalog['next'] as String?;
        }
        if (_failure == 'exit_status_failed') _failure = null;
      });
    } catch (_) {
      if (mounted && generation == _generation) {
        setState(() {
          _status = null;
          _exits = const [];
          _next = null;
          _failure ??= 'exit_status_failed';
        });
      }
    } finally {
      _reading = false;
    }
  }

  Future<void> _act(
    String action, {
    String? gateway,
    String? password,
    String? mode,
  }) async {
    if (_busy) return;
    _generation++;
    setState(() {
      _busy = true;
      _failure = null;
    });
    try {
      if (_systemProxy) {
        if (!await ExitSystemProxy.restore()) {
          if (mounted) setState(() => _failure = 'exit_proxy_settings');
          return;
        }
        if (mounted) setState(() => _systemProxy = false);
      }
      final status = await _request(
        action,
        gateway: gateway,
        password: password,
        mode: mode,
      );
      if (!mounted) return;
      setState(() {
        _status = status;
        if (action == 'stop') _systemProxy = false;
        if (action == 'publish') _password.clear();
      });
    } on DiagnosticsApiException catch (error) {
      if (mounted) {
        setState(() => _failure = error.reasonCode ?? 'exit_unavailable');
      }
    } catch (_) {
      if (mounted) setState(() => _failure = 'exit_unavailable');
    } finally {
      if (mounted) {
        setState(() => _busy = false);
        unawaited(refresh());
      }
    }
  }

  Future<void> _configureSystemProxy(int? port) async {
    if (_busy) return;
    _generation++;
    setState(() {
      _busy = true;
      _failure = null;
    });
    final changed = port == null
        ? await ExitSystemProxy.restore()
        : await ExitSystemProxy.apply(port);
    if (!mounted) return;
    setState(() {
      _busy = false;
      if (changed) {
        _systemProxy = port != null;
      } else {
        _failure = 'exit_proxy_settings';
      }
    });
  }

  Future<void> _connect(Map<String, dynamic> exit) async {
    final id = exit['id'];
    if (id is! String) return;
    final password = exit['requires_password'] == true
        ? await showDialog<String>(
            context: context,
            builder: (_) => const _ExitPasswordDialog(),
          )
        : '';
    if (password != null && mounted) {
      await _act(
        'connect',
        gateway: id,
        password: password,
        mode: _tun ? 'tun' : 'proxy',
      );
    }
  }

  String _phase(Object? phase) => switch (phase) {
    'ready' => _t('正在共享', 'Sharing'),
    'connected' => _t('已连接', 'Connected'),
    'connecting' => _t('正在连接', 'Connecting'),
    'reconnecting' => _t('正在重连', 'Reconnecting'),
    'proxy_unavailable' => _t('本地代理不可用', 'Local proxy unavailable'),
    'tun_unavailable' => _t('TUN 网卡不可用', 'TUN adapter unavailable'),
    'authorization_ended' ||
    'registration_changed' => _t('授权已结束', 'Authorization ended'),
    _ => _t('正在读取状态', 'Reading status'),
  };

  String _error(String? reason) => switch (reason) {
    'exit_password_incorrect' => _t(
      '密码错误，请重试。',
      'Incorrect password. Try again.',
    ),
    'exit_https_required' => _t(
      '请使用 HTTPS Control 地址登录。',
      'Sign in to Control over HTTPS.',
    ),
    'exit_relay_missing' => _t(
      '服务器尚未配置 TLS Relay。',
      'The server needs a TLS relay.',
    ),
    'exit_worker_missing' => _t('客户端缺少出口组件。', 'The exit component is missing.'),
    'exit_tun_unavailable' => _t(
      '无法设置 TUN 网卡、路由或 DNS。请检查网络扩展或现有 VPN 后重试。',
      'Could not configure TUN, routing, or DNS. Check other VPNs and retry.',
    ),
    'exit_invalid' => _t('连接密码最多 72 字节。', 'A password can be up to 72 bytes.'),
    'exit_proxy_settings' => _t(
      '无法更新 Windows 系统代理。',
      'Could not update the Windows system proxy.',
    ),
    'exit_status_failed' || 'exit_local_required' => _t(
      '无法读取出口服务。请先连接个人网络。',
      'Connect your personal network to access the exit service.',
    ),
    _ => _t('操作未完成，请刷新后重试。', 'The operation failed. Refresh and try again.'),
  };

  @override
  Widget build(BuildContext context) {
    final role = _status?['role'];
    final active = role == 'gateway' || role == 'consumer';
    return ListView(
      padding: const EdgeInsets.all(AppTokens.space24),
      children: [
        if (_busy) const LinearProgressIndicator(),
        if (_failure != null)
          ListTile(
            leading: const Icon(Icons.info_outline),
            title: Text(_error(_failure)),
            trailing: IconButton(
              tooltip: _t('刷新', 'Refresh'),
              onPressed: () => refresh(),
              icon: const Icon(Icons.refresh),
            ),
          ),
        if (active) _activeCard(role == 'gateway') else _chooseRole(),
        if (!active && _systemProxy)
          TextButton(
            onPressed: _busy ? null : () => _configureSystemProxy(null),
            child: Text(
              _t('恢复 Windows 代理设置', 'Restore Windows proxy settings'),
            ),
          ),
      ],
    );
  }

  Widget _chooseRole() => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      SegmentedButton<bool>(
        segments: [
          ButtonSegment(
            value: false,
            icon: const Icon(Icons.public),
            label: Text(_t('使用出口', 'Use an exit')),
          ),
          ButtonSegment(
            value: true,
            icon: const Icon(Icons.share_outlined),
            label: Text(_t('共享本机', 'Share this device')),
          ),
        ],
        selected: {_share},
        onSelectionChanged: _busy
            ? null
            : (value) {
                setState(() => _share = value.single);
                unawaited(refresh());
              },
      ),
      const SizedBox(height: AppTokens.space16),
      DesktopCard(
        padding: const EdgeInsets.all(AppTokens.space16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            if (_share) ...[
              Text(
                _t(
                  '连接者可以使用本机上网并访问本机局域网。',
                  'Connected devices can use this device’s internet and LAN.',
                ),
              ),
              const SizedBox(height: AppTokens.space12),
              TextField(
                controller: _password,
                obscureText: true,
                enableSuggestions: false,
                autocorrect: false,
                decoration: InputDecoration(
                  labelText: _t(
                    '连接密码（留空即向同服务器账号开放）',
                    'Optional connection password',
                  ),
                ),
              ),
              const SizedBox(height: AppTokens.space12),
              FilledButton(
                onPressed: _busy || _status == null
                    ? null
                    : () {
                        if (utf8.encode(_password.text).length > 72) {
                          setState(() => _failure = 'exit_invalid');
                          return;
                        }
                        _act('publish', password: _password.text);
                      },
                child: Text(_t('开始共享', 'Start sharing')),
              ),
            ] else ...[
              SegmentedButton<bool>(
                segments: [
                  ButtonSegment(
                    value: true,
                    label: Text(_t('全局 TUN', 'Global TUN')),
                  ),
                  ButtonSegment(
                    value: false,
                    label: Text(_t('HTTP 代理', 'HTTP proxy')),
                  ),
                ],
                selected: {_tun},
                onSelectionChanged: _busy
                    ? null
                    : (mode) => setState(() => _tun = mode.single),
              ),
              const SizedBox(height: AppTokens.space12),
              Text(
                _t('可用出口', 'Available exits'),
                style: Theme.of(context).textTheme.titleMedium,
              ),
              if (_exits.isEmpty)
                Padding(
                  padding: const EdgeInsets.only(top: AppTokens.space12),
                  child: Text(_t('暂无可用出口', 'No exits available')),
                ),
              for (final exit in _exits)
                ListTile(
                  leading: Icon(
                    exit['requires_password'] == true
                        ? Icons.lock_outline
                        : Icons.computer,
                  ),
                  title: Text(
                    (exit['name'] as String?) ?? (exit['id'] as String?) ?? '',
                  ),
                  trailing: OutlinedButton(
                    onPressed: _busy ? null : () => _connect(exit),
                    child: Text(_t('连接', 'Connect')),
                  ),
                ),
              if (_next != null)
                TextButton(
                  onPressed: () => refresh(more: true),
                  child: Text(_t('加载更多', 'Load more')),
                ),
            ],
          ],
        ),
      ),
    ],
  );

  Widget _activeCard(bool gateway) {
    final proxy = _status?['proxy_port'];
    final peers = _entries(_status?['peers'])
        .where((entry) => entry['connected'] == true);
    return DesktopCard(
      padding: const EdgeInsets.all(AppTokens.space16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            _phase(_status?['phase']),
            style: Theme.of(context).textTheme.titleMedium,
          ),
          if (gateway) ...[
            const SizedBox(height: AppTokens.space12),
            Text(_t('已连接设备', 'Connected devices')),
            if (peers.isEmpty) Text(_t('暂无设备连接', 'No devices connected')),
            for (final peer in peers)
              ListTile(
                leading: const Icon(Icons.computer),
                title: Text(peer['id'] as String),
                trailing: Text(_path(peer['direct'])),
              ),
          ] else if (_status?['mode'] == 'tun') ...[
            const SizedBox(height: AppTokens.space12),
            Text(
              _status?['phase'] == 'connected'
                  ? '${_t('全局 TUN', 'Global TUN')} · ${_path(_status?['direct'])}'
                  : _t(
                      '已接管的流量暂停，断开可恢复本机网络。',
                      'Captured traffic is paused. Disconnect to restore local routing.',
                    ),
            ),
          ] else if (proxy is int) ...[
            ListTile(
              contentPadding: EdgeInsets.zero,
              title: Text('127.0.0.1:$proxy'),
              subtitle: Text(
                _status?['phase'] == 'connected'
                    ? '${_t('HTTP 代理', 'HTTP proxy')} · ${_path(_status?['direct'])}'
                    : _t('等待出口恢复', 'Waiting for the exit'),
              ),
              trailing: IconButton(
                tooltip: _t('复制地址', 'Copy address'),
                icon: const Icon(Icons.copy),
                onPressed: () =>
                    Clipboard.setData(ClipboardData(text: '127.0.0.1:$proxy')),
              ),
            ),
            if (ExitSystemProxy.supported)
              TextButton(
                onPressed:
                    _busy || (!_systemProxy && _status?['phase'] != 'connected')
                    ? null
                    : () => _configureSystemProxy(_systemProxy ? null : proxy),
                child: Text(
                  _systemProxy
                      ? _t('恢复 Windows 代理设置', 'Restore Windows proxy settings')
                      : _t('设为 Windows 系统代理', 'Use as Windows system proxy'),
                ),
              ),
            if (!ExitSystemProxy.supported)
              Text(
                _t(
                  '在系统网络设置或应用中手动填写此地址。',
                  'Set this address in system network settings or in your app.',
                ),
              ),
          ],
          const SizedBox(height: AppTokens.space12),
          OutlinedButton(
            onPressed: _busy ? null : () => _act('stop'),
            child: Text(
              gateway ? _t('停止共享', 'Stop sharing') : _t('断开连接', 'Disconnect'),
            ),
          ),
        ],
      ),
    );
  }

  String _path(Object? direct) =>
      direct == true ? _t('直连', 'Direct') : _t('中继', 'Relay');
}

class _ExitPasswordDialog extends StatefulWidget {
  const _ExitPasswordDialog();

  @override
  State<_ExitPasswordDialog> createState() => _ExitPasswordDialogState();
}

class _ExitPasswordDialogState extends State<_ExitPasswordDialog> {
  String _password = '';

  @override
  Widget build(BuildContext context) {
    final zh = AppStringsScope.of(context).isZh;
    final allowed = _password.isNotEmpty && utf8.encode(_password).length <= 72;
    return AlertDialog(
      title: Text(zh ? '连接密码' : 'Connection password'),
      content: TextField(
        autofocus: true,
        obscureText: true,
        enableSuggestions: false,
        autocorrect: false,
        onChanged: (value) => setState(() => _password = value),
        onSubmitted: (_) {
          if (allowed) Navigator.pop(context, _password);
        },
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: Text(zh ? '取消' : 'Cancel'),
        ),
        FilledButton(
          onPressed: allowed ? () => Navigator.pop(context, _password) : null,
          child: Text(zh ? '连接' : 'Connect'),
        ),
      ],
    );
  }
}
