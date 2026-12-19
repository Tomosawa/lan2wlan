import 'dart:io';

import 'package:flutter/services.dart';

class ExitSystemProxy {
  static const _channel = MethodChannel('lan2wlan/exit_proxy');

  static bool get supported => Platform.isWindows;

  static Future<bool> apply(int port) => _invoke('apply', port);
  static Future<bool> restore() async => !supported || await _invoke('restore');
  static Future<bool> isManaged() => _invoke('isManaged');

  static Future<bool> _invoke(String method, [int? port]) async {
    if (!supported) return false;
    try {
      return await _channel.invokeMethod<bool>(method, port) ?? false;
    } on PlatformException {
      return false;
    } on MissingPluginException {
      return false;
    }
  }
}
