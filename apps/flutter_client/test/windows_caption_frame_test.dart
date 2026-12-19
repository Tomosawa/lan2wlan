import 'dart:io';

import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:p2wlan_flutter_client/shared/widgets/windows_window_controls.dart';

void main() {
  testWidgets(
    'the Windows caption drags over the workspace and keeps buttons interactive',
    (tester) async {
      const channel = MethodChannel('window_manager');
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      final calls = <String>[];
      messenger.setMockMethodCallHandler(channel, (call) async {
        calls.add(call.method);
        return switch (call.method) {
          'isMaximized' || 'isFullScreen' => false,
          _ => null,
        };
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));

      await tester.pumpWidget(
        const MaterialApp(
          home: WindowsCaptionFrame(child: ColoredBox(color: Colors.white)),
        ),
      );
      final drag = tester.getRect(
        find.byKey(const Key('windows-title-drag-region')),
      );
      final screen = tester.getRect(find.byType(WindowsCaptionFrame));
      expect(drag.left, screen.left);
      expect(drag.right, screen.right - WindowsWindowControls.width);
      await tester.dragFrom(drag.center, const Offset(80, 0));
      await tester.pump();
      expect(calls, contains('startDragging'));

      if (Platform.isWindows) {
        final controls = tester.getRect(
          find.byKey(const Key('windows-window-controls')),
        );
        expect(drag.right, controls.left);
        await tester.tapAt(Offset(controls.left + 23, controls.center.dy));
        expect(calls, contains('minimize'));
      }
      await tester.pump(kDoubleTapTimeout);
    },
  );
}
