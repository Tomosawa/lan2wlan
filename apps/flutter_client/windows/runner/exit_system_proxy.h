#ifndef RUNNER_EXIT_SYSTEM_PROXY_H_
#define RUNNER_EXIT_SYSTEM_PROXY_H_

#include <flutter/binary_messenger.h>
#include <flutter/method_channel.h>
#include <flutter/standard_method_codec.h>
#include <windows.h>

#include <memory>

class ExitSystemProxy {
 public:
  explicit ExitSystemProxy(flutter::BinaryMessenger* messenger);
  ~ExitSystemProxy();

 private:
  HANDLE owner_ = nullptr;
  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>> channel_;
};

#endif  // RUNNER_EXIT_SYSTEM_PROXY_H_
