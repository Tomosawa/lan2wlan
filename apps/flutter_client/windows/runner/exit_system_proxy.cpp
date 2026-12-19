#include "exit_system_proxy.h"

#include <wininet.h>

#include <array>
#include <cwchar>
#include <string>

namespace {

constexpr wchar_t kBackupKey[] = L"Software\\lan2wlan";
constexpr wchar_t kBackupValue[] = L"ExitProxyBackupV1";
constexpr DWORD kManual = PROXY_TYPE_PROXY;
constexpr size_t kMaxSetting = 1024;

struct Settings {
  DWORD flags = 0;
  wchar_t proxy[kMaxSetting]{};
  wchar_t bypass[kMaxSetting]{};
  wchar_t script[kMaxSetting]{};
};

struct Backup {
  DWORD port = 0;
  Settings previous{};
};

std::wstring Address(DWORD port) {
  return L"127.0.0.1:" + std::to_wstring(port);
}

void InitializeOptions(std::array<INTERNET_PER_CONN_OPTIONW, 4>& options) {
  options[0].dwOption = INTERNET_PER_CONN_FLAGS;
  options[1].dwOption = INTERNET_PER_CONN_PROXY_SERVER;
  options[2].dwOption = INTERNET_PER_CONN_PROXY_BYPASS;
  options[3].dwOption = INTERNET_PER_CONN_AUTOCONFIG_URL;
}

bool CopySetting(wchar_t (&out)[kMaxSetting], const wchar_t* input) {
  if (!input) return true;
  const size_t length = wcsnlen_s(input, kMaxSetting);
  if (length == kMaxSetting) return false;
  std::wmemcpy(out, input, length + 1);
  return true;
}

bool ReadSettings(Settings& settings) {
  std::array<INTERNET_PER_CONN_OPTIONW, 4> options{};
  InitializeOptions(options);
  INTERNET_PER_CONN_OPTION_LISTW list{
      sizeof(list), nullptr, static_cast<DWORD>(options.size()), 0, options.data()};
  DWORD bytes = sizeof(list);
  const bool queried =
      InternetQueryOptionW(nullptr, INTERNET_OPTION_PER_CONNECTION_OPTION, &list, &bytes);
  settings.flags = options[0].Value.dwValue;
  const bool copied = CopySetting(settings.proxy, options[1].Value.pszValue) &&
                      CopySetting(settings.bypass, options[2].Value.pszValue) &&
                      CopySetting(settings.script, options[3].Value.pszValue);
  for (size_t i = 1; i < options.size(); ++i) {
    if (options[i].Value.pszValue) GlobalFree(options[i].Value.pszValue);
  }
  return queried && copied;
}

bool WriteSettings(Settings& settings) {
  std::array<INTERNET_PER_CONN_OPTIONW, 4> options{};
  InitializeOptions(options);
  options[0].Value.dwValue = settings.flags;
  options[1].Value.pszValue = settings.proxy;
  options[2].Value.pszValue = settings.bypass;
  options[3].Value.pszValue = settings.script;
  INTERNET_PER_CONN_OPTION_LISTW list{
      sizeof(list), nullptr, static_cast<DWORD>(options.size()), 0, options.data()};
  if (!InternetSetOptionW(nullptr, INTERNET_OPTION_PER_CONNECTION_OPTION, &list,
                          sizeof(list))) return false;
  InternetSetOptionW(nullptr, INTERNET_OPTION_SETTINGS_CHANGED, nullptr, 0);
  InternetSetOptionW(nullptr, INTERNET_OPTION_REFRESH, nullptr, 0);
  return true;
}

bool IsCurrent(const Settings& settings, DWORD port) {
  return (settings.flags == kManual || settings.flags == (kManual | PROXY_TYPE_DIRECT)) &&
         settings.bypass[0] == L'\0' && settings.script[0] == L'\0' &&
         Address(port) == settings.proxy;
}

LSTATUS ReadBackup(Backup& backup) {
  DWORD bytes = sizeof(backup);
  const auto result = RegGetValueW(HKEY_CURRENT_USER, kBackupKey, kBackupValue,
                                   RRF_RT_REG_BINARY, nullptr, &backup, &bytes);
  if (result != ERROR_SUCCESS) return result;
  if (bytes != sizeof(backup) || backup.port == 0 || backup.port > 65535 ||
      backup.previous.proxy[kMaxSetting - 1] != L'\0' ||
      backup.previous.bypass[kMaxSetting - 1] != L'\0' ||
      backup.previous.script[kMaxSetting - 1] != L'\0') return ERROR_INVALID_DATA;
  return ERROR_SUCCESS;
}

bool SaveBackup(const Backup& backup) {
  HKEY key;
  if (RegCreateKeyExW(HKEY_CURRENT_USER, kBackupKey, 0, nullptr, 0, KEY_SET_VALUE,
                       nullptr, &key, nullptr) != ERROR_SUCCESS) return false;
  const auto result = RegSetValueExW(key, kBackupValue, 0, REG_BINARY,
                                    reinterpret_cast<const BYTE*>(&backup), sizeof(backup));
  RegCloseKey(key);
  return result == ERROR_SUCCESS;
}

bool Restore() {
  Backup backup;
  const auto read = ReadBackup(backup);
  if (read == ERROR_FILE_NOT_FOUND) return true;
  if (read != ERROR_SUCCESS) return false;
  Settings current;
  if (!ReadSettings(current)) return false;
  if (IsCurrent(current, backup.port) && !WriteSettings(backup.previous)) {
    return false;
  }
  return RegDeleteKeyValueW(HKEY_CURRENT_USER, kBackupKey, kBackupValue) == ERROR_SUCCESS;
}

bool Apply(DWORD port) {
  Backup backup;
  const auto read = ReadBackup(backup);
  Settings current;
  if (!ReadSettings(current)) return false;
  if (read == ERROR_SUCCESS && IsCurrent(current, backup.port)) {
    return backup.port == port;
  }
  if (read != ERROR_FILE_NOT_FOUND && read != ERROR_SUCCESS) return false;
  Settings next;
  next.flags = kManual;
  if (!CopySetting(next.proxy, Address(port).c_str())) return false;
  if (!SaveBackup(Backup{port, current})) return false;
  if (WriteSettings(next) && ReadSettings(current) && IsCurrent(current, port)) return true;
  Restore();
  return false;
}

}  // namespace

ExitSystemProxy::ExitSystemProxy(flutter::BinaryMessenger* messenger) {
  auto mutex = CreateMutexW(nullptr, TRUE, L"Local\\lan2wlan.ExitSystemProxy.V1");
  if (mutex && GetLastError() == ERROR_ALREADY_EXISTS) {
    CloseHandle(mutex);
    mutex = nullptr;
  }
  owner_ = mutex;
  if (owner_) Restore();
  channel_ = std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
      messenger, "lan2wlan/exit_proxy", &flutter::StandardMethodCodec::GetInstance());
  channel_->SetMethodCallHandler([this](const auto& call, auto result) {
    if (!owner_) {
      result->Error("exit_proxy_owned");
      return;
    }
    if (call.method_name() == "restore") {
      result->Success(flutter::EncodableValue(Restore()));
      return;
    }
    if (call.method_name() == "isManaged") {
      Settings current;
      Backup backup;
      result->Success(flutter::EncodableValue(
          ReadBackup(backup) == ERROR_SUCCESS && ReadSettings(current) &&
          IsCurrent(current, backup.port)));
      return;
    }
    if (call.method_name() == "apply" || call.method_name() == "isActive") {
      const auto* port = call.arguments() ? std::get_if<int32_t>(call.arguments()) : nullptr;
      if (!port || *port <= 0 || *port > 65535) {
        result->Error("exit_proxy_invalid_port");
        return;
      }
      Settings current;
      Backup backup;
      const bool success = call.method_name() == "apply"
          ? Apply(*port)
          : ReadBackup(backup) == ERROR_SUCCESS && backup.port == static_cast<DWORD>(*port) &&
            ReadSettings(current) && IsCurrent(current, *port);
      result->Success(flutter::EncodableValue(success));
      return;
    }
    result->NotImplemented();
  });
}

ExitSystemProxy::~ExitSystemProxy() {
  if (channel_) channel_->SetMethodCallHandler(nullptr);
  if (owner_) {
    Restore();
    ReleaseMutex(owner_);
    CloseHandle(owner_);
  }
}
