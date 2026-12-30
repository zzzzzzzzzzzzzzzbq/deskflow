/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
 * SPDX-FileCopyrightText: (C) 2012 - 2016, 2026 Synergy App Ltd
 * SPDX-FileCopyrightText: (C) 2002 Chris Schoeneman
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include "platform/MSWindowsClipboard.h"

#include "base/Log.h"
#include "platform/ClipboardFiles.h"
#include "platform/ClipboardImage.h"
#include "platform/MSWindowsClipboardBitmapConverter.h"
#include "platform/MSWindowsClipboardFacade.h"
#include "platform/MSWindowsClipboardHTMLConverter.h"
#include "platform/MSWindowsClipboardImageConverter.h"
#include "platform/MSWindowsClipboardRawConverter.h"
#include "platform/MSWindowsClipboardUTF16Converter.h"

#include <algorithm>
#include <cstring>
#include <functional>
#include <iterator>
#include <shellapi.h>
#include <shlobj.h>
#include <WtsApi32.h>
#include <vector>

#include <QByteArrayList>
#include <QString>

namespace {

bool isRunningAsSystem()
{
  HANDLE token = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
    return false;

  DWORD size = 0;
  GetTokenInformation(token, TokenUser, nullptr, 0, &size);
  std::vector<BYTE> buffer(size);
  bool isSystem = false;
  if (size > 0 && GetTokenInformation(token, TokenUser, buffer.data(), size, &size)) {
    const auto *user = reinterpret_cast<const TOKEN_USER *>(buffer.data());
    isSystem = IsWellKnownSid(user->User.Sid, WinLocalSystemSid) != FALSE;
  }
  CloseHandle(token);
  return isSystem;
}

bool isThreadImpersonating()
{
  HANDLE token = nullptr;
  if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token))
    return false;
  CloseHandle(token);
  return true;
}

} // namespace

MSWindowsClipboard::ScopedActiveUserImpersonation::ScopedActiveUserImpersonation()
{
  if (isThreadImpersonating() || !isRunningAsSystem())
    return;

  const DWORD sessionId = WTSGetActiveConsoleSessionId();
  if (sessionId == 0xFFFFFFFF)
    return;

  if (!WTSQueryUserToken(sessionId, &m_token)) {
    LOG_DEBUG("unable to query active user token for clipboard read: %lu", GetLastError());
    return;
  }

  if (ImpersonateLoggedOnUser(m_token)) {
    m_impersonating = true;
  } else {
    LOG_DEBUG("unable to impersonate active user for clipboard read: %lu", GetLastError());
  }
}

MSWindowsClipboard::ScopedActiveUserImpersonation::~ScopedActiveUserImpersonation()
{
  if (m_impersonating) {
    RevertToSelf();
  }
  if (m_token != nullptr) {
    CloseHandle(m_token);
  }
}

int MSWindowsClipboard::dumpClipboardFilesToStdout()
{
  bool opened = false;
  for (int i = 0; i < 5; ++i) {
    if (OpenClipboard(nullptr)) {
      opened = true;
      break;
    }
    Sleep(5);
  }
  if (!opened) {
    return 1;
  }

  std::string payload;
  if (IsClipboardFormatAvailable(CF_HDROP)) {
    const auto drop = static_cast<HDROP>(GetClipboardData(CF_HDROP));
    if (drop) {
      const UINT count = DragQueryFileW(drop, 0xffffffff, nullptr, 0);
      if (count <= 8192) {
        for (UINT index = 0; index < count; ++index) {
          const UINT length = DragQueryFileW(drop, index, nullptr, 0);
          if (!length || length > 4096) {
            payload.clear();
            break;
          }
          std::wstring path(length + 1, L'\0');
          if (DragQueryFileW(drop, index, path.data(), length + 1) != length) {
            payload.clear();
            break;
          }
          const QByteArray utf8 = QString::fromWCharArray(path.data(), length).toUtf8();
          payload.append(utf8.constData(), static_cast<size_t>(utf8.size()));
          payload.push_back('\0');
        }
      }
    }
  }
  CloseClipboard();

  HANDLE stdoutHandle = GetStdHandle(STD_OUTPUT_HANDLE);
  if (stdoutHandle != INVALID_HANDLE_VALUE && stdoutHandle != nullptr && !payload.empty()) {
    DWORD written = 0;
    size_t offset = 0;
    while (offset < payload.size()) {
      const DWORD chunk = static_cast<DWORD>(std::min<size_t>(payload.size() - offset, 64 * 1024));
      if (!WriteFile(stdoutHandle, payload.data() + offset, chunk, &written, nullptr) || written == 0)
        break;
      offset += written;
    }
  }
  return 0;
}

QStringList MSWindowsClipboard::readFilesAsActiveUser()
{
  if (!isRunningAsSystem()) {
    return {};
  }

  const DWORD sessionId = WTSGetActiveConsoleSessionId();
  if (sessionId == 0xFFFFFFFF) {
    return {};
  }

  HANDLE sourceToken = nullptr;
  if (!WTSQueryUserToken(sessionId, &sourceToken)) {
    LOG_DEBUG("clipboard helper: WTSQueryUserToken failed: %lu", GetLastError());
    return {};
  }

  HANDLE primaryToken = nullptr;
  const BOOL dupOk = DuplicateTokenEx(
      sourceToken,
      TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID, nullptr,
      SecurityImpersonation, TokenPrimary, &primaryToken
  );
  CloseHandle(sourceToken);
  if (!dupOk) {
    LOG_DEBUG("clipboard helper: DuplicateTokenEx failed: %lu", GetLastError());
    return {};
  }

  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof(sa);
  sa.bInheritHandle = TRUE;

  HANDLE readPipe = nullptr;
  HANDLE writePipe = nullptr;
  if (!CreatePipe(&readPipe, &writePipe, &sa, 0)) {
    LOG_DEBUG("clipboard helper: CreatePipe failed: %lu", GetLastError());
    CloseHandle(primaryToken);
    return {};
  }
  SetHandleInformation(readPipe, HANDLE_FLAG_INHERIT, 0);

  std::wstring exePath(MAX_PATH, L'\0');
  DWORD exeLen = GetModuleFileNameW(nullptr, exePath.data(), static_cast<DWORD>(exePath.size()));
  if (exeLen == 0 || exeLen >= exePath.size()) {
    LOG_DEBUG("clipboard helper: GetModuleFileNameW failed: %lu", GetLastError());
    CloseHandle(readPipe);
    CloseHandle(writePipe);
    CloseHandle(primaryToken);
    return {};
  }
  exePath.resize(exeLen);

  std::wstring cmdLine = L"\"" + exePath + L"\" --read-clipboard-files";
  wchar_t desktopName[] = L"winsta0\\Default";
  STARTUPINFOW si{};
  si.cb = sizeof(si);
  si.lpDesktop = desktopName;
  si.dwFlags = STARTF_USESTDHANDLES;
  si.hStdOutput = writePipe;
  si.hStdError = nullptr;
  si.hStdInput = nullptr;

  PROCESS_INFORMATION pi{};
  const BOOL created = CreateProcessAsUserW(
      primaryToken, exePath.data(), cmdLine.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si,
      &pi
  );
  CloseHandle(writePipe);
  CloseHandle(primaryToken);

  if (!created) {
    LOG_DEBUG("clipboard helper: CreateProcessAsUserW failed: %lu", GetLastError());
    CloseHandle(readPipe);
    return {};
  }

  QByteArray output;
  char buffer[4096];
  DWORD bytesRead = 0;
  constexpr qsizetype kMaxOutputBytes = 2 * 1024 * 1024;
  while (ReadFile(readPipe, buffer, sizeof(buffer), &bytesRead, nullptr) && bytesRead > 0) {
    output.append(buffer, static_cast<qsizetype>(bytesRead));
    if (output.size() > kMaxOutputBytes) {
      output.clear();
      break;
    }
  }
  CloseHandle(readPipe);

  if (WaitForSingleObject(pi.hProcess, 3000) == WAIT_TIMEOUT) {
    TerminateProcess(pi.hProcess, 1);
  }
  CloseHandle(pi.hProcess);
  CloseHandle(pi.hThread);

  QStringList paths;
  for (const QByteArray &entry : output.split('\0')) {
    if (!entry.isEmpty()) {
      paths.append(QString::fromUtf8(entry));
    }
  }
  LOG_DEBUG("clipboard helper: read %lld file(s) as active user", static_cast<long long>(paths.size()));
  return paths;
}

//
// MSWindowsClipboard
//

UINT MSWindowsClipboard::s_ownershipFormat = 0;

MSWindowsClipboard::MSWindowsClipboard(HWND window)
    : m_window(window),
      m_time(0),
      m_facade(new MSWindowsClipboardFacade()),
      m_deleteFacade(true)
{
  // add converters, most desired first
  m_converters.push_back(new MSWindowsClipboardUTF16Converter);

  // apps look for image files under the standard names, and qt apps under the mime type
  m_converters.push_back(new MSWindowsClipboardRawConverter(L"PNG", IClipboard::Format::PNG));
  m_converters.push_back(new MSWindowsClipboardRawConverter(L"image/png", IClipboard::Format::PNG));
  m_converters.push_back(new MSWindowsClipboardRawConverter(L"JFIF", IClipboard::Format::JPEG));
  m_converters.push_back(new MSWindowsClipboardRawConverter(L"image/jpeg", IClipboard::Format::JPEG));
  m_converters.push_back(new MSWindowsClipboardRawConverter(L"image/webp", IClipboard::Format::WebP));
  m_converters.push_back(new MSWindowsClipboardRawConverter(CF_TIFF, IClipboard::Format::TIFF));
  m_converters.push_back(new MSWindowsClipboardRawConverter(L"image/tiff", IClipboard::Format::TIFF));
  m_converters.push_back(new MSWindowsClipboardRawConverter(L"GIF", IClipboard::Format::GIF));
  m_converters.push_back(new MSWindowsClipboardRawConverter(L"image/gif", IClipboard::Format::GIF));
  m_converters.push_back(new MSWindowsClipboardRawConverter(L"image/svg+xml", IClipboard::Format::SVG));

  // raw pixels: the bitmap is written for apps that only paste bitmaps, and all of these are read to send as png
  m_converters.push_back(new MSWindowsClipboardBitmapConverter);
  m_converters.push_back(new MSWindowsClipboardImageConverter(L"image/bmp", "BMP"));

  m_converters.push_back(new MSWindowsClipboardHTMLConverter);
  m_converters.push_back(new MSWindowsClipboardRawConverter(L"Rich Text Format", IClipboard::Format::RTF));
  m_converters.push_back(new MSWindowsClipboardRawConverter(L"text/rtf", IClipboard::Format::RTF));
}

MSWindowsClipboard::~MSWindowsClipboard()
{
  clearConverters();

  // dependency injection causes confusion over ownership, so we need
  // logic to decide whether or not we delete the facade. there must
  // be a more elegant way of doing this.
  if (m_deleteFacade)
    delete m_facade;
}

void MSWindowsClipboard::setFacade(IMSWindowsClipboardFacade &facade)
{
  delete m_facade;
  m_facade = &facade;
  m_deleteFacade = false;
}

bool MSWindowsClipboard::emptyUnowned()
{
  LOG_DEBUG("empty clipboard");

  // empty the clipboard (and take ownership)
  if (!EmptyClipboard()) {
    // unable to cause this in integ tests, but this error has never
    // actually been reported by users.
    LOG_WARN("failed to grab clipboard");
    return false;
  }

  return true;
}

bool MSWindowsClipboard::empty()
{
  if (!emptyUnowned()) {
    return false;
  }

  // mark clipboard as being owned by deskflow
  HGLOBAL data = GlobalAlloc(GMEM_MOVEABLE | GMEM_DDESHARE, 1);
  if (nullptr == SetClipboardData(getOwnershipFormat(), data)) {
    LOG_WARN("failed to set clipboard data");
    GlobalFree(data);
    return false;
  }

  return true;
}

void MSWindowsClipboard::add(Format format, const std::string &data)
{
  // exit early if there is no data to prevent spurious "failed to convert clipboard data" errors
  if (data.empty()) {
    LOG_DEBUG("not adding 0 bytes to clipboard format: %d", format);
    return;
  }
  if (format == Format::Files) {
    const auto paths = deskflow::clipboardFiles::stage(data);
    if (paths.isEmpty())
      return;

    std::wstring names;
    for (const auto &path : paths) {
      names += QString(path).replace('/', '\\').toStdWString();
      names.push_back(L'\0');
    }
    names.push_back(L'\0');
    const auto bytes = names.size() * sizeof(wchar_t);
    const auto handle = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, sizeof(DROPFILES) + bytes);
    auto *drop = static_cast<DROPFILES *>(GlobalLock(handle));
    if (!drop) {
      if (handle)
        GlobalFree(handle);
      return;
    }
    drop->pFiles = sizeof(DROPFILES);
    drop->fWide = TRUE;
    std::memcpy(drop + 1, names.data(), bytes);
    GlobalUnlock(handle);
    m_facade->write(handle, CF_HDROP);

    const auto effect = GlobalAlloc(GMEM_MOVEABLE, sizeof(DWORD));
    auto *value = static_cast<DWORD *>(GlobalLock(effect));
    if (value) {
      *value = DROPEFFECT_COPY;
      GlobalUnlock(effect);
      m_facade->write(effect, RegisterClipboardFormatW(L"Preferred DropEffect"));
    } else if (effect) {
      GlobalFree(effect);
    }
    return;
  }

  // apps look for a file under different names, so it goes under all of them
  const bool writeEveryConverter = isFile(format);
  bool isSucceeded = false;
  for (auto *converter : m_converters) {
    if (converter->getFormat() == format && (!isSucceeded || writeEveryConverter)) {
      HANDLE win32Data = converter->fromIClipboard(data);
      if (win32Data != nullptr) {
        const auto size = formatSize(data.size());
        LOG_DEBUG("adding to clipboard, format: %d, size: %s", format, size.constData());
        m_facade->write(win32Data, converter->getWin32Format());
        isSucceeded = true;
      } else {
        LOG_DEBUG("failed to convert clipboard data to platform format");
      }
    }
  }

  if (!isSucceeded) {
    LOG_DEBUG("missed clipboard data convert for format: %d", format);
  }

  // paint and office only paste bitmaps
  const auto *imageFormat = deskflow::ClipboardImage::qtFormat(format);
  if (isSucceeded && imageFormat != nullptr && !IsClipboardFormatAvailable(CF_DIB)) {
    const auto dib = deskflow::ClipboardImage::imageToDib(QByteArray::fromStdString(data), imageFormat);
    if (!dib.isEmpty())
      add(Format::Bitmap, dib.toStdString());
  }
}

bool MSWindowsClipboard::open(Time time) const
{
  LOG_DEBUG("open clipboard");

  // The clipboard is a global mutex on Windows. We aren't always going to
  // get the lock on the first try, so try a few times before giving up.
  // Based on Chromium's ScopedClipboard::Acquire() retry loop.
  static const int kMaxRetries = 5;
  static const int kRetryDelayMs = 5;

  for (int i = 0; i < kMaxRetries; ++i) {
    if (OpenClipboard(m_window)) {
      std::scoped_lock lock{m_mutex};
      m_time = time;
      return true;
    }

    if (i < kMaxRetries - 1) {
      LOG_DEBUG("failed to open clipboard (attempt %d/%d, error=%d), retrying", i + 1, kMaxRetries, GetLastError());
      Sleep(kRetryDelayMs);
    }
  }

  LOG_WARN("failed to open clipboard after %d attempts: %d", kMaxRetries, GetLastError());
  return false;
}

void MSWindowsClipboard::close() const
{
  LOG_DEBUG("close clipboard");
  CloseClipboard();
}

IClipboard::Time MSWindowsClipboard::getTime() const
{
  std::scoped_lock lock{m_mutex};
  return m_time;
}

bool MSWindowsClipboard::has(Format format) const
{
  return sourceToSend(format, std::bind_front(&MSWindowsClipboard::isAvailable, this)).has_value();
}

std::string MSWindowsClipboard::get(Format format) const
{
  const auto source = sourceToSend(format, std::bind_front(&MSWindowsClipboard::isAvailable, this));
  std::string data;
  if (source == Format::Bitmap) {
    data = deskflow::ClipboardImage::dibToImage(QByteArray::fromStdString(read(Format::Bitmap)), "PNG").toStdString();
  } else if (source) {
    data = read(*source);
  } else {
    LOG_WARN("clipboard has nothing to send for format: %d", format);
  }
  return data;
}

bool MSWindowsClipboard::isAvailable(Format format) const
{
  if (format == Format::Files)
    return IsClipboardFormatAvailable(CF_HDROP) != 0;
  for (ConverterList::const_iterator index = m_converters.begin(); index != m_converters.end(); ++index) {
    IMSWindowsClipboardConverter *converter = *index;
    if (converter->getFormat() == format) {
      if (IsClipboardFormatAvailable(converter->getWin32Format())) {
        return true;
      }
    }
  }
  return false;
}

std::string MSWindowsClipboard::read(Format format) const
{
  if (format == Format::Files) {
    const auto drop = static_cast<HDROP>(GetClipboardData(CF_HDROP));
    if (!drop) {
      LOG_DEBUG("failed to read CF_HDROP clipboard data: %lu", GetLastError());
      return {};
    }

    const auto count = DragQueryFileW(drop, 0xffffffff, nullptr, 0);
    if (count > 8192)
      return {};

    QStringList paths;
    for (UINT index = 0; index < count; ++index) {
      const auto length = DragQueryFileW(drop, index, nullptr, 0);
      if (!length || length > 4096)
        return {};
      std::wstring path(length + 1, L'\0');
      if (DragQueryFileW(drop, index, path.data(), length + 1) != length)
        return {};
      paths.append(QString::fromWCharArray(path.data(), length));
    }
    ScopedActiveUserImpersonation impersonation;
    return deskflow::clipboardFiles::pack(paths);
  }

  // an image file can be under several names, so use the first one on the clipboard
  IMSWindowsClipboardConverter *converter = nullptr;
  for (ConverterList::const_iterator index = m_converters.begin(); index != m_converters.end(); ++index) {

    converter = *index;
    if (converter->getFormat() == format && IsClipboardFormatAvailable(converter->getWin32Format())) {
      break;
    }
    converter = nullptr;
  }

  // if no converter then we don't recognize any formats
  if (converter == nullptr) {
    LOG_WARN("no converter for format %d", format);
    return std::string();
  }

  // get a handle to the clipboard data
  HANDLE win32Data = GetClipboardData(converter->getWin32Format());
  if (win32Data == nullptr) {
    // nb: can't cause this using integ tests; this is only caused when
    // the selected converter returns an invalid format -- which you
    // cannot cause using public functions.
    return std::string();
  }

  // convert
  return converter->toIClipboard(win32Data);
}

void MSWindowsClipboard::logUnreadableFormats() const
{
  const bool readable = IsClipboardFormatAvailable(CF_HDROP) != 0 ||
                        std::ranges::any_of(m_converters, [](const IMSWindowsClipboardConverter *converter) {
                          return IsClipboardFormatAvailable(converter->getWin32Format()) != 0;
                        });
  if (readable || CountClipboardFormats() == 0) {
    return;
  }

  QByteArrayList formats;
  if (open(0)) {
    UINT format = 0;
    while ((format = EnumClipboardFormats(format)) != 0) {
      wchar_t name[256];
      const int length = GetClipboardFormatNameW(format, name, static_cast<int>(std::size(name)));
      formats.append(length > 0 ? QString::fromWCharArray(name, length).toUtf8() : QByteArray::number(format));
    }
    close();
  }
  LOG_DEBUG("clipboard has no format we can read, formats: %s", formats.join(", ").constData());
}

void MSWindowsClipboard::clearConverters()
{
  for (ConverterList::iterator index = m_converters.begin(); index != m_converters.end(); ++index) {
    delete *index;
  }
  m_converters.clear();
}

bool MSWindowsClipboard::isOwnedByDeskflow()
{
  // create ownership format if we haven't yet
  if (s_ownershipFormat == 0) {
    s_ownershipFormat = RegisterClipboardFormat(TEXT("Deskflow Ownership"));
  }
  return (IsClipboardFormatAvailable(getOwnershipFormat()) != 0);
}

UINT MSWindowsClipboard::getOwnershipFormat()
{
  // create ownership format if we haven't yet
  if (s_ownershipFormat == 0) {
    s_ownershipFormat = RegisterClipboardFormat(TEXT("Deskflow Ownership"));
  }

  // return the format
  return s_ownershipFormat;
}
