/*
 *  EnAuth C++ Client — Implementation
 *
 *  Link: winhttp.lib  bcrypt.lib  crypt32.lib
 */
#include "enauth.h"
#include "string_obfuscation.h"
#include "protocol_json.h"
#include <chrono>
#include <tlhelp32.h>
#include <vector>
#include <stdexcept>
#include <thread>
#include <winternl.h>
#include <algorithm>
#include <cwctype>
#include <cctype>
#include <cstring>

#pragma comment(lib, "ntdll.lib")

// NT API Typedefs
typedef NTSTATUS(NTAPI* pNtQueryInformationProcess)(
    HANDLE ProcessHandle,
    PROCESSINFOCLASS ProcessInformationClass,
    PVOID ProcessInformation,
    ULONG ProcessInformationLength,
    PULONG ReturnLength
);

typedef NTSTATUS(NTAPI* pNtSetInformationThread)(
    HANDLE ThreadHandle,
    THREADINFOCLASS ThreadInformationClass,
    PVOID ThreadInformation,
    ULONG ThreadInformationLength
);

#ifndef ProcessDebugPort
#define ProcessDebugPort 7
#endif
#ifndef ProcessDebugFlags
#define ProcessDebugFlags 31
#endif
#ifndef ProcessDebugObjectHandle
#define ProcessDebugObjectHandle 30
#endif
#ifndef ThreadHideFromDebugger
#define ThreadHideFromDebugger 0x11
#endif

// Declared in crypto_win.cpp
std::string AES256CBCEncrypt(const std::string& plaintext, const std::string& app_secret);
std::string AES256CBCDecrypt(const std::string& b64,       const std::string& app_secret);
std::string HmacSHA256Hex   (const std::string& key,       const std::string& msg);
std::string SHA256Hex        (const std::string& data);
std::string SecureRandomHex  (size_t byteCount);
std::vector<unsigned char> Base64Decode(const std::string& b64);
std::string Base64Encode(const std::vector<unsigned char>& data);
bool VerifyEcdsaP256Signature(const std::string& publicKeyHex,
                             const std::string& message,
                             const std::string& signatureB64);

// Declared in hwid.cpp
namespace enauth { namespace hwid { std::string Collect(); } }

namespace enauth {

// ─── JSON helpers (minimal, no external dep) ─────────────────────────────────

static std::string JsonStr(const std::string& k, const std::string& v) {
    return nlohmann::json(k).dump() + ":" + nlohmann::json(v).dump();
}
static std::string JsonInt(const std::string& k, long long v) {
    return "\"" + k + "\":" + std::to_string(v);
}

static std::string JsonGet(const std::string& json, const std::string& key) {
    const auto document = detail::ParseObject(json);
    if (!document.is_object()) throw std::runtime_error("Expected JSON object");
    auto field = document.find(key);
    if (field == document.end() || field->is_null()) return {};
    return field->is_string() ? field->get<std::string>() : field->dump();
}

static bool JsonBool(const std::string& json, const std::string& key) {
    const auto document = detail::ParseObject(json);
    return document.is_object() && document.contains(key) &&
        document[key].is_boolean() && document[key].get<bool>();
}

static std::string BoundedJsonString(const nlohmann::json& object,
                                     const std::string& key,
                                     size_t maximum,
                                     bool required = false) {
    auto field = object.find(key);
    if (field == object.end() || field->is_null()) {
        if (required) throw std::runtime_error("Missing required response field");
        return {};
    }
    if (!field->is_string()) throw std::runtime_error("Invalid response field type");
    std::string value = field->get<std::string>();
    if ((required && value.empty()) || value.size() > maximum)
        throw std::runtime_error("Invalid response field length");
    return value;
}

static std::string PublicRequestFailure() {
    return OBFUSCATE("REQUEST_FAILED");
}

static long long UnixTime() {
    return std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

static bool IsLowerHexDigest(const std::string& value) {
    return value.size() == 64 && std::all_of(value.begin(), value.end(), [](unsigned char ch) {
        return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
    });
}

static bool IsValidPortableExecutable(const std::vector<unsigned char>& data) {
    if (data.size() < sizeof(IMAGE_DOS_HEADER)) return false;
    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, data.data(), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < static_cast<LONG>(sizeof(dos))) return false;

    const size_t ntOffset = static_cast<size_t>(dos.e_lfanew);
    const size_t minimumHeader = sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + sizeof(WORD);
    if (ntOffset > data.size() || data.size() - ntOffset < minimumHeader) return false;

    DWORD signature = 0;
    std::memcpy(&signature, data.data() + ntOffset, sizeof(signature));
    if (signature != IMAGE_NT_SIGNATURE) return false;

    IMAGE_FILE_HEADER fileHeader{};
    std::memcpy(&fileHeader, data.data() + ntOffset + sizeof(signature), sizeof(fileHeader));
    if (fileHeader.NumberOfSections == 0 || fileHeader.NumberOfSections > 96 ||
        !(fileHeader.Characteristics & IMAGE_FILE_EXECUTABLE_IMAGE) ||
        (fileHeader.Characteristics & IMAGE_FILE_DLL)) return false;

#if defined(_M_X64)
    constexpr WORD expectedMachine = IMAGE_FILE_MACHINE_AMD64;
    constexpr WORD expectedMagic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
#elif defined(_M_IX86)
    constexpr WORD expectedMachine = IMAGE_FILE_MACHINE_I386;
    constexpr WORD expectedMagic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
#elif defined(_M_ARM64)
    constexpr WORD expectedMachine = IMAGE_FILE_MACHINE_ARM64;
    constexpr WORD expectedMagic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
#else
    return false;
#endif
    if (fileHeader.Machine != expectedMachine || fileHeader.SizeOfOptionalHeader < sizeof(WORD)) return false;
    const size_t optionalOffset = ntOffset + sizeof(signature) + sizeof(fileHeader);
    if (optionalOffset > data.size() || fileHeader.SizeOfOptionalHeader > data.size() - optionalOffset) return false;
    WORD optionalMagic = 0;
    std::memcpy(&optionalMagic, data.data() + optionalOffset, sizeof(optionalMagic));
    return optionalMagic == expectedMagic;
}

static bool IsAutoUpdatePathAllowed(const std::wstring& path) {
    if (path.empty() || path.find_first_of(L"%&|<>^!\r\n") != std::wstring::npos) return false;
    return path.find(L'"') == std::wstring::npos;
}

static unsigned char GenerateRuntimeKey() {
    int info[4];
    __cpuid(info, 0);
    unsigned __int64 tsc = __rdtsc();
    return static_cast<unsigned char>((tsc ^ info[0] ^ info[3]) & 0xFF);
}

static std::string WideToUtf8(const wchar_t* text) {
    if (!text || !*text) {
        return {};
    }

    const int required = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
    if (required <= 0) {
        return {};
    }

    std::string result(static_cast<size_t>(required), '\0');
    if (!WideCharToMultiByte(CP_UTF8, 0, text, -1, result.data(), required, nullptr, nullptr))
        throw std::runtime_error("UTF-8 conversion failed");
    result.resize(static_cast<size_t>(required - 1));
    return result;
}

static bool IsValidResponsePublicKey(const std::string& value) {
    return value.size() == 128 && std::all_of(value.begin(), value.end(), [](unsigned char ch) {
        return std::isxdigit(ch) != 0;
    });
}

static bool IsAllowedServerUrl(const std::string& value) {
    if (value.empty() || value.size() > 2048 ||
        !std::all_of(value.begin(), value.end(), [](unsigned char ch) { return ch >= 0x21 && ch <= 0x7e; }))
        return false;
    URL_COMPONENTSW parts{};
    parts.dwStructSize = sizeof(parts);
    wchar_t hostBuffer[256]{}, pathBuffer[8]{};
    parts.lpszHostName = hostBuffer;
    parts.dwHostNameLength = 256;
    parts.lpszUrlPath = pathBuffer;
    parts.dwUrlPathLength = 8;
    parts.dwUserNameLength = static_cast<DWORD>(-1);
    parts.dwPasswordLength = static_cast<DWORD>(-1);
    parts.dwExtraInfoLength = static_cast<DWORD>(-1);
    std::wstring wideValue(value.begin(), value.end());
    if (!WinHttpCrackUrl(wideValue.c_str(), 0, 0, &parts)) return false;
    if (parts.dwUserNameLength || parts.dwPasswordLength || parts.dwExtraInfoLength ||
        parts.dwHostNameLength == 0) return false;
    const std::wstring path(pathBuffer, parts.dwUrlPathLength);
    if (!path.empty() && path != L"/") return false;
    std::wstring host(hostBuffer, parts.dwHostNameLength);
    std::transform(host.begin(), host.end(), host.begin(), ::towlower);
    if (parts.nScheme == INTERNET_SCHEME_HTTPS) return true;
    return parts.nScheme == INTERNET_SCHEME_HTTP &&
        (host == L"localhost" || host == L"127.0.0.1" || host == L"::1");
}

class WinHttpHandle final {
public:
    explicit WinHttpHandle(HINTERNET value = nullptr) : value_(value) {}
    ~WinHttpHandle() { if (value_) WinHttpCloseHandle(value_); }
    WinHttpHandle(const WinHttpHandle&) = delete;
    WinHttpHandle& operator=(const WinHttpHandle&) = delete;
    HINTERNET get() const { return value_; }
    explicit operator bool() const { return value_ != nullptr; }
private:
    HINTERNET value_;
};

// ─── WinHTTP POST ────────────────────────────────────────────────────────────

std::string Client::Post(const std::string& endpoint, const std::string& body) {
    if (endpoint.empty() || endpoint.front() != '/' || endpoint.find_first_of("?#\\\r\n") != std::string::npos ||
        body.empty() || body.size() > MAX_REQUEST_BODY_BYTES || body.size() > MAXDWORD)
        throw std::runtime_error(OBFUSCATE("Invalid request parameters"));
    URL_COMPONENTSW comps = {};
    comps.dwStructSize = sizeof(comps);
    wchar_t wHost[256] = {}, wPath[1024] = {};
    comps.lpszHostName    = wHost; comps.dwHostNameLength    = 256;
    comps.lpszUrlPath     = wPath; comps.dwUrlPathLength     = 1024;
    comps.nScheme         = INTERNET_SCHEME_HTTP;

    std::string srvUrl = GetServerUrl();
    std::wstring wUrl(srvUrl.begin(), srvUrl.end());
    std::wstring wEndpoint(endpoint.begin(), endpoint.end());
    std::wstring fullUrl = wUrl + wEndpoint;
    SecureZeroMemory(&srvUrl[0], srvUrl.size());

    if (!WinHttpCrackUrl(fullUrl.c_str(), 0, 0, &comps))
        throw std::runtime_error(OBFUSCATE("Invalid URL"));

    bool https = (comps.nScheme == INTERNET_SCHEME_HTTPS);
    std::wstring host(wHost, comps.dwHostNameLength);
    std::transform(host.begin(), host.end(), host.begin(), ::towlower);
    const bool localhost = host == L"localhost" || host == L"127.0.0.1" || host == L"::1";
    if (!https && !(localhost && comps.nScheme == INTERNET_SCHEME_HTTP))
        throw std::runtime_error(OBFUSCATE("HTTPS is required for non-local EnAuth servers"));

    WinHttpHandle hSession(WinHttpOpen(W_OBFUSCATE(L"EnAuth/2.7").c_str(),
        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
    if (!hSession) throw std::runtime_error(OBFUSCATE("WinHttpOpen failed"));

    if (!WinHttpSetTimeouts(hSession.get(), RESOLVE_TIMEOUT_MS, CONNECT_TIMEOUT_MS,
                            SEND_TIMEOUT_MS, RECEIVE_TIMEOUT_MS)) {
        throw std::runtime_error(OBFUSCATE("Cannot configure network timeouts"));
    }
    if (https) {
        DWORD secureProtocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
#ifdef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3
        secureProtocols |= WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
#endif
        if (!WinHttpSetOption(hSession.get(), WINHTTP_OPTION_SECURE_PROTOCOLS,
                              &secureProtocols, sizeof(secureProtocols))) {
            throw std::runtime_error(OBFUSCATE("Cannot enforce modern TLS"));
        }
    }

    WinHttpHandle hConnect(WinHttpConnect(hSession.get(), wHost, comps.nPort, 0));
    if (!hConnect) {
        throw std::runtime_error(OBFUSCATE("WinHttpConnect failed"));
    }
    WinHttpHandle hReq(WinHttpOpenRequest(hConnect.get(), W_OBFUSCATE(L"POST").c_str(), wPath,
        nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
        https ? WINHTTP_FLAG_SECURE : 0));
    if (!hReq) {
        throw std::runtime_error(OBFUSCATE("WinHttpOpenRequest failed"));
    }

    DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    if (!WinHttpSetOption(hReq.get(), WINHTTP_OPTION_REDIRECT_POLICY,
                         &redirectPolicy, sizeof(redirectPolicy))) {
        throw std::runtime_error("Cannot disable HTTP redirects");
    }
    if (https) {
        DWORD enabledFeature = WINHTTP_ENABLE_SSL_REVOCATION;
        if (!WinHttpSetOption(hReq.get(), WINHTTP_OPTION_ENABLE_FEATURE,
                              &enabledFeature, sizeof(enabledFeature))) {
            throw std::runtime_error(OBFUSCATE("Cannot enable certificate revocation checks"));
        }
    }

#ifdef ENAUTH_ENABLE_ANTI_DEBUG
    SecurityCheck();
#endif

    LPCWSTR hdrs = L"Content-Type: application/json\r\nAccept: application/json\r\n"
                   L"Accept-Encoding: identity\r\nCache-Control: no-store";
    std::string response;
    bool requestOk = WinHttpSendRequest(hReq.get(), hdrs, (DWORD)-1,
                           (LPVOID)body.c_str(), (DWORD)body.size(),
                           (DWORD)body.size(), 0) &&
        WinHttpReceiveResponse(hReq.get(), nullptr);
    if (requestOk) {
        DWORD statusCode = 0;
        DWORD statusSize = sizeof(statusCode);
        if (!WinHttpQueryHeaders(hReq.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &statusSize,
                            WINHTTP_NO_HEADER_INDEX)) {
            throw std::runtime_error(OBFUSCATE("Missing HTTP status"));
        }
        if (statusCode < 200 || statusCode >= 300)
            throw std::runtime_error(OBFUSCATE("EnAuth server rejected request"));

        wchar_t contentType[128]{};
        DWORD contentTypeSize = sizeof(contentType);
        if (!WinHttpQueryHeaders(hReq.get(), WINHTTP_QUERY_CONTENT_TYPE,
                                 WINHTTP_HEADER_NAME_BY_INDEX, contentType, &contentTypeSize,
                                 WINHTTP_NO_HEADER_INDEX))
            throw std::runtime_error(OBFUSCATE("Missing response content type"));
        std::wstring normalizedType(contentType);
        std::transform(normalizedType.begin(), normalizedType.end(), normalizedType.begin(), ::towlower);
        if (normalizedType.rfind(L"application/json", 0) != 0)
            throw std::runtime_error(OBFUSCATE("Unexpected response content type"));

        wchar_t contentEncoding[64]{};
        DWORD contentEncodingSize = sizeof(contentEncoding);
        if (WinHttpQueryHeaders(hReq.get(), WINHTTP_QUERY_CONTENT_ENCODING,
                                WINHTTP_HEADER_NAME_BY_INDEX, contentEncoding, &contentEncodingSize,
                                WINHTTP_NO_HEADER_INDEX)) {
            std::wstring encoding(contentEncoding);
            std::transform(encoding.begin(), encoding.end(), encoding.begin(), ::towlower);
            if (!encoding.empty() && encoding != L"identity")
                throw std::runtime_error(OBFUSCATE("Compressed responses are not accepted"));
        } else if (GetLastError() != ERROR_WINHTTP_HEADER_NOT_FOUND) {
            throw std::runtime_error(OBFUSCATE("Invalid response content encoding"));
        }
        const size_t limit = endpoint == "/api/client/download" ?
            MAX_DOWNLOAD_RESPONSE_BYTES : MAX_API_RESPONSE_BYTES;
        DWORD contentLength = 0;
        DWORD contentLengthSize = sizeof(contentLength);
        if (WinHttpQueryHeaders(hReq.get(), WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER,
                                WINHTTP_HEADER_NAME_BY_INDEX, &contentLength, &contentLengthSize,
                                WINHTTP_NO_HEADER_INDEX) && contentLength > limit) {
            throw std::runtime_error(OBFUSCATE("Server response exceeded size limit"));
        }
        while (true) {
            DWORD avail = 0;
            if (!WinHttpQueryDataAvailable(hReq.get(), &avail))
                throw std::runtime_error(OBFUSCATE("Failed while reading server response"));
            if (avail == 0) break;
            if (response.size() > limit || avail > limit - response.size()) {
                throw std::runtime_error(OBFUSCATE("Server response exceeded size limit"));
            }
            std::string chunk(avail, '\0');
            DWORD read = 0;
            if (!WinHttpReadData(hReq.get(), &chunk[0], avail, &read) || read == 0)
                throw std::runtime_error(OBFUSCATE("Failed while reading server response"));
            response.append(chunk.data(), read);
        }
    }

    if (!requestOk || response.empty())
        throw std::runtime_error(OBFUSCATE("EnAuth request failed"));
    return response;
}

std::string Client::BuildRequest(const std::string& json_payload, std::string& requestNonce) {
    const long long ts = UnixTime();
    std::string appId = GetAppId();
    requestNonce = SecureRandomHex(16);
    std::vector<unsigned char> bytes(json_payload.begin(), json_payload.end());
    std::string payload = Base64Encode(bytes);
    std::string res = std::string("{") +
        JsonInt(OBFUSCATE("protocol"), 2) + "," +
        JsonStr(OBFUSCATE("app_id"), appId) + "," +
        JsonStr(OBFUSCATE("payload"), payload) + "," +
        JsonInt(OBFUSCATE("ts"), ts) + "," +
        JsonStr(OBFUSCATE("nonce"), requestNonce) + "}";
    if (!appId.empty()) SecureZeroMemory(appId.data(), appId.size());
    if (!payload.empty()) SecureZeroMemory(payload.data(), payload.size());
    if (!bytes.empty()) SecureZeroMemory(bytes.data(), bytes.size());
    return res;
}

std::string Client::DecryptResponse(const std::string& json_response,
                                    const std::string& endpoint,
                                    const std::string& requestNonce) {
    return DecryptResponseAt(json_response, endpoint, requestNonce, UnixTime());
}

std::string Client::DecryptResponseAt(const std::string& json_response,
                                      const std::string& endpoint,
                                      const std::string& requestNonce,
                                      long long now) {
    const auto envelope = detail::ParseObject(json_response);
    if (!envelope.contains("protocol") || !envelope["protocol"].is_number_integer() ||
        envelope["protocol"] != 2) {
        throw std::runtime_error(OBFUSCATE("Protocol 2 response required"));
    }
    const std::string payload = detail::StringField(envelope, "payload");
    const std::string serverSig = detail::StringField(envelope, "server_sig");
    const long long responseTs = detail::TimeField(envelope, "ts");
    const long long validUntil = detail::TimeField(envelope, "valid_until");
    const std::string tsText = std::to_string(responseTs);
    const std::string validUntilText = std::to_string(validUntil);
    const std::string returnedNonce = detail::StringField(envelope, "request_nonce");
    const std::string returnedEndpoint = detail::StringField(envelope, "endpoint");
    const std::string returnedAppId = detail::StringField(envelope, "app_id");
    if (payload.empty() || serverSig.empty() || tsText.empty() || validUntilText.empty())
        throw std::runtime_error(OBFUSCATE("Unsigned server response"));
    if (responseTs < 0 || responseTs > now + 60 || validUntil < now ||
        validUntil < responseTs || validUntil - responseTs > 120)
        throw std::runtime_error(OBFUSCATE("Stale server response"));

    std::string appId = GetAppId();
    if (returnedNonce != requestNonce || returnedEndpoint != endpoint || returnedAppId != appId) {
        if (!appId.empty()) SecureZeroMemory(appId.data(), appId.size());
        throw std::runtime_error(OBFUSCATE("Server response context mismatch"));
    }
    std::string responsePublicKey = GetResponsePublicKey();
    const std::string signedMessage = "v2|" + appId + "|" + endpoint + "|" + requestNonce +
        "|" + tsText + "|" + validUntilText + "|" + payload;
    if (serverSig.empty() || !VerifyEcdsaP256Signature(responsePublicKey, signedMessage, serverSig)) {
        if (!responsePublicKey.empty()) SecureZeroMemory(responsePublicKey.data(), responsePublicKey.size());
        if (!appId.empty()) SecureZeroMemory(appId.data(), appId.size());
        throw std::runtime_error(OBFUSCATE("Invalid asymmetric server signature"));
    }
    if (!responsePublicKey.empty()) SecureZeroMemory(responsePublicKey.data(), responsePublicKey.size());
    if (!appId.empty()) SecureZeroMemory(&appId[0], appId.size());
    const auto decoded = Base64Decode(payload);
    std::string result(decoded.begin(), decoded.end());
    const auto parsed = detail::ParseObject(result);
    if (!parsed.contains("success") || !parsed["success"].is_boolean())
        throw std::runtime_error("Invalid response success field");
    return result;
}

Status Client::MessageToStatus(const std::string& msg) {
    if (msg == OBFUSCATE("INVALID_APP"))        return Status::InvalidApp;
    if (msg == OBFUSCATE("OUTDATED_VERSION"))   return Status::OutdatedVersion;
    if (msg == OBFUSCATE("SDK_UPDATE_REQUIRED")) return Status::SdkUpdateRequired;
    if (msg == OBFUSCATE("INVALID_KEY"))        return Status::InvalidKey;
    if (msg == OBFUSCATE("EXPIRED_KEY"))        return Status::ExpiredKey;
    if (msg == OBFUSCATE("BANNED_KEY"))         return Status::BannedKey;
    if (msg == OBFUSCATE("BANNED_HWID"))        return Status::BannedHwid;
    if (msg == OBFUSCATE("MAX_HWIDS"))          return Status::MaxHwids;
    if (msg == OBFUSCATE("SESSION_EXPIRED"))    return Status::SessionExpired;
    if (msg == OBFUSCATE("SESSION_IDENTITY_MISMATCH")) return Status::SessionIdentityMismatch;
    if (msg == OBFUSCATE("LEVEL_REQUIRED"))     return Status::LevelRequired;
    if (msg == OBFUSCATE("LEVEL_NOT_ALLOWED"))  return Status::LevelNotAllowed;
    if (msg == OBFUSCATE("APP_PAUSED"))         return Status::AppPaused;
    if (msg == OBFUSCATE("PRODUCT_PAUSED"))     return Status::ProductPaused;
    if (msg == OBFUSCATE("ENTITLEMENT_PAUSED")) return Status::EntitlementPaused;
    if (msg == OBFUSCATE("OK"))                 return Status::Success;
    return Status::Unknown;
}

Client::Client(const std::string& server_url, const std::string& app_id,
               const std::string& version,
               const std::string& response_public_key_hex)
{
    if (!IsAllowedServerUrl(server_url))
        throw std::invalid_argument("HTTPS is required except for loopback development");
    if (app_id.empty() || version.empty())
        throw std::invalid_argument("Application ID and version are required");
    if (!IsValidResponsePublicKey(response_public_key_hex))
        throw std::invalid_argument("A 128-character ECDSA P-256 public key is required");
    m_xor_key = GenerateRuntimeKey();
    std::string memoryKey = SecureRandomHex(32);
    m_enc_memory_key.reserve(memoryKey.size());
    for (size_t i = 0; i < memoryKey.size(); ++i)
        m_enc_memory_key.push_back(static_cast<unsigned char>(memoryKey[i]) ^
            static_cast<unsigned char>(m_xor_key + (i * 29u)));
    SecureZeroMemory(memoryKey.data(), memoryKey.size());
    std::string normalizedServerUrl = server_url;
    if (normalizedServerUrl.size() > 1 && normalizedServerUrl.back() == '/') normalizedServerUrl.pop_back();
    EncryptStore(m_enc_server_url, normalizedServerUrl);
    EncryptStore(m_enc_app_id,     app_id);
    EncryptStore(m_enc_version,    version);
    EncryptStore(m_enc_response_public_key, response_public_key_hex);
    
#ifdef ENAUTH_ENABLE_ANTI_DEBUG
    SecurityCheck();
    HideThread();
#endif
}

#ifdef ENAUTH_TESTING
std::string Client::TestDecryptResponseAt(const std::string& json_response,
                                          const std::string& endpoint,
                                          const std::string& request_nonce,
                                          long long now) {
    return DecryptResponseAt(json_response, endpoint, request_nonce, now);
}
#endif

void Client::EncryptStore(std::vector<unsigned char>& target, const std::string& source) {
    std::lock_guard<std::recursive_mutex> lock(m_request_mutex);
    std::string layered(source);
    for (size_t i = 0; i < layered.size(); ++i)
        layered[i] = static_cast<char>(static_cast<unsigned char>(layered[i]) ^
            static_cast<unsigned char>(m_xor_key + (i * 131u)));
    std::string memoryKey = GetMemoryKey();
    std::string encrypted = AES256CBCEncrypt(layered, memoryKey);
    target.assign(encrypted.begin(), encrypted.end());
    if (!layered.empty()) SecureZeroMemory(layered.data(), layered.size());
    if (!memoryKey.empty()) SecureZeroMemory(memoryKey.data(), memoryKey.size());
    if (!encrypted.empty()) SecureZeroMemory(encrypted.data(), encrypted.size());
}

std::string Client::DecryptField(const std::vector<unsigned char>& field) const {
    std::lock_guard<std::recursive_mutex> lock(m_request_mutex);
    if (field.empty()) return {};
    std::string encrypted(field.begin(), field.end());
    std::string memoryKey = GetMemoryKey();
    std::string value = AES256CBCDecrypt(encrypted, memoryKey);
    for (size_t i = 0; i < value.size(); ++i)
        value[i] = static_cast<char>(static_cast<unsigned char>(value[i]) ^
            static_cast<unsigned char>(m_xor_key + (i * 131u)));
    SecureZeroMemory(encrypted.data(), encrypted.size());
    SecureZeroMemory(memoryKey.data(), memoryKey.size());
    return value;
}

std::string Client::GetMemoryKey() const {
    std::string key;
    key.reserve(m_enc_memory_key.size());
    for (size_t i = 0; i < m_enc_memory_key.size(); ++i)
        key.push_back(static_cast<char>(m_enc_memory_key[i] ^
            static_cast<unsigned char>(m_xor_key + (i * 29u))));
    return key;
}

std::string Client::GetServerUrl()  const { return DecryptField(m_enc_server_url); }
std::string Client::GetAppId()      const { return DecryptField(m_enc_app_id); }
std::string Client::GetVersion()    const { return DecryptField(m_enc_version); }
std::string Client::GetResponsePublicKey() const { return DecryptField(m_enc_response_public_key); }
std::string Client::GetSessionToken() const { return DecryptField(m_enc_token); }
std::string Client::GetLicenseKey()   const { return DecryptField(m_enc_license_key); }
std::string Client::GetExpiresAt()    const { return DecryptField(m_enc_expires_at); }

Client::~Client() {
    StopHeartbeatThread();
    auto wipe = [](std::vector<unsigned char>& value) {
        if (!value.empty()) SecureZeroMemory(value.data(), value.size());
        value.clear();
    };
    wipe(m_enc_server_url);
    wipe(m_enc_app_id);
    wipe(m_enc_version);
    wipe(m_enc_response_public_key);
    ClearSessionState();
    wipe(m_enc_memory_key);
    m_xor_key = 0;
}

void Client::ClearSessionState() {
    auto wipe = [](std::vector<unsigned char>& value) {
        if (!value.empty()) SecureZeroMemory(value.data(), value.size());
        value.clear();
    };
    wipe(m_enc_token);
    wipe(m_enc_license_key);
    wipe(m_enc_expires_at);
    for (auto& item : m_variables) {
        if (!item.second.empty()) SecureZeroMemory(item.second.data(), item.second.size());
    }
    m_variables.clear();
    m_logged_in = false;
}

std::string Client::GetHwid() const { return hwid::Collect(); }

InitResult Client::Init() {
    std::lock_guard<std::recursive_mutex> lock(m_request_mutex);
    SecurityCheck();
    InitResult result;
    m_initialized = false;
    ClearSessionState();
    try {
        std::string ver = GetVersion();
        std::string payload = std::string("{") + JsonStr(OBFUSCATE("version"), ver) + "," +
            JsonStr(OBFUSCATE("sdk_version"), SDK_VERSION) + "}";
        SecureZeroMemory(&ver[0], ver.size());
        const std::string endpoint = OBFUSCATE("/api/client/init");
        std::string nonce;
        std::string body = BuildRequest(payload, nonce);
        std::string raw = Post(endpoint, body);
        std::string dec = DecryptResponse(raw, endpoint, nonce);

        const auto document = detail::ParseObject(dec);
        if (!document.is_object()) throw std::runtime_error("Invalid initialization response");
        result.success          = JsonBool(dec, OBFUSCATE("success"));
        result.message          = BoundedJsonString(document, OBFUSCATE("message"), MAX_SERVER_MESSAGE_BYTES);
        result.status           = MessageToStatus(result.message);
        result.server_time = BoundedJsonString(document, OBFUSCATE("server_time"), MAX_PRODUCT_VALUE_BYTES);
        result.required_version = BoundedJsonString(document, OBFUSCATE("required_version"), MAX_PRODUCT_VALUE_BYTES);
        result.minimum_sdk_version = BoundedJsonString(document, OBFUSCATE("minimum_sdk_version"), MAX_PRODUCT_VALUE_BYTES);
        result.recommended_sdk_version = BoundedJsonString(document, OBFUSCATE("recommended_sdk_version"), MAX_PRODUCT_VALUE_BYTES);
        result.upgrade_message = BoundedJsonString(document, OBFUSCATE("upgrade_message"), MAX_SERVER_MESSAGE_BYTES);

        if (result.success) m_initialized = true;
    } catch (const std::exception&) {
        result.success = false;
        result.status  = Status::NetworkError;
        result.message = PublicRequestFailure();
        m_initialized = false;
        ClearSessionState();
    }
    return result;
}

LoginResult Client::Login(const std::string& license_key,
                           const std::string& product_id,
                           const std::string& level) {
    std::lock_guard<std::recursive_mutex> lock(m_request_mutex);
    LoginResult result;
    ClearSessionState();
    if (license_key.empty() || license_key.size() > MAX_LICENSE_KEY_BYTES ||
        product_id.size() > MAX_PRODUCT_VALUE_BYTES || level.size() > MAX_PRODUCT_VALUE_BYTES) {
        result.status = Status::InvalidKey;
        result.message = OBFUSCATE("INVALID_INPUT");
        return result;
    }
    if (!m_initialized) {
        result.status = Status::ServerError;
        result.message = OBFUSCATE("NOT_INITIALIZED");
        return result;
    }
    try {
        std::string hw = hwid::Collect();
        std::string previousHwid = hwid::CollectPrevious();
        std::string legacyHwid = hwid::CollectLegacy();
        std::string version = GetVersion();
        std::string payload = std::string("{") +
            JsonStr(OBFUSCATE("license_key"), license_key) + "," +
            JsonStr(OBFUSCATE("hwid"), hw) + "," +
            JsonStr(OBFUSCATE("legacy_hwid"), previousHwid) + "," +
            JsonStr(OBFUSCATE("legacy_hwid_v1"), legacyHwid) + "," +
            JsonStr(OBFUSCATE("version"), version) + "," +
            JsonStr(OBFUSCATE("sdk_version"), SDK_VERSION);
        if (!product_id.empty()) payload += "," + JsonStr(OBFUSCATE("product_id"), product_id);
        if (!level.empty())      payload += "," + JsonStr(OBFUSCATE("level"), level);
        payload += "}";
        if (!version.empty()) SecureZeroMemory(version.data(), version.size());
        if (!legacyHwid.empty()) SecureZeroMemory(legacyHwid.data(), legacyHwid.size());
        if (!previousHwid.empty()) SecureZeroMemory(previousHwid.data(), previousHwid.size());
        const std::string endpoint = OBFUSCATE("/api/client/login");
        std::string nonce;
        std::string body = BuildRequest(payload, nonce);
        std::string raw = Post(endpoint, body);
        std::string dec = DecryptResponse(raw, endpoint, nonce);

        const auto document = detail::ParseObject(dec);
        if (!document.is_object()) throw std::runtime_error("Invalid login response");
        result.success    = JsonBool(dec, OBFUSCATE("success"));
        result.message    = BoundedJsonString(document, OBFUSCATE("message"), MAX_SERVER_MESSAGE_BYTES);
        result.status     = MessageToStatus(result.message);
        result.token = BoundedJsonString(document, OBFUSCATE("token"), MAX_SESSION_TOKEN_BYTES, result.success);
        result.expires_at = BoundedJsonString(document, OBFUSCATE("expires_at"), MAX_PRODUCT_VALUE_BYTES);
        result.minimum_sdk_version = BoundedJsonString(document, OBFUSCATE("minimum_sdk_version"), MAX_PRODUCT_VALUE_BYTES);
        result.recommended_sdk_version = BoundedJsonString(document, OBFUSCATE("recommended_sdk_version"), MAX_PRODUCT_VALUE_BYTES);
        result.upgrade_message = BoundedJsonString(document, OBFUSCATE("upgrade_message"), MAX_SERVER_MESSAGE_BYTES);

        if (result.message.empty()) result.message = result.success ? OBFUSCATE("OK") : OBFUSCATE("REQUEST_FAILED");

        auto variables = document.find(OBFUSCATE("variables"));
        if (variables != document.end() && !variables->is_null()) {
            if (!variables->is_object() || variables->size() > MAX_VARIABLE_COUNT)
                throw std::runtime_error("Invalid variables response");
            for (auto item = variables->begin(); item != variables->end(); ++item) {
                if (item.key().empty() || item.key().size() > MAX_VARIABLE_NAME_BYTES ||
                    !item.value().is_string()) throw std::runtime_error("Invalid variable field");
                std::string value = item.value().get<std::string>();
                if (value.size() > MAX_VARIABLE_VALUE_BYTES) throw std::runtime_error("Variable too large");
                m_variables[item.key()] = value;
                result.variables[item.key()] = std::move(value);
            }
        }

        if (result.success) {
            EncryptStore(m_enc_token,       result.token);
            EncryptStore(m_enc_expires_at,  result.expires_at);
            EncryptStore(m_enc_license_key, license_key);
            m_logged_in   = true;
        }
    } catch (const std::exception&) {
        result.success = false;
        result.status  = Status::NetworkError;
        result.message = PublicRequestFailure();
        if (!result.token.empty()) SecureZeroMemory(result.token.data(), result.token.size());
        result.token.clear();
        ClearSessionState();
    }
    return result;
}

NewsResult Client::GetNews() {
    std::lock_guard<std::recursive_mutex> lock(m_request_mutex);
    NewsResult result;
    if (!m_initialized) {
        result.status = Status::ServerError;
        result.message = OBFUSCATE("NOT_INITIALIZED");
        return result;
    }
    try {
        const std::string endpoint = OBFUSCATE("/api/client/news");
        std::string nonce;
        std::string body = BuildRequest("{}", nonce);
        std::string raw = Post(endpoint, body);
        std::string dec = DecryptResponse(raw, endpoint, nonce);

        result.success = JsonBool(dec, OBFUSCATE("success"));
        result.message = JsonGet(dec, OBFUSCATE("message"));
        result.status  = MessageToStatus(result.message);

        if (result.success) {
            const auto document = detail::ParseObject(dec);
            auto news = document.find(OBFUSCATE("news"));
            if (news == document.end() || !news->is_array() || news->size() > MAX_NEWS_ITEMS)
                throw std::runtime_error("Invalid news response");
            for (const auto& obj : *news) {
                if (!obj.is_object()) throw std::runtime_error("Invalid news item");
                NewsItem item;
                item.id = BoundedJsonString(obj, OBFUSCATE("id"), MAX_PRODUCT_VALUE_BYTES);
                item.title = BoundedJsonString(obj, OBFUSCATE("title"), MAX_SERVER_MESSAGE_BYTES);
                item.content = BoundedJsonString(obj, OBFUSCATE("content"), MAX_NEWS_FIELD_BYTES);
                item.color = BoundedJsonString(obj, OBFUSCATE("color"), 32);
                item.created_at = BoundedJsonString(obj, OBFUSCATE("created_at"), MAX_PRODUCT_VALUE_BYTES);
                result.items.push_back(item);
            }
        }
    } catch (const std::exception&) {
        result.success = false;
        result.status = Status::NetworkError;
        result.message = PublicRequestFailure();
    }
    return result;
}

SimpleResult Client::Heartbeat() {
    std::lock_guard<std::recursive_mutex> lock(m_request_mutex);
    SimpleResult result;
    if (!m_logged_in) {
        result.status = Status::SessionExpired;
        result.message = OBFUSCATE("SESSION_EXPIRED");
        return result;
    }
    try {
        std::string token = GetSessionToken();
        std::string payload = std::string("{") + JsonStr(OBFUSCATE("token"), token) + "," +
            JsonStr(OBFUSCATE("hwid"), GetHwid()) + "}";
        SecureZeroMemory(&token[0], token.size());
        const std::string endpoint = OBFUSCATE("/api/client/heartbeat");
        std::string nonce;
        std::string body = BuildRequest(payload, nonce);
        std::string raw = Post(endpoint, body);
        std::string dec = DecryptResponse(raw, endpoint, nonce);
        result.success  = JsonBool(dec, OBFUSCATE("success"));
        result.message  = JsonGet(dec, OBFUSCATE("message"));
        result.status   = MessageToStatus(result.message);
        const std::string rotatedToken = JsonGet(dec, OBFUSCATE("token"));
        if (result.success && (rotatedToken.empty() || rotatedToken.size() > MAX_SESSION_TOKEN_BYTES))
            throw std::runtime_error("Invalid rotated token");
        if (result.success) EncryptStore(m_enc_token, rotatedToken);
        if (!result.success) ClearSessionState();
    } catch (const std::exception&) {
        result.success = false;
        result.status  = Status::NetworkError;
        result.message = PublicRequestFailure();
        ClearSessionState();
    }
    return result;
}

SimpleResult Client::Logout() {
    std::lock_guard<std::recursive_mutex> lock(m_request_mutex);
    SimpleResult result;
    if (!m_logged_in) {
        ClearSessionState();
        result.status = Status::SessionExpired;
        result.message = OBFUSCATE("SESSION_EXPIRED");
        return result;
    }
    try {
        std::string token = GetSessionToken();
        std::string payload = std::string("{") + JsonStr(OBFUSCATE("token"), token) + "," +
            JsonStr(OBFUSCATE("hwid"), GetHwid()) + "}";
        SecureZeroMemory(&token[0], token.size());
        const std::string endpoint = OBFUSCATE("/api/client/logout");
        std::string nonce;
        std::string body = BuildRequest(payload, nonce);
        std::string raw = Post(endpoint, body);
        std::string dec = DecryptResponse(raw, endpoint, nonce);
        result.success  = JsonBool(dec, OBFUSCATE("success"));
        result.message  = JsonGet(dec, OBFUSCATE("message"));
        result.status   = MessageToStatus(result.message);
    } catch (...) {}
    ClearSessionState();
    return result;
}

SimpleResult Client::ValidateSession() {
    std::lock_guard<std::recursive_mutex> lock(m_request_mutex);
    SimpleResult result;
    if (!m_logged_in) {
        result.status = Status::SessionExpired;
        result.message = OBFUSCATE("SESSION_EXPIRED");
        return result;
    }
    try {
        std::string token = GetSessionToken();
        std::string payload = std::string("{") + JsonStr(OBFUSCATE("token"), token) + "," +
            JsonStr(OBFUSCATE("hwid"), GetHwid()) + "}";
        SecureZeroMemory(&token[0], token.size());
        const std::string endpoint = OBFUSCATE("/api/client/validate");
        std::string nonce;
        std::string body = BuildRequest(payload, nonce);
        std::string raw = Post(endpoint, body);
        std::string dec = DecryptResponse(raw, endpoint, nonce);
        result.success  = JsonBool(dec, OBFUSCATE("success"));
        result.message  = JsonGet(dec, OBFUSCATE("message"));
        result.status   = MessageToStatus(result.message);
        const std::string rotatedToken = JsonGet(dec, OBFUSCATE("token"));
        if (result.success && (rotatedToken.empty() || rotatedToken.size() > MAX_SESSION_TOKEN_BYTES))
            throw std::runtime_error("Invalid rotated token");
        if (result.success) EncryptStore(m_enc_token, rotatedToken);
        if (!result.success) ClearSessionState();
    } catch (const std::exception&) {
        result.success = false;
        result.status  = Status::NetworkError;
        result.message = PublicRequestFailure();
        ClearSessionState();
    }
    return result;
}

std::vector<unsigned char> Client::DownloadFile(const std::string& name) {
    std::lock_guard<std::recursive_mutex> lock(m_request_mutex);
    if (!m_logged_in || name.empty() || name.size() > MAX_RESOURCE_NAME_BYTES) return {};
    SecurityCheck();
    try {
        std::string token = GetSessionToken();
        std::string deviceHwid = GetHwid();
        std::string ticketPayload = std::string("{") +
            JsonStr(OBFUSCATE("token"), token) + "," +
            JsonStr(OBFUSCATE("hwid"), deviceHwid) + "," +
            JsonStr(OBFUSCATE("name"), name) + "}";
        const std::string ticketEndpoint = OBFUSCATE("/api/client/download-ticket");
        std::string ticketNonce;
        std::string ticketBody = BuildRequest(ticketPayload, ticketNonce);
        std::string ticketRaw = Post(ticketEndpoint, ticketBody);
        std::string ticketResponse = DecryptResponse(ticketRaw, ticketEndpoint, ticketNonce);
        if (!JsonBool(ticketResponse, OBFUSCATE("success"))) {
            SecureZeroMemory(token.data(), token.size());
            SecureZeroMemory(deviceHwid.data(), deviceHwid.size());
            return {};
        }
        std::string ticket = JsonGet(ticketResponse, OBFUSCATE("ticket"));
        std::string ticketToken = JsonGet(ticketResponse, OBFUSCATE("token"));
        const std::string ticketFileId = JsonGet(ticketResponse, OBFUSCATE("file_id"));
        const std::string ticketHash = JsonGet(ticketResponse, OBFUSCATE("sha256"));
        const std::string ticketVersion = JsonGet(ticketResponse, OBFUSCATE("version"));
        const std::string ticketFileType = JsonGet(ticketResponse, OBFUSCATE("file_type"));
        if (ticket.empty() || ticket.size() > MAX_SESSION_TOKEN_BYTES || ticketToken.empty() ||
            ticketToken.size() > MAX_SESSION_TOKEN_BYTES || ticketFileId.empty() ||
            !IsLowerHexDigest(ticketHash) || ticketVersion.empty() || ticketFileType.empty()) {
            SecureZeroMemory(token.data(), token.size());
            SecureZeroMemory(deviceHwid.data(), deviceHwid.size());
            return {};
        }
        SecureZeroMemory(token.data(), token.size());
        token = ticketToken;
        EncryptStore(m_enc_token, ticketToken);
        std::string payload = std::string("{") +
            JsonStr(OBFUSCATE("token"), token) + "," +
            JsonStr(OBFUSCATE("hwid"), deviceHwid) + "," +
            JsonStr(OBFUSCATE("name"), name) + "," +
            JsonStr(OBFUSCATE("ticket"), ticket) + "}";
        SecureZeroMemory(ticketToken.data(), ticketToken.size());
        
        const std::string endpoint = OBFUSCATE("/api/client/download");
        std::string nonce;
        std::string body = BuildRequest(payload, nonce);
        std::string raw = Post(endpoint, body);
        std::string dec = DecryptResponse(raw, endpoint, nonce);
        const std::string rotatedToken = JsonGet(dec, OBFUSCATE("token"));
        if (rotatedToken.empty() || rotatedToken.size() > MAX_SESSION_TOKEN_BYTES)
            throw std::runtime_error("Invalid rotated token");
        EncryptStore(m_enc_token, rotatedToken);

        if (JsonBool(dec, OBFUSCATE("success"))) {
            std::string b64_data = JsonGet(dec, OBFUSCATE("data"));
            const std::string encryption = JsonGet(dec, OBFUSCATE("encryption"));
            const std::string fileId = JsonGet(dec, OBFUSCATE("file_id"));
            const std::string responseName = JsonGet(dec, OBFUSCATE("name"));
            const std::string responseVersion = JsonGet(dec, OBFUSCATE("version"));
            const std::string responseFileType = JsonGet(dec, OBFUSCATE("file_type"));
            if (!b64_data.empty() && !fileId.empty() && responseName == name &&
                responseVersion == ticketVersion && responseFileType == ticketFileType &&
                encryption == OBFUSCATE("AES-256-GCM-TICKET-v2")) {
                std::string plaintext;
                const std::string context = OBFUSCATE("download-v2|") + token + "|" + deviceHwid + "|" + fileId;
                std::string downloadSecret = HmacSHA256Hex(ticket, context);
                plaintext = AES256CBCDecrypt(b64_data, downloadSecret);
                SecureZeroMemory(downloadSecret.data(), downloadSecret.size());
                std::vector<unsigned char> decoded(plaintext.begin(), plaintext.end());
                const std::string expectedHash = JsonGet(dec, OBFUSCATE("sha256"));
                const bool validHash = decoded.size() <= 100u * 1024u * 1024u &&
                    IsLowerHexDigest(expectedHash) && SHA256Hex(plaintext) == expectedHash &&
                    expectedHash == ticketHash && fileId == ticketFileId;
                if (!plaintext.empty()) SecureZeroMemory(plaintext.data(), plaintext.size());
                if (!validHash) {
                    if (!decoded.empty()) SecureZeroMemory(decoded.data(), decoded.size());
                    SecureZeroMemory(token.data(), token.size());
                    SecureZeroMemory(deviceHwid.data(), deviceHwid.size());
                    SecureZeroMemory(ticket.data(), ticket.size());
                    return {};
                }
                SecureZeroMemory(ticket.data(), ticket.size());
                SecureZeroMemory(token.data(), token.size());
                SecureZeroMemory(deviceHwid.data(), deviceHwid.size());
                return decoded;
            }
        }
        if (!token.empty()) SecureZeroMemory(token.data(), token.size());
        if (!deviceHwid.empty()) SecureZeroMemory(deviceHwid.data(), deviceHwid.size());
        if (!ticket.empty()) SecureZeroMemory(ticket.data(), ticket.size());
    } catch (...) {
        ClearSessionState();
    }
    return {};
}

bool Client::AutoUpdateLoader(const std::string& name, const std::string& currentVersion) {
    std::lock_guard<std::recursive_mutex> lock(m_request_mutex);
    if (!m_logged_in || name.empty() || name.size() > MAX_RESOURCE_NAME_BYTES ||
        currentVersion.empty() || currentVersion.size() > MAX_PRODUCT_VALUE_BYTES) return false;
    try {
        std::string token = GetSessionToken();
        std::string hwid = GetHwid();
        std::string payload = std::string("{") +
            JsonStr(OBFUSCATE("token"), token) + "," +
            JsonStr(OBFUSCATE("hwid"), hwid) + "," +
            JsonStr(OBFUSCATE("name"), name) + "}";
        const std::string endpoint = OBFUSCATE("/api/client/download-ticket");
        std::string nonce;
        std::string response = DecryptResponse(Post(endpoint, BuildRequest(payload, nonce)), endpoint, nonce);
        SecureZeroMemory(token.data(), token.size());
        SecureZeroMemory(hwid.data(), hwid.size());
        // A file-level denial issues no ticket and leaves the session token unchanged.
        if (!JsonBool(response, OBFUSCATE("success"))) {
            const auto reason = JsonGet(response, OBFUSCATE("message"));
            if (reason != "FILE_NOT_FOUND" && reason != "PRODUCT_NOT_AUTHORIZED" &&
                reason != "DOWNLOAD_LIMIT_REACHED")
                ClearSessionState();
            return false;
        }
        std::string rotatedToken = JsonGet(response, OBFUSCATE("token"));
        std::string latestVersion = JsonGet(response, OBFUSCATE("version"));
        std::string fileType = JsonGet(response, OBFUSCATE("file_type"));
        if (rotatedToken.empty() || rotatedToken.size() > MAX_SESSION_TOKEN_BYTES)
            throw std::runtime_error("Invalid rotated token");
        EncryptStore(m_enc_token, rotatedToken);
        if (fileType != OBFUSCATE("loader") ||
            latestVersion.empty() || latestVersion == currentVersion) return false;

        std::vector<unsigned char> update = DownloadFile(name);
        if (!IsValidPortableExecutable(update)) {
            if (!update.empty()) SecureZeroMemory(update.data(), update.size());
            return false;
        }
        std::vector<wchar_t> pathBuffer(32768);
        DWORD pathLength = GetModuleFileNameW(nullptr, pathBuffer.data(), static_cast<DWORD>(pathBuffer.size()));
        if (!pathLength || pathLength >= pathBuffer.size()) {
            SecureZeroMemory(update.data(), update.size());
            return false;
        }
        std::wstring target(pathBuffer.data(), pathLength);
        if (!IsAutoUpdatePathAllowed(target)) {
            SecureZeroMemory(update.data(), update.size());
            return false;
        }
        const std::string suffixAscii = SecureRandomHex(16);
        const std::wstring suffix(suffixAscii.begin(), suffixAscii.end());
        std::wstring staged = target + L".update." + suffix;
        std::wstring script = target + L".update." + suffix + L".cmd";
        HANDLE stagedFile = CreateFileW(staged.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                        FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_TEMPORARY |
                                        FILE_FLAG_WRITE_THROUGH, nullptr);
        if (stagedFile == INVALID_HANDLE_VALUE) {
            SecureZeroMemory(update.data(), update.size());
            return false;
        }
        DWORD written = 0;
        const bool wroteUpdate = WriteFile(stagedFile, update.data(), static_cast<DWORD>(update.size()),
                                           &written, nullptr) && written == update.size();
        const bool flushedUpdate = FlushFileBuffers(stagedFile) != FALSE;
        CloseHandle(stagedFile);
        SecureZeroMemory(update.data(), update.size());
        if (!wroteUpdate || !flushedUpdate) {
            DeleteFileW(staged.c_str());
            return false;
        }
        const std::string targetUtf8 = WideToUtf8(target.c_str());
        const std::string stagedUtf8 = WideToUtf8(staged.c_str());
        std::string commands = "@echo off\r\n:wait\r\ntasklist /FI \"PID eq " +
            std::to_string(GetCurrentProcessId()) + "\" | find \"" +
            std::to_string(GetCurrentProcessId()) + "\" >nul\r\nif not errorlevel 1 (timeout /t 1 /nobreak >nul & goto wait)\r\n" +
            "move /Y \"" + stagedUtf8 + "\" \"" + targetUtf8 + "\" >nul || (del \"%~f0\" & exit /b 1)\r\n" +
            "start \"\" \"" + targetUtf8 + "\"\r\ndel \"%~f0\"\r\n";
        HANDLE scriptFile = CreateFileW(script.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                        FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_TEMPORARY |
                                        FILE_FLAG_WRITE_THROUGH, nullptr);
        if (scriptFile == INVALID_HANDLE_VALUE) {
            DeleteFileW(staged.c_str());
            return false;
        }
        written = 0;
        const bool wroteScript = WriteFile(scriptFile, commands.data(), static_cast<DWORD>(commands.size()),
                                           &written, nullptr) && written == commands.size();
        const bool flushedScript = FlushFileBuffers(scriptFile) != FALSE;
        CloseHandle(scriptFile);
        if (!wroteScript || !flushedScript) {
            DeleteFileW(staged.c_str());
            DeleteFileW(script.c_str());
            return false;
        }
        std::wstring commandLine = L"cmd.exe /D /C \"\"" + script + L"\"\"";
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION process{};
        const BOOL launched = CreateProcessW(nullptr, commandLine.data(), nullptr, nullptr, FALSE,
                                             CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process);
        if (!launched) {
            DeleteFileW(staged.c_str());
            DeleteFileW(script.c_str());
            return false;
        }
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        return true;
    } catch (...) {
        ClearSessionState();
        return false;
    }
}

#ifdef ENAUTH_TESTING
bool Client::TestValidatePortableExecutable(const std::vector<unsigned char>& data) {
    return IsValidPortableExecutable(data);
}

bool Client::TestAutoUpdatePathAllowed(const std::wstring& path) {
    return IsAutoUpdatePathAllowed(path);
}

std::string Client::TestBoundedJsonString(const std::string& json,
                                          const std::string& key,
                                          size_t maximum,
                                          bool required) {
    const auto document = detail::ParseObject(json);
    if (!document.is_object()) throw std::runtime_error("Expected JSON object");
    return BoundedJsonString(document, key, maximum, required);
}

bool Client::TestAllowedServerUrl(const std::string& value) {
    return IsAllowedServerUrl(value);
}
#endif

void Client::StartHeartbeatThread(int interval_sec, std::function<void()> on_expire) {
    StopHeartbeatThread();
    const int boundedInterval = std::clamp(interval_sec, 10, 3600);
    {
        std::lock_guard<std::mutex> lock(m_hb_mutex);
        m_hb_callback = std::move(on_expire);
        m_hb_running = true;
    }
    m_hb_thread = std::thread([this, boundedInterval]() {
        HideThread();
        std::unique_lock<std::mutex> lock(m_hb_mutex);
        while (m_hb_running.load()) {
            if (m_hb_wakeup.wait_for(lock, std::chrono::seconds(boundedInterval),
                                     [this] { return !m_hb_running.load(); })) break;
            lock.unlock();
            const auto result = Heartbeat();
            lock.lock();
            if (!result.success) {
                m_hb_running = false;
                auto callback = m_hb_callback;
                lock.unlock();
                if (callback) {
                    try { callback(); } catch (...) {}
                }
                return;
            }
        }
    });
}

void Client::StopHeartbeatThread() {
    {
        std::lock_guard<std::mutex> lock(m_hb_mutex);
        m_hb_running = false;
    }
    m_hb_wakeup.notify_all();
    if (m_hb_thread.joinable()) {
        if (m_hb_thread.get_id() == std::this_thread::get_id()) {
            m_hb_thread.detach();
        } else {
            m_hb_thread.join();
        }
    }
    std::lock_guard<std::mutex> lock(m_hb_mutex);
    m_hb_callback = nullptr;
}

static void SehCheck() {
    __try {
        CloseHandle((HANDLE)0x1337);
    } __except (GetExceptionCode() == EXCEPTION_INVALID_HANDLE ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        // exit(0); // Aggressive handle check
    }
}

void Client::SecurityCheck() {
    auto t1 = std::chrono::high_resolution_clock::now();
    AntiDebug();
    if (CheckHardwareBreakpoints()) exit(0);
    if (CheckNtInformation()) exit(0);
    
    SehCheck();

    if (IsEmulated()) exit(0);
    CheckHooks();

    auto t2 = std::chrono::high_resolution_clock::now();
    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(t2 - t1).count();
    if (elapsed > 500) exit(0);

    HMODULE hWinHttp = GetModuleHandleA(OBFUSCATE("winhttp.dll").c_str());
    if (hWinHttp) {
        std::string funcName = OBFUSCATE("WinHttpSendRequest");
        auto pFunc = (BYTE*)GetProcAddress(hWinHttp, funcName.c_str());
        if (pFunc && (*pFunc == 0xE9 || *pFunc == 0xCC)) exit(0xCC);
    }

    // VM Detection
    // 1. Hypervisor bit in CPUID
    int cpuInfo[4];
    __cpuid(cpuInfo, 1);
    // if ((cpuInfo[2] >> 31) & 1) exit(0); // Hypervisor check (triggers on many dev PCs)

    // 2. Registry checks
    std::string vmKey = OBFUSCATE("HARDWARE\\Description\\System\\CentralProcessor\\0");
    HKEY hKey;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, vmKey.c_str(), 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        char buf[256]; DWORD len = sizeof(buf);
        if (RegQueryValueExA(hKey, OBFUSCATE("ProcessorNameString").c_str(), nullptr, nullptr, (LPBYTE)buf, &len) == ERROR_SUCCESS) {
            std::string cpuName = buf;
            // if (cpuName.find(OBFUSCATE("QEMU")) != std::string::npos || cpuName.find(OBFUSCATE("Virtual")) != std::string::npos) exit(0);
        }
        RegCloseKey(hKey);
    }

    // 3. module checks
    if (GetModuleHandleA(OBFUSCATE("VBoxGuest.sys").c_str()) || 
        GetModuleHandleA(OBFUSCATE("vmmouse.sys").c_str()) ||
        GetModuleHandleA(OBFUSCATE("vmusbmouse.sys").c_str()) ||
        GetModuleHandleA(OBFUSCATE("vboxguest.sys").c_str())) exit(0);
    
    // check for open windows
    std::string x64 = OBFUSCATE("The x64dbg");
    std::string ce = OBFUSCATE("Cheat Engine");
    if (FindWindowA(NULL, x64.c_str()) || FindWindowA(NULL, ce.c_str())) exit(0);
}

void Client::AntiDebug() {
    if (IsDebuggerPresent()) exit(0);
    BOOL isDebuggerPresent = FALSE;
    CheckRemoteDebuggerPresent(GetCurrentProcess(), &isDebuggerPresent);
    if (isDebuggerPresent) exit(0);

    const std::vector<std::string> dbgProcs = {
        OBFUSCATE("x64dbg.exe"), OBFUSCATE("x32dbg.exe"), OBFUSCATE("ollydbg.exe"), OBFUSCATE("windbg.exe"), 
        OBFUSCATE("cheatengine-x86_64.exe"), OBFUSCATE("cheatengine-i386.exe"), OBFUSCATE("ida64.exe"), OBFUSCATE("ida.exe"),
        OBFUSCATE("HTTPDebuggerUI.exe"), OBFUSCATE("HTTPDebuggerSvc.exe"), OBFUSCATE("ProcessHacker.exe"), 
        OBFUSCATE("Scylla.exe"), OBFUSCATE("x96dbg.exe"), OBFUSCATE("Dbgview.exe"), OBFUSCATE("Fiddler.exe"),
        OBFUSCATE("Wireshark.exe"), OBFUSCATE("dumpcap.exe"), OBFUSCATE("dnSpy.exe")
    };

    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32 pe;
        pe.dwSize = sizeof(pe);
        if (Process32First(hSnap, &pe)) {
            do {
#ifdef UNICODE
                std::string name = WideToUtf8(pe.szExeFile);
#else
                std::string name = pe.szExeFile;
#endif
                for (const auto& dbg : dbgProcs) {
                    if (_stricmp(name.c_str(), dbg.c_str()) == 0) {
                        CloseHandle(hSnap);
                        // exit(0); // Aggressive process check
                    }
                }
            } while (Process32Next(hSnap, &pe));
        }
        CloseHandle(hSnap);
    }

    // OutputDebugString check
    SetLastError(0);
    OutputDebugStringA(OBFUSCATE("EnAuth_Check").c_str());
    if (GetLastError() == 0 && IsDebuggerPresent()) exit(0);
}

bool Client::CheckHardwareBreakpoints() {
    CONTEXT ctx = { 0 };
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (GetThreadContext(GetCurrentThread(), &ctx)) {
        if (ctx.Dr0 != 0 || ctx.Dr1 != 0 || ctx.Dr2 != 0 || ctx.Dr3 != 0) return true;
    }
    return false;
}

bool Client::CheckNtInformation() {
    HMODULE hNtdll = GetModuleHandleA(OBFUSCATE("ntdll.dll").c_str());
    if (!hNtdll) return false;

    auto pNtQueryInfo = (pNtQueryInformationProcess)GetProcAddress(hNtdll, OBFUSCATE("NtQueryInformationProcess").c_str());
    if (!pNtQueryInfo) return false;

    DWORD_PTR debugPort = 0;
    NTSTATUS status = pNtQueryInfo(GetCurrentProcess(), (PROCESSINFOCLASS)ProcessDebugPort, &debugPort, sizeof(debugPort), NULL);
    if (status == 0 && debugPort != 0) return true;

    DWORD debugFlags = 0;
    status = pNtQueryInfo(GetCurrentProcess(), (PROCESSINFOCLASS)ProcessDebugFlags, &debugFlags, sizeof(debugFlags), NULL);
    if (status == 0 && debugFlags == 0) return true;

    HANDLE debugObject = NULL;
    status = pNtQueryInfo(GetCurrentProcess(), (PROCESSINFOCLASS)ProcessDebugObjectHandle, &debugObject, sizeof(debugObject), NULL);
    if (status == 0 && debugObject != NULL) return true;

    return false;
}

void Client::HideThread() {
    HMODULE hNtdll = GetModuleHandleA(OBFUSCATE("ntdll.dll").c_str());
    if (!hNtdll) return;

    auto pNtSetInfo = (pNtSetInformationThread)GetProcAddress(hNtdll, OBFUSCATE("NtSetInformationThread").c_str());
    if (!pNtSetInfo) return;

    pNtSetInfo(GetCurrentThread(), (THREADINFOCLASS)ThreadHideFromDebugger, NULL, 0);
}

void Client::CheckHooks() {
    HMODULE hMod = GetModuleHandleA(OBFUSCATE("winhttp.dll").c_str());
    if (hMod) {
        BYTE* pFunc = (BYTE*)GetProcAddress(hMod, OBFUSCATE("WinHttpSendRequest").c_str());
        if (pFunc && (*pFunc == 0xE9 || *pFunc == 0xCC || *pFunc == 0xEB)) exit(0);
    }
    
    hMod = GetModuleHandleA(OBFUSCATE("kernel32.dll").c_str());
    if (hMod) {
        BYTE* pFunc = (BYTE*)GetProcAddress(hMod, OBFUSCATE("IsDebuggerPresent").c_str());
        if (pFunc && (*pFunc == 0xE9 || *pFunc == 0xCC || *pFunc == 0xEB)) exit(0);
    }
}

bool Client::IsEmulated() {
    // Timing check: __rdtsc measures CPU cycles
    unsigned __int64 t1 = __rdtsc();
    for (volatile int i = 0; i < 1000; i++) {
        // Simple loop
    }
    unsigned __int64 t2 = __rdtsc();
    
    // If the loop took an impossible amount of time (too fast or way too slow), 
    // it's likely being emulated or traced.
    unsigned __int64 diff = t2 - t1;
    if (diff < 10 || diff > 1000000) return true;
    
    return false;
}

} // namespace enauth
