#include "enauth.h"
#include "string_obfuscation.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <conio.h>
#include <iostream>
#include <string>
#include <thread>

namespace {

void ClearSensitive(std::string& value) {
    std::fill(value.begin(), value.end(), '\0');
    value.clear();
}

const char* StatusName(enauth::Status status) {
    switch (status) {
        case enauth::Status::Success: return "success";
        case enauth::Status::InvalidApp: return "invalid application";
        case enauth::Status::OutdatedVersion: return "outdated version";
        case enauth::Status::InvalidKey: return "invalid license";
        case enauth::Status::ExpiredKey: return "expired license";
        case enauth::Status::BannedKey: return "banned license";
        case enauth::Status::BannedHwid: return "banned hardware";
        case enauth::Status::MaxHwids: return "hardware limit reached";
        case enauth::Status::SessionExpired: return "session expired";
        case enauth::Status::NetworkError: return "network error";
        case enauth::Status::ServerError: return "server error";
        case enauth::Status::DecryptError: return "decryption error";
        case enauth::Status::ReplayAttack: return "replay rejected";
        case enauth::Status::LevelRequired: return "product level required";
        case enauth::Status::LevelNotAllowed: return "product level denied";
        case enauth::Status::SuspiciousLogin: return "suspicious login";
        default: return "unknown error";
    }
}

}  // namespace

int main() {
    // Compile-time application configuration. Replace the placeholders
    // below with the values from your EnAuth admin panel before building.
    const std::string serverUrl = OBFUSCATE("https://auth.olsoftwares.com");
    const std::string appId = OBFUSCATE("REPLACE_WITH_APPLICATION_ID");
    const std::string appVersion = OBFUSCATE("1.0.0");
    const std::string responsePublicKey = OBFUSCATE("REPLACE_WITH_RESPONSE_SIGNING_PUBLIC_KEY");
    // For a restricted file, select its product by ID or level at login.
    const std::string productId = OBFUSCATE("");
    const std::string productLevel = OBFUSCATE("");
    // Use the exact internal name from App Files. Leave portal downloads off.
    const std::string downloadName = OBFUSCATE("");
    const std::string loaderName = OBFUSCATE("loader.exe");
    const std::string loaderVersion = OBFUSCATE("1.0.0");
    constexpr int heartbeatSeconds = 30;

    if (appId == "REPLACE_WITH_APPLICATION_ID" ||
        responsePublicKey == "REPLACE_WITH_RESPONSE_SIGNING_PUBLIC_KEY") {
        std::cerr << "Configure the application ID and response-signing public key in main.cpp before building.\n";
        return 2;
    }

    std::string licenseKey;
    std::cout << "License key: ";
    std::getline(std::cin, licenseKey);

    if (licenseKey.empty()) {
        std::cerr << "A license key is required.\n";
        return 2;
    }

    enauth::Client client(serverUrl, appId, appVersion, responsePublicKey);

    const auto init = client.Init();
    if (!init.success) {
        std::cerr << "Initialization failed (" << StatusName(init.status)
                  << "): " << init.message << '\n';
        if (!init.required_version.empty()) {
            std::cerr << "Required version: " << init.required_version << '\n';
        }
        ClearSensitive(licenseKey);
        return 1;
    }

    auto login = client.Login(licenseKey, productId, productLevel);
    ClearSensitive(licenseKey);
    if (!login.success) {
        ClearSensitive(login.token);
        std::cerr << "Login failed (" << StatusName(login.status)
                  << "): " << login.message << '\n';
        return 1;
    }

    ClearSensitive(login.token);

    const auto validation = client.ValidateSession();
    if (!validation.success) {
        std::cerr << "Session validation failed (" << StatusName(validation.status)
                  << "): " << validation.message << '\n';
        client.Logout();
        return 1;
    }

    if (client.AutoUpdateLoader(loaderName, loaderVersion)) {
        std::cout << "A verified loader update was staged. Restarting now.\n";
        client.Logout();
        return 0;
    }
    if (!client.IsLoggedIn()) {
        std::cerr << "Session lost while checking for loader updates.\n";
        return 1;
    }

    std::cout << "Authenticated and session verified successfully.\n";
    std::cout << "License expires: " << (login.expires_at.empty() ? "Lifetime" : login.expires_at) << '\n';

    for (const auto& [name, value] : login.variables) {
        std::cout << "Variable " << name << " = " << value << '\n';
    }

    const auto news = client.GetNews();
    if (news.success && !news.items.empty()) {
        std::cout << "Latest news: " << news.items.front().title << '\n';
    }

    if (!downloadName.empty()) {
        auto fileData = client.DownloadFile(downloadName);
        if (fileData.empty()) {
            std::cerr << "Protected download failed. Check the internal name and product access.\n";
            client.Logout();
            return 1;
        }
        std::cout << "Verified session-bound payload loaded in memory ("
                  << fileData.size() << " bytes).\n";
        // Consume the protected payload directly from memory here. Do not
        // write decrypted bytes to disk. Wipe them as soon as processing ends.
        SecureZeroMemory(fileData.data(), fileData.size());
    }

    std::atomic<bool> sessionLost{false};
    client.StartHeartbeatThread(heartbeatSeconds, [&sessionLost]() {
        sessionLost = true;
    });

    std::cout << "Protected session active. Press Enter to log out.\n";
    while (!sessionLost) {
        if (_kbhit() && _getch() == '\r') break;
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    client.StopHeartbeatThread();
    if (sessionLost) {
        std::cerr << "Session protection stopped the application after heartbeat failures.\n";
        return 1;
    }

    client.Logout();
    std::cout << "Logged out securely.\n";
    return 0;
}
