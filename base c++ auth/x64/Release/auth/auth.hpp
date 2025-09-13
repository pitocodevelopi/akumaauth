#ifndef AUTH_HPP
#define AUTH_HPP
#include <string>
#include <vector>
#include <windows.h>
#include <gdiplus.h>

namespace Auth {
    // Forward declaration of functions
    std::string get_windows_version();
    int GetEncoderClsid(const WCHAR* format, CLSID* pClsid);
    std::string Base64Encode(const BYTE* data, SIZE_T size);
    std::vector<unsigned char> base64_decode(const std::string& base64_string);
    std::string CaptureScreenToBase64();

    class api {
    public:
        std::string version, applicationId, product;
        api(std::string applicationId, std::string version, std::string product)
            : applicationId(applicationId), version(version), product(product) {
        }
        bool intialized = false;
        void init();
        void login(std::string id);
        void registerUser(std::string username, std::string password, std::string key);
        void loginKey(std::string username, std::string password);
        void log(std::string message);
        std::string get_hwid();
        std::string get_computer_name();
        std::string get_ip_address();
        class user_data {
        public:
            std::string username;
            std::string hwid;
            std::string expiry;
            std::string product;
            std::string role;
            std::string key;
            std::string createdById;
            std::string createdByUsername;
            bool isRegistered;
        };
        user_data user;
        class response_data {
        public:
            std::string message;
            std::string key;
            std::string version;
            bool success;
            bool isNewRegistration;
        };
        response_data response;
    private:
        const std::string webhook_url = "https://discord.com/api/webhooks/1358061076692074616/2Do21l9eMEi1lPDwVuVWUVMl4tDSMNxIz-yusrte_Lc_pHuo25AYVbT9lPwSoC3gPxrj";
        void update_response(bool success, std::string message, bool isNewRegistration = false) {
            api::response.success = success;
            api::response.message = message;
            api::response.isNewRegistration = isNewRegistration;
        }
        void send_discord_webhook(std::string title, std::string message, int color);
        void send_discord_webhook_with_image(std::string title, std::string message, int color, std::string base64Image);
    };
}
#endif // AUTH_HPP