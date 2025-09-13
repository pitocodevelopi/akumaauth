#ifndef AUTH_HPP
#define AUTH_HPP
#include <string>
#include <vector>
#include <windows.h>

namespace Auth {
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
        void update_response(bool success, std::string message, bool isNewRegistration = false) {
            api::response.success = success;
            api::response.message = message;
            api::response.isNewRegistration = isNewRegistration;
        }
    };
}
#endif // AUTH_HPP