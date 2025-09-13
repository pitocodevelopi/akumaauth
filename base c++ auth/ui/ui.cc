#include "ui.hh"
#include "../globals.hh"
#include "../imgui/imgui.h"
#include "../imgui/imgui_internal.h"
#include "../auth/auth.hpp"

char Username[30] = "";
char Password[30] = "";
char Key[30] = "";
char DiscordID[30] = "";
char LoginUsername[30] = "";
char LoginPassword[30] = "";

std::string username = "";
std::string expiry = "";
std::string hwid = "";
std::string product = "";
std::string role = "";
std::string createdByUsername = "";

extern Auth::api mystic;

#define LOGIN_WIDTH  700
#define LOGIN_HEIGHT 500

void ui::render() {
    try {
        if (!globals.active) return;

        ImGui::SetNextWindowPos(ImVec2(window_pos.x, window_pos.y), ImGuiCond_Once);
        ImGui::SetNextWindowSize(ImVec2(LOGIN_WIDTH, LOGIN_HEIGHT));
        ImGui::SetNextWindowBgAlpha(1.0f);

        ImGui::Begin(window_title, &globals.active, window_flags);
        {
            ImGui::Text("Login com Discord ID");
            ImGui::InputText("Discord ID", DiscordID, IM_ARRAYSIZE(DiscordID));

            if (ImGui::Button("Login Discord")) 
            {
                try 
                {
                    mystic.init();
                    mystic.login(DiscordID);

                    if (mystic.response.success) 
                    {
                        username = mystic.user.username;
                        expiry = mystic.user.expiry;
                        hwid = mystic.user.hwid;
                        product = mystic.user.product;
                        role = mystic.user.role;
                        createdByUsername = mystic.user.createdByUsername;

                        MessageBoxA(NULL, "Login realizado com sucesso!", "Sucesso", MB_OK | MB_ICONINFORMATION);
                    }
                    else 
                    {
                        MessageBoxA(NULL, mystic.response.message.c_str(), "Erro", MB_OK | MB_ICONERROR);
                    }
                }
                catch (const std::exception& e) 
                {
                    MessageBoxA(NULL, "Erro ao realizar login", "Erro", MB_OK | MB_ICONERROR);
                }
            }

            ImGui::Separator();
            ImGui::Text("Registro / Login");
            ImGui::InputText("Username##register", Username, IM_ARRAYSIZE(Username));
            ImGui::InputText("Password##register", Password, IM_ARRAYSIZE(Password), ImGuiInputTextFlags_Password);
            ImGui::InputText("Key##register", Key, IM_ARRAYSIZE(Key));

            if (ImGui::Button("Registrar / Login")) 
            {
                try 
                {
                    mystic.init();
                    mystic.registerUser(Username, Password, Key);

                    if (mystic.response.success) {
                        username = mystic.user.username;
                        expiry = mystic.user.expiry;
                        hwid = mystic.user.hwid;
                        product = mystic.user.product;
                        role = mystic.user.role;

                        std::string message = mystic.response.isNewRegistration ?
                            "Registro realizado com sucesso!" :
                            "Login realizado com sucesso!";

                        MessageBoxA(NULL, message.c_str(), "Sucesso", MB_OK | MB_ICONINFORMATION);
                    }
                    else 
                    {
                        MessageBoxA(NULL, mystic.response.message.c_str(), "Erro", MB_OK | MB_ICONERROR);
                    }
                }
                catch (const std::exception& e) 
                {
                    MessageBoxA(NULL, "Erro ao processar requisição", "Erro", MB_OK | MB_ICONERROR);
                }
            }

            ImGui::Separator();
            ImGui::Text("Login com Chave");
            ImGui::InputText("Username##login", LoginUsername, IM_ARRAYSIZE(LoginUsername));
            ImGui::InputText("Password##login", LoginPassword, IM_ARRAYSIZE(LoginPassword), ImGuiInputTextFlags_Password);

            if (ImGui::Button("Login com Chave")) 
            {
                try 
                {
                    mystic.init();
                    mystic.loginKey(LoginUsername, LoginPassword);

                    if (mystic.response.success) 
                    {
                        username = mystic.user.username;
                        expiry = mystic.user.expiry;
                        hwid = mystic.user.hwid;
                        product = mystic.user.product;
                        role = mystic.user.role;

                        MessageBoxA(NULL, "Login realizado com sucesso!", "Sucesso", MB_OK | MB_ICONINFORMATION);
                    }
                    else 
                    {
                        MessageBoxA(NULL, mystic.response.message.c_str(), "Erro", MB_OK | MB_ICONERROR);
                    }
                }
                catch (const std::exception& e) 
                {
                    MessageBoxA(NULL, "Erro ao realizar login", "Erro", MB_OK | MB_ICONERROR);
                }
            }

            if (!username.empty()) 
            {
                ImGui::Separator();
                ImGui::Text("Informações do Usuário");
                ImGui::Text("Username: %s", username.c_str());
                ImGui::Text("Expiry: %s", expiry.c_str());
                ImGui::Text("HWID: %s", hwid.c_str());
                ImGui::Text("Product: %s", product.c_str());
                ImGui::Text("Role: %s", role.c_str());
                if (!createdByUsername.empty()) {
                    ImGui::Text("Criado por: %s", createdByUsername.c_str());
                }
            }
        }
        ImGui::End();
    }
    catch (const std::exception& e) {
        MessageBoxA(NULL, "Erro na interface", "Erro", MB_OK | MB_ICONERROR);
    }
}

void ui::init(LPDIRECT3DDEVICE9 device) {
    try {
        dev = device;

        ImGui::StyleColorsDark();

        if (window_pos.x == 0) {
            RECT screen_rect{};
            GetWindowRect(GetDesktopWindow(), &screen_rect);
            screen_res = ImVec2(float(screen_rect.right), float(screen_rect.bottom));
            window_pos = (screen_res - window_size) * 0.5f;
        }
    }
    catch (const std::exception& e) {
        MessageBoxA(NULL, "Erro ao inicializar interface", "Erro", MB_OK | MB_ICONERROR);
    }
}