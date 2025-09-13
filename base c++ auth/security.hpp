#ifndef SECURITY_HPP
#define SECURITY_HPP

#include <Windows.h>
#include <winternl.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <intrin.h>
#include <memory>
#include <string>
#include <vector>
#include <random>
#include <chrono>
#include <thread>
#include <algorithm>
#include <fstream>
#include <sstream>
#include <functional>

// Definition for undocumented NT functions
typedef NTSTATUS(NTAPI* pfnNtQueryInformationProcess)(
    IN HANDLE ProcessHandle,
    IN PROCESSINFOCLASS ProcessInformationClass,
    OUT PVOID ProcessInformation,
    IN ULONG ProcessInformationLength,
    OUT PULONG ReturnLength OPTIONAL);

// Define missing structures for VM detection
typedef struct _SYSTEM_DEVICE_INFORMATION {
    ULONG NumberOfDisks;
    ULONG NumberOfFloppies;
    ULONG NumberOfCdRoms;
    ULONG NumberOfTapes;
    ULONG NumberOfSerialPorts;
    ULONG NumberOfParallelPorts;
} SYSTEM_DEVICE_INFORMATION, * PSYSTEM_DEVICE_INFORMATION;

// Define the missing enumeration value
#define SystemDeviceInformation (SYSTEM_INFORMATION_CLASS)2

// Define missing PEB field accessor for NtGlobalFlag
#define GetNtGlobalFlag(pPeb) (*(ULONG*)((PBYTE)pPeb + 0x68))

// Macro to get encrypted strings using a custom key
#define SECURE_STR(str) SecureEncrypt::encrypt(str)

namespace SecureEncrypt {
    // Constants for robust encryption
    constexpr unsigned long long KEY_PRIME_1 = 0x1F0D3804F;
    constexpr unsigned long long KEY_PRIME_2 = 0x2AB5CC93L;
    constexpr unsigned long long KEY_ENTROPY = 0x7F4A1C9BL;

    // Class for string encryption with runtime protection
    class SecureString {
    private:
        std::vector<unsigned char> _data;
        unsigned long long _key;

        // Generate a unique key for this instance
        static unsigned long long generateKey() {
            auto now = std::chrono::high_resolution_clock::now().time_since_epoch().count();
            return static_cast<unsigned long long>(now ^ KEY_ENTROPY ^
                (__rdtsc() & 0xFFFFFFFFFFFFFFFFULL));
        }

    public:
        // Constructor that encrypts the string with a unique key
        SecureString(const char* str) : _key(generateKey()) {
            size_t len = strlen(str);
            _data.resize(len);

            for (size_t i = 0; i < len; i++) {
                unsigned char c = str[i];
                unsigned char encrypted = c ^ ((_key >> ((i % 8) * 8)) & 0xFF);
                _data[i] = encrypted;
            }
        }

        // Returns the decrypted string
        std::string decrypt() const {
            std::string result;
            result.resize(_data.size());

            for (size_t i = 0; i < _data.size(); i++) {
                unsigned char encrypted = _data[i];
                char decrypted = encrypted ^ ((_key >> ((i % 8) * 8)) & 0xFF);
                result[i] = decrypted;
            }

            return result;
        }
    };

    // Global function to encrypt strings
    inline SecureString encrypt(const char* str) {
        return SecureString(str);
    }
}

// Main namespace for security protections
namespace Security {
    // Structure to store protection settings
    struct SecurityConfig {
        bool enableAntiDebug = true;
        bool enableAntiVM = true;
        bool enableAntiTamper = true;
        bool enableAntiDump = true;
        bool enableAntiInjection = true;
        int checkIntervalMs = 2000; // Check interval in milliseconds
    };

    // Main security class
    class SecuritySystem {
    private:
        SecurityConfig _config;
        std::thread _securityThread;
        bool _running = false;
        bool _tamperDetected = false;
        unsigned long _originalChecksum = 0;
        std::vector<std::string> _protectedFiles;

        // List of known debuggers
        const std::vector<std::string> _knownDebuggers = {
            "ollydbg.exe", "x64dbg.exe", "x32dbg.exe", "windbg.exe", "ida64.exe",
            "ida.exe", "idag.exe", "idag64.exe", "idaw.exe", "idaw64.exe",
            "idaq.exe", "idaq64.exe", "idau.exe", "idau64.exe", "scylla.exe",
            "scylla_x64.exe", "scylla_x86.exe", "protection_id.exe", "charles.exe",
            "fiddler.exe", "wireshark.exe", "ghidra.exe", "dnspy.exe", "cheatengine.exe"
        };

        // List of known virtual machine files
        const std::vector<std::string> _virtualMachineFiles = {
            "VBoxService.exe", "VBoxTray.exe", "vmtoolsd.exe", "VMwareTray.exe",
            "VMwareService.exe", "vmusrvc.exe", "vmsrvc.exe", "prl_tools.exe",
            "prl_cc.exe", "xenservice.exe", "qemu-ga.exe"
        };

        // Calculate file checksum for integrity verification
        unsigned long calculateFileChecksum(const std::string& filePath) {
            std::ifstream file(filePath, std::ios::binary);
            if (!file) return 0;

            std::stringstream buffer;
            buffer << file.rdbuf();
            std::string content = buffer.str();

            unsigned long checksum = 0;
            for (char c : content) {
                checksum = ((checksum << 5) + checksum) + c;
            }

            return checksum;
        }

        // Check for debuggers
        bool checkForDebuggers() {
            // Check IsDebuggerPresent API
            if (IsDebuggerPresent()) {
                return true;
            }

            // Check NtGlobalFlag - using our accessor macro
            PPEB pPeb = (PPEB)__readgsqword(0x60);
            if (GetNtGlobalFlag(pPeb) & 0x70) {
                return true;
            }

            // Check BeingDebugged flag
            if (pPeb->BeingDebugged) {
                return true;
            }

            // Check for debuggers in processes
            HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (hSnapshot != INVALID_HANDLE_VALUE) {
                PROCESSENTRY32 pe32;
                pe32.dwSize = sizeof(PROCESSENTRY32);

                if (Process32First(hSnapshot, &pe32)) {
                    do {
                        std::string processName = pe32.szExeFile;
                        std::transform(processName.begin(), processName.end(), processName.begin(), ::tolower);

                        for (const auto& debugger : _knownDebuggers) {
                            if (processName == debugger) {
                                CloseHandle(hSnapshot);
                                return true;
                            }
                        }
                    } while (Process32Next(hSnapshot, &pe32));
                }
                CloseHandle(hSnapshot);
            }

            // Check for hardware breakpoints
            CONTEXT ctx = { 0 };
            ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;

            HANDLE hThread = GetCurrentThread();
            if (GetThreadContext(hThread, &ctx)) {
                if (ctx.Dr0 != 0 || ctx.Dr1 != 0 || ctx.Dr2 != 0 || ctx.Dr3 != 0) {
                    return true;
                }
            }

            return false;
        }

        // Check if we're running in a VM
        bool checkForVirtualMachine() {
            // Check for VM-related processes
            HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (hSnapshot != INVALID_HANDLE_VALUE) {
                PROCESSENTRY32 pe32;
                pe32.dwSize = sizeof(PROCESSENTRY32);

                if (Process32First(hSnapshot, &pe32)) {
                    do {
                        std::string processName = pe32.szExeFile;
                        std::transform(processName.begin(), processName.end(), processName.begin(), ::tolower);

                        for (const auto& vm : _virtualMachineFiles) {
                            if (processName == vm) {
                                CloseHandle(hSnapshot);
                                return true;
                            }
                        }
                    } while (Process32Next(hSnapshot, &pe32));
                }
                CloseHandle(hSnapshot);
            }

            // Check for virtual machine drivers
            SYSTEM_DEVICE_INFORMATION deviceInfo = { 0 };
            NTSTATUS status = NtQuerySystemInformation(
                SystemDeviceInformation,
                &deviceInfo,
                sizeof(deviceInfo),
                NULL
            );

            if (NT_SUCCESS(status)) {
                // Additional check to detect CPUID for VMware, VirtualBox, etc.
                int CPUInfo[4] = { 0 };
                __cpuid(CPUInfo, 1);
                if ((CPUInfo[2] >> 31) & 1) {
                    // Bit 31 of ECX is set when running in many VMs
                    return true;
                }

                // Check hypervisor signatures
                __cpuid(CPUInfo, 0x40000000);
                if (CPUInfo[0] >= 0x40000001) {
                    char vendor[13];
                    *reinterpret_cast<int*>(vendor + 0) = CPUInfo[1];
                    *reinterpret_cast<int*>(vendor + 4) = CPUInfo[2];
                    *reinterpret_cast<int*>(vendor + 8) = CPUInfo[3];
                    vendor[12] = '\0';

                    std::string vendorStr = std::string(vendor);
                    if (vendorStr.find("VMware") != std::string::npos ||
                        vendorStr.find("VirtualBox") != std::string::npos ||
                        vendorStr.find("Xen") != std::string::npos ||
                        vendorStr.find("KVMKVMKVM") != std::string::npos) {
                        return true;
                    }
                }
            }

            return false;
        }

        // Check if file has been tampered with
        bool checkForTampering() {
            for (const auto& file : _protectedFiles) {
                unsigned long currentChecksum = calculateFileChecksum(file);
                if (_originalChecksum != 0 && currentChecksum != _originalChecksum) {
                    return true;
                }
            }
            return false;
        }

        // Prevent process dumping
        void preventDumping() {
            // Change process flags to prevent memory dumps
            ULONG flags = 0x1F078B;
            HANDLE hProcess = GetCurrentProcess();

            typedef NTSTATUS(NTAPI* pNtSetInformationProcess)(
                IN HANDLE ProcessHandle,
                IN PROCESSINFOCLASS ProcessInformationClass,
                IN PVOID ProcessInformation,
                IN ULONG ProcessInformationLength);

            auto pfnNtSetInformationProcess = reinterpret_cast<pNtSetInformationProcess>(
                GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSetInformationProcess"));

            if (pfnNtSetInformationProcess) {
                NTSTATUS status = pfnNtSetInformationProcess(
                    hProcess,
                    (PROCESSINFOCLASS)0x1D, // ProcessBreakOnTermination
                    &flags,
                    sizeof(ULONG));
            }
        }

        // Check for malicious injections
        bool checkForInjection() {
            DWORD processId = GetCurrentProcessId();
            HANDLE hProcess = OpenProcess(
                PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
                FALSE,
                processId);

            if (hProcess) {
                HMODULE hModules[1024];
                DWORD cbNeeded;

                // List modules loaded in the process
                if (EnumProcessModules(hProcess, hModules, sizeof(hModules), &cbNeeded)) {
                    // Compare number of modules with a known base value
                    // If we have more modules than expected, there might be an injection
                    int numModules = cbNeeded / sizeof(HMODULE);

                    // Basic check - adapt as needed
                    // This is a simple example, you should define an appropriate base value
                    int expectedModules = 15; // Example - set expected number of DLLs

                    if (numModules > expectedModules) {
                        CloseHandle(hProcess);
                        return true;
                    }

                    // Check for suspicious DLLs
                    for (int i = 0; i < numModules; i++) {
                        char szModName[MAX_PATH];
                        if (GetModuleFileNameExA(hProcess, hModules[i], szModName, sizeof(szModName))) {
                            std::string moduleName = szModName;
                            std::transform(moduleName.begin(), moduleName.end(), moduleName.begin(), ::tolower);

                            // List of suspicious DLLs
                            std::vector<std::string> suspiciousDlls = {
                                "inject.dll", "hook.dll", "detours.dll", "frida", "iat_hook", "easyhook"
                            };

                            for (const auto& suspiciousDll : suspiciousDlls) {
                                if (moduleName.find(suspiciousDll) != std::string::npos) {
                                    CloseHandle(hProcess);
                                    return true;
                                }
                            }
                        }
                    }
                }
                CloseHandle(hProcess);
            }

            return false;
        }

        // Perform all security checks
        void performSecurityChecks() {
            if (_config.enableAntiDebug && checkForDebuggers()) {
                handleSecurityViolation("Debugger detected");
            }

            if (_config.enableAntiVM && checkForVirtualMachine()) {
                handleSecurityViolation("Virtual machine detected");
            }

            if (_config.enableAntiTamper && checkForTampering()) {
                _tamperDetected = true;
                handleSecurityViolation("File tampering detected");
            }

            if (_config.enableAntiInjection && checkForInjection()) {
                handleSecurityViolation("Code injection detected");
            }
        }

        // Function that executes when a security violation is detected
        void handleSecurityViolation(const std::string& reason) {
            // Log the violation in encrypted format
            std::string encryptedLog = "Security violation: " + reason;

            // Options for handling violations:
            // 1. Terminate the process
            // 2. Corrupt critical data
            // 3. Enter an infinite loop
            // 4. Send telemetry data to server

            // In the current example, we'll terminate the process
            TerminateProcess(GetCurrentProcess(), 0xDEAD);
        }

        // Main security thread
        void securityThreadFunc() {
            while (_running) {
                performSecurityChecks();
                std::this_thread::sleep_for(std::chrono::milliseconds(_config.checkIntervalMs));
            }
        }

    public:
        // Constructor with custom configuration
        SecuritySystem(const SecurityConfig& config = SecurityConfig()) : _config(config) {
            // Initialize protection system
            initialize();
        }

        // Destructor to clean up resources
        ~SecuritySystem() {
            stop();
        }

        // Initialize protection system
        bool initialize() {
            try {
                if (_config.enableAntiDump) {
                    preventDumping();
                }

                // Set up main file for anti-tamper
                char filePath[MAX_PATH];
                GetModuleFileNameA(NULL, filePath, MAX_PATH);
                _protectedFiles.push_back(filePath);

                // Calculate initial checksum
                _originalChecksum = calculateFileChecksum(filePath);

                // Initialize additional security data
                initializeAdditionalSecurity();

                return true;
            }
            catch (...) {
                return false;
            }
        }

        // Initialize additional protections
        void initializeAdditionalSecurity() {
            // Change memory characteristics to make analysis difficult
            DWORD oldProtect;
            HANDLE hProcess = GetCurrentProcess();

            // Hide important memory regions
            void* baseAddress = GetModuleHandleA(NULL);
            MEMORY_BASIC_INFORMATION mbi;

            if (VirtualQuery(baseAddress, &mbi, sizeof(mbi))) {
                VirtualProtect(baseAddress, mbi.RegionSize, PAGE_READWRITE, &oldProtect);
                // Modify PE headers to confuse analysis tools
                if (mbi.RegionSize > 1024) {
                    unsigned char* headerData = static_cast<unsigned char*>(baseAddress);
                    for (size_t i = 0; i < 512; i++) {
                        // Preserve critical PE header information
                        if (i > 64 && i < 128) continue;
                        headerData[i] ^= 0xFF;
                    }
                }
                VirtualProtect(baseAddress, mbi.RegionSize, oldProtect, &oldProtect);
            }
        }

        // Start monitoring system
        void start() {
            if (!_running) {
                _running = true;
                _securityThread = std::thread(&SecuritySystem::securityThreadFunc, this);
            }
        }

        // Stop monitoring system
        void stop() {
            if (_running) {
                _running = false;
                if (_securityThread.joinable()) {
                    _securityThread.join();
                }
            }
        }

        // Add a file for monitoring
        void addProtectedFile(const std::string& filePath) {
            _protectedFiles.push_back(filePath);
        }

        // Check if tampering occurred
        bool isTamperDetected() const {
            return _tamperDetected;
        }

        // Run an immediate check
        void checkNow() {
            performSecurityChecks();
        }
    };
}

// Utility function for additional string encryption at compile time
namespace StringEncryption {
    // Implementation of strings encrypted at compile time
    template <unsigned int Key, typename Char, size_t Size>
    class CompileTimeEncryptedString {
    private:
        Char _data[Size] = {};

    public:
        constexpr CompileTimeEncryptedString(const Char(&str)[Size]) {
            for (size_t i = 0; i < Size; i++) {
                _data[i] = str[i] ^ (Key + i);
            }
        }

        // Decrypt string at runtime
        std::basic_string<Char> decrypt() const {
            std::basic_string<Char> result;
            result.reserve(Size - 1); // -1 to remove null terminator

            for (size_t i = 0; i < Size - 1; i++) {
                result.push_back(_data[i] ^ (Key + i));
            }

            return result;
        }
    };

    // Helper to create encrypted string
    template <unsigned int Key = 0x7F4A1C9B, typename Char, size_t Size>
    constexpr auto make_encrypted_string(const Char(&str)[Size]) {
        return CompileTimeEncryptedString<Key, Char, Size>(str);
    }
}

// Macro to create strings encrypted at compile time
#define COMPILE_TIME_ENCRYPTED(str) StringEncryption::make_encrypted_string(str).decrypt().c_str()

// Utility class to encrypt sensitive data, such as API URLs
class ProtectedData {
private:
    static constexpr unsigned int DEFAULT_KEY = 0x7C94B723;
    static constexpr unsigned int URL_KEY = 0x9D83A41E;

public:
    // Encrypt URLs and other sensitive data
    template <size_t Size>
    static auto encryptURL(const char(&url)[Size]) {
        return StringEncryption::make_encrypted_string<URL_KEY>(url);
    }

    // Get protected API URL
    static std::string getAPIUrl() {
        // URL encrypted at compile time
        auto encrypted = encryptURL("http://3.82.99.68:3000/api");
        return encrypted.decrypt();
    }

    // Get any protected data by name
    static std::string getProtectedData(const std::string& dataName) {
        if (dataName == "api_url") {
            return getAPIUrl();
        }
        else if (dataName == "webhook_url") {
            auto encrypted = encryptURL("https://discord.com/api/webhooks/1358061076692074616/2Do21l9eMEi1lPDwVuVWUVMl4tDSMNxIz-yusrte_Lc_pHuo25AYVbT9lPwSoC3gPxrj");
            return encrypted.decrypt();
        }
        // Add other sensitive data as needed

        return "";
    }
};

// Namespace with functions for code protection and obfuscation
namespace CodeObfuscation {
    // Function to generate confusion noise
    inline void insertJunkCode() {
        volatile int x = 0;
        for (volatile int i = 0; i < 1000; i++) {
            x += i % 7;
            if (x > 10000) x = 0;
        }
    }

    // Confuse program flow to make static analysis difficult
    template<typename Func>
    inline auto obfuscate(Func&& func) {
        auto now = std::chrono::high_resolution_clock::now().time_since_epoch().count();
        auto result = func();
        auto end = std::chrono::high_resolution_clock::now().time_since_epoch().count();
        // Mix value to confuse
        volatile auto dummy = (now ^ end) % 255;
        return result;
    }

    // Verify integrity of critical functions
    inline bool verifyFunctionIntegrity() {
        // This simulates a code integrity check
        // In a real implementation, you should check checksums of critical functions
        return true;
    }
}

#endif // SECURITY_HPP