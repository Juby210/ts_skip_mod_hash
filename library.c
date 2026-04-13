#include <windows.h>
#include <stdint.h>
#include <psapi.h>

__declspec(dllexport) long scs_telemetry_init(const unsigned int _, const void* __) {
    return 0;
}

#define INRANGE(x,a,b) (x >= a && x <= b)
#define getBits(x) (INRANGE((x&(~0x20)),'A','F') ? ((x&(~0x20)) - 'A' + 0xa) : (INRANGE(x,'0','9') ? x - '0' : 0))
#define getByte(x) (getBits(x[0]) << 4 | getBits(x[1]))

uintptr_t FindPattern(const char* signature) {
    MODULEINFO modInfo;
    GetModuleInformation(GetCurrentProcess(), GetModuleHandle(NULL), &modInfo, sizeof(MODULEINFO));

    const uintptr_t baseAddress = (uintptr_t)modInfo.lpBaseOfDll;
    const DWORD sizeOfImage = modInfo.SizeOfImage;

    const char* pat = signature;
    uintptr_t firstMatch = 0;

    for (uintptr_t pCur = baseAddress; pCur < baseAddress + sizeOfImage; pCur++) {
        if (!*pat) return firstMatch;

        if (*(PBYTE)pat == '\?' || *(BYTE*)pCur == getByte(pat)) {
            if (!firstMatch) firstMatch = pCur;
            if (!pat[2]) return firstMatch;

            if (*(PBYTE)pat == '\?') {
                pat += 2;
            } else {
                pat += 3;
            }
        } else {
            pat = signature;
            firstMatch = 0;
        }
    }
    return 0;
}

DWORD WINAPI ApplyPatch(LPVOID _) {
    const char* pattern = "E8 ? ? ? ? 48 8B E8 48 39 46 70 0F 83";
    const uintptr_t matchAddress = FindPattern(pattern);

    if (matchAddress != 0) {
        const uintptr_t targetAddress1 = matchAddress + 7; // E8 -> 46
        const uintptr_t targetAddress2 = matchAddress + 8; // 48 -> 70

        DWORD oldProtect;
        if (VirtualProtect((void*)targetAddress1, 2, PAGE_EXECUTE_READWRITE, &oldProtect)) {
            *(volatile uint8_t*)targetAddress1 = 0x46;
            *(volatile uint8_t*)targetAddress2 = 0x70;

            VirtualProtect((void*)targetAddress1, 2, oldProtect, &oldProtect);
        }
    }

    return 0;
}

BOOL APIENTRY DllMain(const HMODULE hModule, const DWORD ul_reason_for_call, LPVOID _) {
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        CreateThread(NULL, 0, ApplyPatch, NULL, 0, NULL);
    }
    return TRUE;
}
