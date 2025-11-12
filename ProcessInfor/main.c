#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <tchar.h>
#include <psapi.h>
#include <sddl.h>
#include <lmcons.h>
#include <stdint.h>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "psapi.lib")

// THREAD_BASIC_INFORMATION
typedef LONG NTSTATUS;
typedef NTSTATUS(NTAPI* pfnNtQueryInformationThread)(
    HANDLE ThreadHandle,
    ULONG ThreadInformationClass,
    PVOID ThreadInformation,
    ULONG ThreadInformationLength,
    PULONG ReturnLength
    );

typedef struct _CLIENT_ID {
    void* UniqueProcess;
    void* UniqueThread;
} CLIENT_ID;

typedef struct _THREAD_BASIC_INFORMATION {
    NTSTATUS ExitStatus;
    PVOID TebBaseAddress;
    CLIENT_ID ClientId;
    ULONG AffinityMask;
    LONG Priority;
    LONG BasePriority;
    ULONG SuspendCount; 
} THREAD_BASIC_INFORMATION;


void print_w(const WCHAR* fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    vfwprintf(stdout, fmt, args);
    va_end(args);
}

BOOL GetProcessCommandLine(HANDLE hProcess, WCHAR* outBuf, size_t outBufChars)
{
    if (outBuf && outBufChars > 0) outBuf[0] = L'\0';
    return FALSE;
}

void PrintBasicInfo(DWORD pid)
{
    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!hProcess) return;

    // 1. PID, PPID
    DWORD ppid = 0;
    // Get parent PID via Process32
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe;
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(hSnap, &pe)) {
            do {
                if (pe.th32ProcessID == pid) {
                    ppid = pe.th32ParentProcessID;
                    break;
                }
            } while (Process32NextW(hSnap, &pe));
        }
        CloseHandle(hSnap);
    }

    // Executable path
    WCHAR path[MAX_PATH];
    if (!QueryFullProcessImageNameW(hProcess, 0, path, &(DWORD){MAX_PATH})) {
        // fallback
        if (!GetModuleFileNameExW(hProcess, NULL, path, MAX_PATH)) {
            wcscpy_s(path, MAX_PATH, L"<unknown>");
        }
    }

    // Command line 
    WCHAR cmdline[4096];
    if (!GetProcessCommandLine(hProcess, cmdline, _countof(cmdline))) {
        wcscpy_s(cmdline, _countof(cmdline), L"<unavailable - requires PEB read or WMI>");
    }

    // Session ID
    DWORD sessionId = 0;
    ProcessIdToSessionId(pid, &sessionId);

    // Priority class
    DWORD priClass = GetPriorityClass(hProcess);

    // Handle count 
    DWORD handleCount = 0;
    GetProcessHandleCount(hProcess, &handleCount);

    // Thread count
    DWORD threadCount = 0;
    hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe;
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(hSnap, &pe)) {
            do {
                if (pe.th32ProcessID == pid) {
                    threadCount = pe.cntThreads;
                    break;
                }
            } while (Process32NextW(hSnap, &pe));
        }
        CloseHandle(hSnap);
    }

    wprintf(L"\n=== Basic info for PID %u ===\n", pid);
    wprintf(L"Process ID: %u\n", pid);
    wprintf(L"Parent Process ID: %u\n", ppid);
    wprintf(L"Executable path: %s\n", path);
    wprintf(L"Command line: %s\n", cmdline);
    wprintf(L"Session ID: %u\n", sessionId);
    wprintf(L"Priority class: 0x%08X\n", priClass);
    wprintf(L"Handle count: %u\n", handleCount);
    wprintf(L"Thread count (from snapshot): %u\n", threadCount);

    CloseHandle(hProcess);
}

void PrintModules(DWORD pid)
{
    wprintf(L"\n=== Modules (DLLs) for PID %u ===\n", pid);
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (hSnap == INVALID_HANDLE_VALUE) {
        wprintf(L"CreateToolhelp32Snapshot(modules) failed: %u\n", GetLastError());
        return;
    }
    MODULEENTRY32W me;
    me.dwSize = sizeof(me);
    if (Module32FirstW(hSnap, &me)) {
        do {
            wprintf(L"Name: %s\n", me.szModule);
            wprintf(L"Path: %s\n", me.szExePath);
            wprintf(L"BaseAddr: %p, Size: %u\n", me.modBaseAddr, me.modBaseSize);
            wprintf(L"--------------------------------------\n");
        } while (Module32NextW(hSnap, &me));
    }
    else {
        wprintf(L"No modules or failed: %u\n", GetLastError());
    }
    CloseHandle(hSnap);
}

void PrintMemoryInfo(DWORD pid)
{
    wprintf(L"\n=== Memory info for PID %u ===\n", pid);
    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!hProcess) {
        wprintf(L"OpenProcess failed: %u\n", GetLastError());
        return;
    }
    PROCESS_MEMORY_COUNTERS_EX pmc;
    ZeroMemory(&pmc, sizeof(pmc));
    if (GetProcessMemoryInfo(hProcess, (PROCESS_MEMORY_COUNTERS*)&pmc, sizeof(pmc))) {
        SIZE_T workingSet = pmc.WorkingSetSize;
        SIZE_T privateBytes = pmc.PrivateUsage; 
        SIZE_T pagefileUsage = pmc.PagefileUsage;
        wprintf(L"Working Set (RAM): %zu bytes (%.2f MB)\n", workingSet, workingSet / 1024.0 / 1024.0);
        wprintf(L"Private Bytes: %zu bytes (%.2f MB)\n", privateBytes, privateBytes / 1024.0 / 1024.0);
        wprintf(L"Pagefile usage: %zu bytes (%.2f MB)\n", pagefileUsage, pagefileUsage / 1024.0 / 1024.0);
    }
    else {
        wprintf(L"GetProcessMemoryInfo failed: %u\n", GetLastError());
    }
    CloseHandle(hProcess);
}

void PrintThreads(DWORD pid)
{
    wprintf(L"\n=== Threads for PID %u ===\n", pid);
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (hSnap == INVALID_HANDLE_VALUE) {
        wprintf(L"CreateToolhelp32Snapshot(threads) failed: %u\n", GetLastError());
        return;
    }

    // Load NtQueryInformationThread dynamically
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    pfnNtQueryInformationThread fnNtQIT = NULL;
    if (hNtdll) {
        fnNtQIT = (pfnNtQueryInformationThread)GetProcAddress(hNtdll, "NtQueryInformationThread");
    }

    THREADENTRY32 te;
    te.dwSize = sizeof(te);
    if (Thread32First(hSnap, &te)) {
        do {
            if (te.th32OwnerProcessID == pid) {
                DWORD tid = te.th32ThreadID;
                wprintf(L"Thread ID: %u\n", tid);
                wprintf(L"  Thread base priority: %d\n", te.tpBasePri);

                // Try to open thread
                HANDLE hThread = OpenThread(THREAD_QUERY_INFORMATION | THREAD_SUSPEND_RESUME, FALSE, tid);
                if (hThread) {
                    // Get thread priority
                    int pr = GetThreadPriority(hThread);
                    if (pr != THREAD_PRIORITY_ERROR_RETURN) {
                        wprintf(L"  Win32 Priority: %d\n", pr);
                    }

                    // Use NtQueryInformationThread to read THREAD_BASIC_INFORMATION0
                    if (fnNtQIT) {
                        THREAD_BASIC_INFORMATION tbi;
                        ZeroMemory(&tbi, sizeof(tbi));
                        NTSTATUS st = fnNtQIT(hThread, 0 /*ThreadBasicInformation*/, &tbi, sizeof(tbi), NULL);
                        if (st == 0) {
                            if (tbi.SuspendCount > 0) {
                                wprintf(L"  State: Suspended (SuspendCount=%u)\n", tbi.SuspendCount);
                            }
                            else {
                                wprintf(L"  State: Not suspended (SuspendCount=0) — (Running/Waiting unknown)\n");
                            }
                            wprintf(L"  BasePriority (from TBI): %d\n", tbi.BasePriority);
                        }
                        else {
                            wprintf(L"  NtQueryInformationThread failed (status 0x%08X)\n", (unsigned)st);
                        }
                    }
                    else {
                        wprintf(L"  NtQueryInformationThread not available -> cannot read SuspendCount\n");
                    }
                    CloseHandle(hThread);
                }
                else {
                    wprintf(L"  OpenThread failed: %u\n", GetLastError());
                }
                wprintf(L"---------------------------------\n");
            }
        } while (Thread32Next(hSnap, &te));
    }
    CloseHandle(hSnap);
}

void PrintSecurityInfo(DWORD pid)
{
    wprintf(L"\n=== Security / Token info for PID %u ===\n", pid);
    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!hProcess) {
        wprintf(L"OpenProcess failed: %u\n", GetLastError());
        return;
    }
    HANDLE hToken = NULL;
    if (!OpenProcessToken(hProcess, TOKEN_QUERY, &hToken)) {
        wprintf(L"OpenProcessToken failed: %u\n", GetLastError());
        CloseHandle(hProcess);
        return;
    }

    // Token user
    DWORD needed = 0;
    GetTokenInformation(hToken, TokenUser, NULL, 0, &needed);
    if (GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
        BYTE* buf = (BYTE*)LocalAlloc(LPTR, needed);
        if (GetTokenInformation(hToken, TokenUser, buf, needed, &needed)) {
            TOKEN_USER* tu = (TOKEN_USER*)buf;
            WCHAR name[256], domain[256];
            DWORD nsize = _countof(name), dsize = _countof(domain);
            SID_NAME_USE snu;
            if (LookupAccountSidW(NULL, tu->User.Sid, name, &nsize, domain, &dsize, &snu)) {
                wprintf(L"User: %s\\%s\n", domain, name);
            }
            else {
                LPWSTR strSid = NULL;
                if (ConvertSidToStringSidW(tu->User.Sid, &strSid)) {
                    wprintf(L"User SID: %s\n", strSid);
                    LocalFree(strSid);
                }
            }
        }
        LocalFree(buf);
    }

    // Token privileges
    GetTokenInformation(hToken, TokenPrivileges, NULL, 0, &needed);
    if (GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
        BYTE* buf = (BYTE*)LocalAlloc(LPTR, needed);
        if (GetTokenInformation(hToken, TokenPrivileges, buf, needed, &needed)) {
            TOKEN_PRIVILEGES* tp = (TOKEN_PRIVILEGES*)buf;
            wprintf(L"Enabled Privileges:\n");
            for (DWORD i = 0; i < tp->PrivilegeCount; i++) {
                LUID_AND_ATTRIBUTES* la = &tp->Privileges[i];
                if (la->Attributes & SE_PRIVILEGE_ENABLED) {
                    WCHAR name[256];
                    DWORD nsize = _countof(name);
                    if (LookupPrivilegeNameW(NULL, &la->Luid, name, &nsize)) {
                        wprintf(L"  %s\n", name);
                    }
                    else {
                        wprintf(L"  LUID: 0x%08x%08x\n", (DWORD)(la->Luid.HighPart), (DWORD)(la->Luid.LowPart));
                    }
                }
            }
        }
        LocalFree(buf);
    }

    CloseHandle(hToken);
    CloseHandle(hProcess);
}

void PrintSystemInfo(DWORD pid)
{
    wprintf(L"\n=== System-related info for PID %u ===\n", pid);
    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!hProcess) {
        wprintf(L"OpenProcess failed: %u\n", GetLastError());
        return;
    }

    // Architecture
    BOOL isWow64 = FALSE;
    if (!IsWow64Process(hProcess, &isWow64)) {
        wprintf(L"IsWow64Process failed: %u\n", GetLastError());
    }
    else {
        SYSTEM_INFO si;
        GetNativeSystemInfo(&si);
        if (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64) {
            if (isWow64) wprintf(L"Process architecture: x86 (WOW64)\n");
            else wprintf(L"Process architecture: x64\n");
        }
        else if (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_INTEL) {
            wprintf(L"Process architecture: x86\n");
        }
        else {
            wprintf(L"Processor architecture: %u\n", si.wProcessorArchitecture);
        }
    }

    // Creation time
    FILETIME ftCreate, ftExit, ftKernel, ftUser;
    if (GetProcessTimes(hProcess, &ftCreate, &ftExit, &ftKernel, &ftUser)) {
        SYSTEMTIME stUTC, stLocal;
        FileTimeToSystemTime(&ftCreate, &stUTC);
        SystemTimeToTzSpecificLocalTime(NULL, &stUTC, &stLocal);
        wprintf(L"Process creation time (local): %04u-%02u-%02u %02u:%02u:%02u\n",
            stLocal.wYear, stLocal.wMonth, stLocal.wDay, stLocal.wHour, stLocal.wMinute, stLocal.wSecond);
    }
    else {
        wprintf(L"GetProcessTimes failed: %u\n", GetLastError());
    }

    // Image path (from module 0)
    WCHAR path[MAX_PATH];
    if (QueryFullProcessImageNameW(hProcess, 0, path, &(DWORD){MAX_PATH})) {
        wprintf(L"Image path (QueryFullProcessImageName): %s\n", path);
    }
    else {
        wprintf(L"QueryFullProcessImageNameW failed: %u\n", GetLastError());
    }

    // Path from PEB would require ReadProcessMemory + NtQueryInformationProcess; not implemented here.
    wprintf(L"Image path from PEB: <not implemented - requires PEB read via ReadProcessMemory/NtQuery>\n");

    CloseHandle(hProcess);
}

int wmain(int argc, wchar_t* argv[])
{
    if (argc < 2) {
        wprintf(L"Usage: %s <pid>\n", argv[0]);
        wprintf(L"Example: %s 1234\n", argv[0]);
        return 1;
    }
    DWORD pid = (DWORD)_wtoi(argv[1]);

    PrintBasicInfo(pid);
    PrintModules(pid);
    PrintMemoryInfo(pid);
    PrintThreads(pid);
    PrintSecurityInfo(pid);
    PrintSystemInfo(pid);

    wprintf(L"\nDone.\n");
    return 0;
}