#ifndef HEADER_TICKET
#define HEADER_TICKET

#define WIN32_LEAN_AND_MEAN
#define SECURITY_WIN32

#define WIN32_NO_STATUS
#include <Windows.h>
#undef WIN32_NO_STATUS   // optionnel, si d'autres fichiers en ont besoin après

#include <ntstatus.h>    // STATUS_SUCCESS, NT_SUCCESS(), etc.
#include <ntsecapi.h>

#include <string>
#include <vector>

std::wstring get_kerberos_triage(bool dump);
std::vector<BYTE> RequestServiceTicket(
    HANDLE lsaHandle,
    ULONG authPackage,
    LUID userLogonID,
    const std::wstring& targetName,
    std::wstringstream& output,
    ULONG ticketFlags = 0);
std::wstring RequestFakeDelegTicket(const std::wstring& targetSPN);
std::wstring GetTGSRepHash(const std::wstring& spn,
    const std::wstring& userName = L"user",
    std::wstring domain = L"",
    const std::wstring& password = L""   // vide = contexte courant
);
std::wstring GetASRepHash(const std::wstring& userName,
    const std::wstring& domain,
    const std::wstring& domainController = L"",
    const std::wstring& requestedEType = L"rc4");



#endif