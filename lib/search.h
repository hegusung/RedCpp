#ifndef HEADER_SEARCH
#define HEADER_SEARCH

#include "../lib/JSON.h"
#include <list>
#include <string>
#include <regex>
#include <Windows.h>

void snaffle(JSONObject* output, const std::wstring path, int recurse);
void search(JSONValue* snaffle, const std::wstring path, int recurse, std::wstring& output);
bool folder_checks(JSONValue* snaffle_dirs, std::wstring path);
std::wstring file_checks(JSONValue* snaffle, std::wstring path);
std::wstring file_match(JSONObject check_info, std::wstring path, std::wstring filename, std::wstring extension);
std::wstring content_match(JSONObject check_info, std::wstring path);
std::list<std::wstring> list_subfolders(std::wstring path);

bool regex_file_contains(const std::wstring& path, const std::wregex& pattern);

#endif