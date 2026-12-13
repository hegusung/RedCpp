#include "search.h"

#include <fstream>
#include <regex>
#include <iterator>
#include <fstream>
#include <string>
#include <map>

// Global regex cache
std::map<std::wstring, std::list<std::wregex>> regex_cache;

const std::list<std::wregex>& get_regex_list(
	const std::wstring& key,
	const JSONArray& patterns)
{
	// Check cache
	auto it = regex_cache.find(key);

	if (it != regex_cache.end())
		return it->second;

	// Create a new cache entry
	auto& regex_list = regex_cache[key];

	// Compile regular expressions
	for (const auto* item : patterns)
	{
		if (item && item->IsString())
		{
			regex_list.emplace_back(
				item->AsString(),
				std::regex_constants::ECMAScript |
				std::regex_constants::icase
			);
		}
	}

	return regex_list;
}

std::wstring get_filename(const std::wstring& path)
{
	size_t pos = path.find_last_of(L"\\/");

	if (pos == std::wstring::npos)
		return path;

	return path.substr(pos + 1);
}

std::wstring get_extension(const std::wstring& filename)
{
	size_t pos = filename.find_last_of(L'.');

	if (pos == std::wstring::npos || pos == 0)
		return L"";

	return filename.substr(pos);
}

void snaffle(JSONObject* output, const std::wstring path, int recurse)
{
	std::wstring json;
	json += LR"JSON({"shares": {"discard": {"DiscardNonFileShares": {"EnumerationScope": "ShareEnumeration", "RuleName": "DiscardNonFileShares", "MatchAction": "Discard", "Description": "Skips scanning inside shares ending with these words.", "MatchLocation": "ShareName", "WordListType": "EndsWith", "MatchLength": 0, "WordList": ["\\\\print\\$", "\\\\ipc\\$"], "Triage": "Green"}}, "snaffle": {"KeepDollarShares": {"EnumerationScope": "ShareEnumeration", "RuleName": "KeepDollarShares", "MatchAction": "Snaffle", "Description": "Notifies the user that they can read C$ or ADMIN$ or something fun/noisy, but doesn't actually scan inside it.", "MatchLocation": "ShareName", "WordListType": "EndsWith", "MatchLength": 0, "WordList": ["\\\\C\\$", "\\\\ADMIN\\$"], "Triage": "Black"}, "KeepSCCMShares": {"EnumerationScope": "ShareEnumeration", "RuleName": "KeepSCCMShares", "MatchAction": "Snaffle", "Description": "Notifies the user that they can read SCCMContentLib$ so they can take CMLoot for a spin.", "MatchLocation": "ShareName", "WordListType": "EndsWith", "MatchLength": 0, "WordList": ["\\\\SCCMContentLib\\$"], "Triage": "Yellow"}}, "relay": {}}, "folders": {"discard": {"DiscardLargeFalsePosDirs": {"EnumerationScope": "DirectoryEnumeration", "RuleName": "DiscardLargeFalsePosDirs", "MatchAction": "Discard", "Description": "File paths that will be skipped entirely.", "MatchLocation": "FilePath", "WordListType": "Contains", "MatchLength": 0, "WordList": ["\\\\puppet\\\\share\\\\doc", "\\\\lib\\\\ruby", "\\\\lib\\\\site-packages", "\\\\usr\\\\share\\\\doc", "node_modules", "vendor\\\\bundle", "vendor\\\\cache", "\\\\doc\\\\openssl", "Anaconda3\\\\Lib\\\\test", "WindowsPowerShell\\\\Modules", "Python\\d*\\\\Lib", "Reference Assemblies\\\\Microsoft\\\\Framework\\\\.NETFramework", "dotnet\\\\sdk", "dotnet\\\\shared", "Modules\\\\Microsoft\\.PowerShell\\.Security", "Windows\\\\assembly"], "Triage": "Green"}, "DiscardWinSystemDirs": {"EnumerationScope": "DirectoryEnumeration", "RuleName": "DiscardWinSystemDirs", "MatchAction": "Discard", "Description": "File paths that will be skipped entirely.", "MatchLocation": "FilePath", "WordListType": "Contains", "MatchLength": 0, "WordList": ["\\\\winsxs", "\\\\syswow64", "\\\\system32", "\\\\systemapps", "\\\\windows\\\\servicing", "\\\\servicing", "\\\\Microsoft\\.NET\\\\Framework", "\\\\windows\\\\immersivecontrolpanel", "\\\\windows\\\\diagnostics", "\\\\windows\\\\debug", "\\\\locale", "\\\\chocolatey\\\\helpers", "\\\\sources\\\\sxs", "\\\\localization", "\\\\AppData\\\\Local\\\\Microsoft", "\\\\AppData\\\\Roaming\\\\Microsoft\\\\Windows", "\\\\AppData\\\\Roaming\\\\Microsoft\\\\Teams", "\\\\wsuscontent", "\\\\Application Data\\\\Microsoft\\\\CLR Security Config", "\\\\servicing\\\\LCU"], "Triage": "Green"}, "DiscardPostMatchByPath": {"EnumerationScope": "PostMatch", "RuleName": "DiscardPostMatchByPath", "MatchAction": "Discard", "Description": "Post-match check for specific path elements", "MatchLocation": "FilePath", "WordListType": "Contains", "MatchLength": 0, "WordList": ["Windows Kits\\\\10", "Git\\\\mingw64", "Git\\\\usr\\\\lib", "ProgramData\\\\Microsoft\\\\NetFramework\\\\BreadcrumbStore", "\\.MSSQLSERVER\\\\MSSQL\\\\Binn\\\\Templates"], "Triage": "Green"}}, "snaffle": {}, "relay": {}}, "files": {"discard": {"DiscardByFileExtension": {"EnumerationScope": "FileEnumeration", "RuleName": "DiscardByFileExtension", "MatchAction": "Discard", "Description": "Skip any further scanning for files with these extensions.", "MatchLocation": "FileExtension", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.bmp", "\\.eps", "\\.gif", "\\.ico", "\\.jfi", "\\.jfif", "\\.jif", "\\.jpe", "\\.jpeg", "\\.jpg", "\\.png", "\\.psd", "\\.svg", "\\.tif", "\\.tiff", "\\.webp", "\\.xcf", "\\.ttf", "\\.otf", "\\.lock", "\\.css", "\\.less", "\\.admx", "\\.adml", "\\.xsd", "\\.nse", "\\.xsl"], "Triage": "Green"}, "DiscardByFileName": {"EnumerationScope": "FileEnumeration", "RuleName": "DiscardByFileName", "MatchAction": "Discard",)JSON";
	json += LR"JSON( "Description": "Skip any further scanning for files with these names.", "MatchLocation": "FileName", "WordListType": "Exact", "MatchLength": 0, "WordList": ["jmxremote\\.password\\.template", "sceregvl\\.inf"], "Triage": "Green"}, "DiscardPostMatchByName": {"EnumerationScope": "PostMatch", "RuleName": "DiscardPostMatchByName", "MatchAction": "Discard", "Description": "Post-match check for specific filenames", "MatchLocation": "FileName", "WordListType": "Exact", "MatchLength": 0, "WordList": ["credentialprovider\\.idl", "pspasswd64\\.exe", "pspasswd\\.exe", "psexec\\.exe", "psexec64\\.exe"], "Triage": "Green"}}, "snaffle": {"KeepNameContainsGreen": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepNameContainsGreen", "MatchAction": "Snaffle", "Description": "A description of what a rule does.", "MatchLocation": "FileName", "WordListType": "Contains", "MatchLength": 0, "WordList": ["passw", "secret", "credential", "thycotic", "cyberark"], "Triage": "Green"}, "KeepConfigByName": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepConfigByName", "MatchAction": "Snaffle", "Description": "Files with these exact names are very interesting.", "MatchLocation": "FileName", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.htpasswd", "accounts\\.v4"], "Triage": "Red"}, "KeepPhpByName": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepPhpByName", "MatchAction": "Snaffle", "Description": "Files with these exact names are very interesting.", "MatchLocation": "FileName", "WordListType": "Exact", "MatchLength": 0, "WordList": ["LocalSettings\\.php"], "Triage": "Red"}, "KeepRubyByName": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepRubyByName", "MatchAction": "Snaffle", "Description": "Files with these exact names are very interesting.", "MatchLocation": "FileName", "WordListType": "Exact", "MatchLength": 0, "WordList": ["database\\.yml", "\\.secret_token\\.rb", "knife\\.rb", "carrierwave\\.rb", "omniauth\\.rb"], "Triage": "Red"}, "KeepJenkinsByName": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepJenkinsByName", "MatchAction": "Snaffle", "Description": "Files with these exact names are very interesting.", "MatchLocation": "FileName", "WordListType": "Exact", "MatchLength": 0, "WordList": ["jenkins\\.plugins\\.publish_over_ssh\\.BapSshPublisherPlugin\\.xml", "credentials\\.xml"], "Triage": "Red"}, "KeepDatabaseByExtension": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepDatabaseByExtension", "MatchAction": "Snaffle", "Description": "Files with these extensions are a little interesting.", "MatchLocation": "FileExtension", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.mdf", "\\.sdf", "\\.sqldump", "\\.bak"], "Triage": "Yellow"}, "KeepDefenderConfigByName": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepDefenderConfigByName", "MatchAction": "Snaffle", "Description": "Files containing Defender Configs are very interesting.", "MatchLocation": "FileName", "WordListType": "Exact", "MatchLength": 0, "WordList": ["SensorConfiguration.json", "mdatp_managed.json"], "Triage": "Yellow"}, "KeepDeployImageByExtension": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepDeployImageByExtension", "MatchAction": "Snaffle", "Description": "Files with these extensions are a little interesting.", "MatchLocation": "FileExtension", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.wim", "\\.ova", "\\.ovf"], "Triage": "Yellow"}, "KeepDomainJoinCredsByName": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepDomainJoinCredsByName", "MatchAction": "Snaffle", "Description": "Files containing Domain Join Credes are quite interesting.", "MatchLocation": "FileName", "WordListType": "Exact", "MatchLength": 0, "WordList": ["customsettings.ini"], "Triage": "Yellow"}, "KeepDomainJoinCredsByPath": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepDomainJoinCredsByPath", "MatchAction": "Snaffle", "Description": "Files with a path containing these strings are very in)JSON";
	json += LR"JSON(teresting.", "MatchLocation": "FilePath", "WordListType": "Contains", "MatchLength": 0, "WordList": ["control\\\\customsettings.ini"], "Triage": "Red"}, "KeepSCCMBootVarCredsByPath": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepSCCMBootVarCredsByPath", "MatchAction": "Snaffle", "Description": "Files with a path containing these strings are very interesting.", "MatchLocation": "FilePath", "WordListType": "Regex", "MatchLength": 0, "WordList": ["REMINST\\\\SMSTemp\\\\.*\\.var", "SMS\\\\data\\\\Variables.dat", "SMS\\\\data\\\\Policy.xml"], "Triage": "Red"}, "KeepFtpServerConfigByName": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepFtpServerConfigByName", "MatchAction": "Snaffle", "Description": "Files with these exact names are very interesting.", "MatchLocation": "FileName", "WordListType": "Exact", "MatchLength": 0, "WordList": ["proftpdpasswd", "filezilla\\.xml"], "Triage": "Red"}, "KeepInfraAsCodeByExtension": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepInfraAsCodeByExtension", "MatchAction": "Snaffle", "Description": "Files with these extensions are very very interesting.", "MatchLocation": "FileExtension", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.cscfg", "\\.ucs", "\\.tfvars"], "Triage": "Red"}, "KeepMemDumpByExtension": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepMemDumpByExtension", "MatchAction": "Snaffle", "Description": "Files with these extensions are a little interesting.", "MatchLocation": "FileExtension", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.dmp"], "Triage": "Red"}, "KeepMemDumpByName": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepMemDumpByName", "MatchAction": "Snaffle", "Description": "Files with these exact names are very very interesting.", "MatchLocation": "FileName", "WordListType": "Exact", "MatchLength": 0, "WordList": ["MEMORY\\.DMP", "hiberfil\\.sys", "lsass\\.dmp", "lsass\\.exe\\.dmp"], "Triage": "Black"}, "KeepNetConfigFileByName": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepNetConfigFileByName", "MatchAction": "Snaffle", "Description": "Files with these exact names are very very interesting.", "MatchLocation": "FileName", "WordListType": "Exact", "MatchLength": 0, "WordList": ["running-config\\.cfg", "startup-config\\.cfg", "running-config", "startup-config"], "Triage": "Black"}, "KeepKerberosCredentialsByExtension": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepKerberosCredentialsByExtension", "MatchAction": "Snaffle", "Description": "Files with these extensions are interesting.", "MatchLocation": "FileExtension", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.keytab", "\\.CCACHE"], "Triage": "Yellow"}, "KeepKerberosCredentialsByName": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepKerberosCredentialsByName", "MatchAction": "Snaffle", "Description": "Files with these names are interesting.", "MatchLocation": "FileName", "WordListType": "Regex", "MatchLength": 0, "WordList": ["krb5cc_.*"], "Triage": "Yellow"}, "KeepNixLocalHashesByName": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepNixLocalHashesByName", "MatchAction": "Snaffle", "Description": "Files with these exact names are very very interesting.", "MatchLocation": "FileName", "WordListType": "Exact", "MatchLength": 0, "WordList": ["shadow", "pwd\\.db", "passwd"], "Triage": "Black"}, "KeepCyberArkConfigsByName": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepCyberArkConfigsByName", "MatchAction": "Snaffle", "Description": "Files with these exact names are very very interesting.", "MatchLocation": "FileName", "WordListType": "Exact", "MatchLength": 0, "WordList": ["Psmapp\\.cred", "psmgw\\.cred", "backup\\.key", "MasterReplicationUser\\.pass", "RecPrv\\.key", "ReplicationUser\\.pass", "Server\\.key", "VaultEmergency\\.pass", "VaultUser\\.pass", "Vault\\.ini", "PADR\\.ini", "PARAgent\\.ini", "CACPMScanner\\.exe\\.config", "PVConfiguration\\.xml"], "Triage": "Black"}, "KeepCyberArkB)JSON";
	json += LR"JSON(yExtension": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepCyberArkByExtension", "MatchAction": "Snaffle", "Description": "Files with these extensions are QUITE interesting.", "MatchLocation": "FileExtension", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.cred", "\\.pass"], "Triage": "Red"}, "KeepPcapByExtension": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepPcapByExtension", "MatchAction": "Snaffle", "Description": "Files with these extensions are a little interesting.", "MatchLocation": "FileExtension", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.pcap", "\\.cap", "\\.pcapng"], "Triage": "Yellow"}, "KeepVMDisksByExtension": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepVMDisksByExtension", "MatchAction": "Snaffle", "Description": "Virtual Machine Disks can contain sensitive data or credentials.", "MatchLocation": "FileExtension", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.vmdk", "\\.vdi", "\\.vhd", "\\.vhdx"], "Triage": "Red"}, "KeepWinHashesByName": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepWinHashesByName", "MatchAction": "Snaffle", "Description": "Files with these exact names are very very interesting.", "MatchLocation": "FileName", "WordListType": "Exact", "MatchLength": 0, "WordList": ["NTDS.DIT", "SYSTEM", "SAM", "SECURITY"], "Triage": "Black"}, "KeepCloudApiKeysByName": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepCloudApiKeysByName", "MatchAction": "Snaffle", "Description": "Files with these exact names are very interesting.", "MatchLocation": "FileName", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.tugboat"], "Triage": "Black"}, "KeepCloudApiKeysByPath": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepCloudApiKeysByPath", "MatchAction": "Snaffle", "Description": "Files with a path containing these strings are very very interesting.", "MatchLocation": "FilePath", "WordListType": "Contains", "MatchLength": 0, "WordList": ["\\\\\\.aws\\\\", "doctl\\\\config.yaml"], "Triage": "Black"}, "KeepDbMgtConfigByName": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepDbMgtConfigByName", "MatchAction": "Snaffle", "Description": "Files with these exact names are very interesting.", "MatchLocation": "FileName", "WordListType": "Exact", "MatchLength": 0, "WordList": ["SqlStudio\\.bin", "\\.mysql_history", "\\.psql_history", "\\.pgpass", "\\.dbeaver-data-sources\\.xml", "credentials-config\\.json", "dbvis\\.xml", "robomongo\\.json"], "Triage": "Red"}, "KeepGitCredsByName": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepGitCredsByName", "MatchAction": "Snaffle", "Description": "Files with these exact names are very interesting.", "MatchLocation": "FileName", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.git-credentials"], "Triage": "Red"}, "KeepShellHistoryByName": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepShellHistoryByName", "MatchAction": "Snaffle", "Description": "Files with these exact names are very interesting.", "MatchLocation": "FileName", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.bash_history", "\\.zsh_history", "\\.sh_history", "zhistory", "\\.irb_history", "ConsoleHost_History\\.txt"], "Triage": "Green"}, "KeepShellRcFilesByName": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepShellRcFilesByName", "MatchAction": "Snaffle", "Description": "Files with these exact names are very interesting.", "MatchLocation": "FileName", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.netrc", "_netrc", "\\.exports", "\\.functions", "\\.extra", "\\.npmrc", "\\.env", "\\.bashrc", "\\.profile", "\\.zshrc"], "Triage": "Green"}, "KeepPassMgrsByExtension": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepPassMgrsByExtension", "MatchAction": "Snaffle", "Description": "Files with these extensions are very very interesting.", "MatchLocation": "FileExtension", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.kdbx", "\\)JSON";
	json += LR"JSON(.kdb", "\\.psafe3", "\\.kwallet", "\\.keychain", "\\.agilekeychain", "\\.cred"], "Triage": "Black"}, "KeepPasswordFilesByName": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepPasswordFilesByName", "MatchAction": "Snaffle", "Description": "Files with these exact names are very interesting.", "MatchLocation": "FileName", "WordListType": "Exact", "MatchLength": 0, "WordList": ["passwords\\.txt", "pass\\.txt", "accounts\\.txt", "passwords\\.doc", "pass\\.doc", "accounts\\.doc", "passwords\\.xls", "pass\\.xls", "accounts\\.xls", "passwords\\.docx", "pass\\.docx", "accounts\\.docx", "passwords\\.xlsx", "pass\\.xlsx", "accounts\\.xlsx", "secrets\\.txt", "secrets\\.doc", "secrets\\.xls", "secrets\\.docx", "BitlockerLAPSPasswords\\.csv", "secrets\\.xlsx"], "Triage": "Red"}, "KeepFtpClientConfigConfigByName": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepFtpClientConfigConfigByName", "MatchAction": "Snaffle", "Description": "Files with these exact names are very interesting.", "MatchLocation": "FileName", "WordListType": "Exact", "MatchLength": 0, "WordList": ["recentservers\\.xml", "sftp-config\\.json"], "Triage": "Red"}, "KeepRemoteAccessConfByExtension": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepRemoteAccessConfByExtension", "MatchAction": "Snaffle", "Description": "Files with these extensions are a little interesting.", "MatchLocation": "FileExtension", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.rdg", "\\.rtsz", "\\.rtsx", "\\.ovpn", "\\.tvopt", "\\.sdtid"], "Triage": "Yellow"}, "KeepRemoteAccessConfByName": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepRemoteAccessConfByName", "MatchAction": "Snaffle", "Description": "Files with these exact names are very very interesting.", "MatchLocation": "FileName", "WordListType": "Exact", "MatchLength": 0, "WordList": ["mobaxterm\\.ini", "mobaxterm backup\\.zip", "confCons.xml"], "Triage": "Black"}, "KeepSSHKeysByFileName": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepSSHKeysByFileName", "MatchAction": "Snaffle", "Description": "SSHKeys", "MatchLocation": "FileName", "WordListType": "Exact", "MatchLength": 0, "WordList": ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"], "Triage": "Black"}, "KeepSSHFilesByPath": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepSSHFilesByPath", "MatchAction": "Snaffle", "Description": "Files with a path containing these strings are very very interesting.", "MatchLocation": "FilePath", "WordListType": "Contains", "MatchLength": 0, "WordList": ["\\\\\\.ssh\\\\"], "Triage": "Black"}, "KeepSSHKeysByFileExtension": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepSSHKeysByFileExtension", "MatchAction": "Snaffle", "Description": "SSHKeys", "MatchLocation": "FileExtension", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.ppk"], "Triage": "Black"}}, "relay": {"RelayCSharpByExtension": {"EnumerationScope": "FileEnumeration", "RuleName": "RelayCSharpByExtension", "MatchAction": "Relay", "RelayTargets": ["KeepCSharpDbConnStringsYellow", "KeepCSharpDbConnStringsRed", "KeepCSharpViewstateKeys", "KeepAwsKeysInCode", "KeepInlinePrivateKey", "KeepPassOrKeyInCode", "KeepSlackTokensInCode", "KeepSqlAccountCreation", "KeepDbConnStringPw", "KeepCSharpDbConnStringsRed", "KeepCSharpDbConnStringsYellow"], "Description": "Files with these extensions will be searched for CSharp and ASP.NET related strings.", "MatchLocation": "FileExtension", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.aspx", "\\.ashx", "\\.asmx", "\\.asp", "\\.cshtml", "\\.cs", "\\.ascx", "\\.config"], "Triage": "Green"}, "RelayCmdByExtension": {"EnumerationScope": "FileEnumeration", "RuleName": "RelayCmdByExtension", "MatchAction": "Relay", "RelayTargets": ["KeepCmdCredentials", "KeepAwsKeysInCode", "KeepInlinePrivateKey", "KeepPassOrKeyInCode", "KeepSlackTokensInCode", "KeepSqlAccountCreation"], "Description": "Files with these extensions will be searched for cmd.exe/batch file related strings.", "Mat)JSON";
	json += LR"JSON(chLocation": "FileExtension", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.bat", "\\.cmd"], "Triage": "Green"}, "RelayConfigByExtension": {"EnumerationScope": "FileEnumeration", "RuleName": "RelayConfigByExtension", "MatchAction": "Relay", "RelayTargets": ["KeepAwsKeysInCode", "KeepInlinePrivateKey", "KeepPassOrKeyInCode", "KeepSlackTokensInCode", "KeepSqlAccountCreation", "KeepDbConnStringPw"], "Description": "Files with these extensions will be subjected to a generic search for keys and such.", "MatchLocation": "FileExtension", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.yaml", "\\.yml", "\\.toml", "\\.xml", "\\.json", "\\.config", "\\.ini", "\\.inf", "\\.cnf", "\\.conf", "\\.properties", "\\.env", "\\.dist", "\\.txt", "\\.sql", "\\.log", "\\.sqlite", "\\.sqlite3", "\\.fdb", "\\.tfvars"], "Triage": "Green"}, "RelayJavaByExtension": {"EnumerationScope": "FileEnumeration", "RuleName": "RelayJavaByExtension", "MatchAction": "Relay", "RelayTargets": ["KeepJavaDbConnStrings", "KeepAwsKeysInCode", "KeepInlinePrivateKey", "KeepPassOrKeyInCode", "KeepSlackTokensInCode", "KeepSqlAccountCreation", "KeepDbConnStringPw"], "Description": "Files with these extensions will be searched for Java and ColdFusion related strings.", "MatchLocation": "FileExtension", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.jsp", "\\.do", "\\.java", "\\.cfm"], "Triage": "Green"}, "RelayJsByExtension": {"EnumerationScope": "FileEnumeration", "RuleName": "RelayJsByExtension", "MatchAction": "Relay", "RelayTargets": ["KeepAwsKeysInCode", "KeepInlinePrivateKey", "KeepPassOrKeyInCode", "KeepSlackTokensInCode", "KeepSqlAccountCreation", "KeepDbConnStringPw"], "Description": "Files with these extensions will be searched for JavaScript related strings.", "MatchLocation": "FileExtension", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.js", "\\.cjs", "\\.mjs", "\\.cs", "\\.ts", "\\.tsx", "\\.ls", "\\.es6", "\\.es"], "Triage": "Green"}, "RelayPhpByExtension": {"EnumerationScope": "FileEnumeration", "RuleName": "RelayPhpByExtension", "MatchAction": "Relay", "RelayTargets": ["KeepPhpDbConnStrings", "KeepAwsKeysInCode", "KeepInlinePrivateKey", "KeepPassOrKeyInCode", "KeepSlackTokensInCode", "KeepSqlAccountCreation", "KeepDbConnStringPw"], "Description": "Files with these extensions will be searched for php related strings.", "MatchLocation": "FileExtension", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.php", "\\.phtml", "\\.inc", "\\.php3", "\\.php5", "\\.php7"], "Triage": "Green"}, "RelayPerlByExtension": {"EnumerationScope": "FileEnumeration", "RuleName": "RelayPerlByExtension", "MatchAction": "Relay", "RelayTargets": ["KeepPerlDbConnStrings", "KeepAwsKeysInCode", "KeepInlinePrivateKey", "KeepPassOrKeyInCode", "KeepSlackTokensInCode", "KeepSqlAccountCreation", "KeepDbConnStringPw"], "Description": "Files with these extensions will be searched for Perl related strings.", "MatchLocation": "FileExtension", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.pl"], "Triage": "Green"}, "KeepPSHistoryByName": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepPSHistoryByName", "MatchAction": "Relay", "RelayTargets": ["KeepPsCredentials", "KeepCmdCredentials", "KeepAwsKeysInCode", "KeepInlinePrivateKey", "KeepPassOrKeyInCode", "KeepSlackTokensInCode", "KeepSqlAccountCreation", "KeepDbConnStringPw"], "Description": "Files with these exact names will be searched for PowerShell related strings.", "MatchLocation": "FileName", "WordListType": "Exact", "MatchLength": 0, "WordList": ["ConsoleHost_history\\.txt", "Visual Studio Code Host_history\\.txt"], "Triage": "Green"}, "RelayPsByExtension": {"EnumerationScope": "FileEnumeration", "RuleName": "RelayPsByExtension", "MatchAction": "Relay", "RelayTargets": ["KeepPsCredentials", "KeepCmdCredentials", "KeepAwsKeysInCode", "KeepInlinePrivateKey", "KeepPassOrKeyInCode", "KeepSlackTokensInCode", "KeepSqlAccountCreation", "KeepDbConnStringPw"], "Descripti)JSON";
	json += LR"JSON(on": "Files with these extensions will be searched for PowerShell related strings.", "MatchLocation": "FileExtension", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.psd1", "\\.psm1", "\\.ps1"], "Triage": "Green"}, "RelayPythonByExtension": {"EnumerationScope": "FileEnumeration", "RuleName": "RelayPythonByExtension", "MatchAction": "Relay", "RelayTargets": ["KeepPyDbConnStrings", "KeepAwsKeysInCode", "KeepInlinePrivateKey", "KeepPassOrKeyInCode", "KeepSlackTokensInCode", "KeepSqlAccountCreation", "KeepDbConnStringPw"], "Description": "Files with these extensions will be searched for python related strings.", "MatchLocation": "FileExtension", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.py"], "Triage": "Green"}, "RelayRubyByExtension": {"EnumerationScope": "FileEnumeration", "RuleName": "RelayRubyByExtension", "MatchAction": "Relay", "RelayTargets": ["KeepRubyDbConnStrings", "KeepAwsKeysInCode", "KeepInlinePrivateKey", "KeepPassOrKeyInCode", "KeepSlackTokensInCode", "KeepSqlAccountCreation", "KeepDbConnStringPw"], "Description": "Files with these extensions will be searched for Rubby related strings.", "MatchLocation": "FileExtension", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.rb"], "Triage": "Green"}, "RelayShellScriptByExtension": {"EnumerationScope": "FileEnumeration", "RuleName": "RelayShellScriptByExtension", "MatchAction": "Relay", "RelayTargets": ["KeepAwsKeysInCode", "KeepInlinePrivateKey", "KeepPassOrKeyInCode", "KeepSlackTokensInCode", "KeepSqlAccountCreation"], "Description": "Files with these extensions will be searched for Bash related strings.", "MatchLocation": "FileExtension", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.netrc", "\\.exports", "\\.functions", "\\.extra", "\\.npmrc", "\\.env", "\\.bashrc", "\\.profile", "\\.zshrc", "\\.bash_history", "\\.zsh_history", "\\.sh_history", "zhistory", "\\.irb_history"], "Triage": "Green"}, "RelayVBScriptByExtension": {"EnumerationScope": "FileEnumeration", "RuleName": "RelayVBScriptByExtension", "MatchAction": "Relay", "RelayTargets": ["KeepCmdCredentials", "KeepAwsKeysInCode", "KeepInlinePrivateKey", "KeepPassOrKeyInCode", "KeepSlackTokensInCode", "KeepSqlAccountCreation", "KeepDbConnStringPw", "KeepCSharpDbConnStringsRed", "KeepCSharpDbConnStringsYellow"], "Description": "Files with these extensions will be searched for cmd.exe/batch file related strings.", "MatchLocation": "FileExtension", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.vbs", "\\.vbe", "\\.wsf", "\\.wsc", "\\.asp", "\\.hta"], "Triage": "Green"}, "RelayCertByExtension": {"EnumerationScope": "FileEnumeration", "RuleName": "RelayCertByExtension", "MatchAction": "CheckForKeys", "Description": "Files with these extensions will be parsed as x509 certificates to see if they have private keys.", "MatchLocation": "FileExtension", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.pem", "\\.der", "\\.pfx", "\\.pk12", "\\.p12", "\\.pkcs12"], "Triage": "Red"}, "RelayUnattendXml": {"EnumerationScope": "FileEnumeration", "RuleName": "RelayUnattendXml", "MatchAction": "Relay", "RelayTargets": ["KeepUnattendXmlRegexRed"], "Description": "Look inside unattend.xml files for actual values.", "MatchLocation": "FileName", "WordListType": "Exact", "MatchLength": 0, "WordList": ["unattend\\.xml", "Autounattend\\.xml"], "Triage": "Green"}, "RelayNetConfigByName": {"EnumerationScope": "FileEnumeration", "RuleName": "RelayNetConfigByName", "MatchAction": "Relay", "RelayTargets": ["KeepNetConfigCreds"], "Description": "Files with these name patterns will be searched for Cisco bits.", "MatchLocation": "FileName", "WordListType": "Contains", "MatchLength": 0, "WordList": ["cisco", "router", "firewall", "switch"], "Triage": "Green"}, "RelayInfraConfigByExtension": {"EnumerationScope": "FileEnumeration", "RuleName": "RelayInfraConfigByExtension", "MatchAction": "Relay", "RelayTargets": ["KeepNetConfigCreds"], "Description": "Files with these extensi)JSON";
	json += LR"JSON(ons will be subjected to a generic search for keys and such.", "MatchLocation": "FileExtension", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.xml", "\\.json", "\\.config", "\\.ini", "\\.inf", "\\.cnf", "\\.conf", "\\.txt"], "Triage": "Green"}, "KeepFfLoginsJsonRelay": {"EnumerationScope": "FileEnumeration", "RuleName": "KeepFfLoginsJsonRelay", "MatchAction": "Relay", "RelayTargets": ["KeepFFRegexRed"], "Description": "Files with these extensions will be searched for Firefox/Thunderbird backups related strings.", "MatchLocation": "FileName", "WordListType": "Exact", "MatchLength": 0, "WordList": ["logins\\.json"], "Triage": "Green"}, "RelayRdpByExtension": {"EnumerationScope": "FileEnumeration", "RuleName": "RelayRdpByExtension", "MatchAction": "Relay", "RelayTargets": ["KeepRdpPasswords"], "Description": "Look inside .rdp files for actual values.", "MatchLocation": "FileExtension", "WordListType": "Exact", "MatchLength": 0, "WordList": ["\\.rdp"], "Triage": "Green"}, "CertContentByEnding": {"EnumerationScope": "FileEnumeration", "RuleName": "CertContentByEnding", "MatchAction": "Relay", "RelayTargets": ["KeepInlinePrivateKey"], "Description": "Files ending like this will be grepped for private keys.", "MatchLocation": "FileName", "WordListType": "EndsWith", "MatchLength": 0, "WordList": ["_rsa", "_dsa", "_ed25519", "_ecdsa"], "Triage": "Green"}}}, "content": {"discard": {}, "snaffle": {"KeepCSharpDbConnStringsYellow": {"EnumerationScope": "ContentsEnumeration", "RuleName": "KeepCSharpDbConnStringsYellow", "MatchAction": "Snaffle", "Description": "Match SQL connection strings that appear to use integrated security (so no passwords).", "MatchLocation": "FileContentAsString", "WordListType": "Regex", "MatchLength": 0, "WordList": ["Data Source=.+Integrated Security=(SSPI|true)", "Integrated Security=(SSPI|true);.*Data Source=.+"], "Triage": "Yellow"}, "KeepCSharpDbConnStringsRed": {"EnumerationScope": "ContentsEnumeration", "RuleName": "KeepCSharpDbConnStringsRed", "MatchAction": "Snaffle", "Description": "Match SQL connection strings that appear to have a password.", "MatchLocation": "FileContentAsString", "WordListType": "Regex", "MatchLength": 0, "WordList": ["Data Source=.+(;|)Password=.+(;|)", "Password=.+(;|)Data Source=.+(;|)"], "Triage": "Red"}, "KeepCSharpViewstateKeys": {"EnumerationScope": "ContentsEnumeration", "RuleName": "KeepCSharpViewstateKeys", "MatchAction": "Snaffle", "Description": "Files with contents matching these regexen are very interesting.", "MatchLocation": "FileContentAsString", "WordListType": "Regex", "MatchLength": 0, "WordList": ["validationkey\\s*=\\s*[\\'\\\"][^\\'\\\"]....", "decryptionkey\\s*=\\s*[\\'\\\"][^\\'\\\"]...."], "Triage": "Red"}, "KeepCmdCredentials": {"EnumerationScope": "ContentsEnumeration", "RuleName": "KeepCmdCredentials", "MatchAction": "Snaffle", "Description": "Files with contents matching these regexen are very interesting.", "MatchLocation": "FileContentAsString", "WordListType": "Regex", "MatchLength": 0, "WordList": ["passwo?r?d\\s*=\\s*[\\'\\\"][^\\'\\\"]....", "schtasks.{1,300}(/rp\\s|/p\\s)", "net user ", "psexec .{0,100} -p ", "net use .{0,300} /user:", "cmdkey "], "Triage": "Red"}, "KeepJavaDbConnStrings": {"EnumerationScope": "ContentsEnumeration", "RuleName": "KeepJavaDbConnStrings", "MatchAction": "Snaffle", "Description": "Files with contents matching these regexen are very interesting.", "MatchLocation": "FileContentAsString", "WordListType": "Regex", "MatchLength": 0, "WordList": ["\\.getConnection\\(\\\"jdbc\\:", "passwo?r?d\\s*=\\s*[\\'\\\"][^\\'\\\"]...."], "Triage": "Red"}, "KeepAwsKeysInCode": {"EnumerationScope": "ContentsEnumeration", "RuleName": "KeepAwsKeysInCode", "MatchAction": "Snaffle", "Description": "Files with contents matching these regexen are very interesting.", "MatchLocation": "FileContentAsString", "WordListType": "Regex", "MatchLength": 0, "WordList": ["aws[_\\-\\.]?key", "(\\s|\\'|\\\"|\\^|=)(A3T[A-Z0-9]|AKIA|AGPA|AROA|AI)JSON";
	json += LR"JSON(PA|ANPA|ANVA|ASIA)[A-Z2-7]{12,16}(\\s|\\'|\\\"|$)"], "Triage": "Red"}, "KeepDbConnStringPw": {"EnumerationScope": "ContentsEnumeration", "RuleName": "KeepDbConnStringPw", "MatchAction": "Snaffle", "Description": "Files with contents matching these regexen are very interesting.", "MatchLocation": "FileContentAsString", "WordListType": "Regex", "MatchLength": 0, "WordList": ["connectionstring.{1,200}passw"], "Triage": "Yellow"}, "KeepInlinePrivateKey": {"EnumerationScope": "ContentsEnumeration", "RuleName": "KeepInlinePrivateKey", "MatchAction": "Snaffle", "Description": "Files with contents matching these regexen are very interesting.", "MatchLocation": "FileContentAsString", "WordListType": "Regex", "MatchLength": 0, "WordList": ["-----BEGIN( RSA| OPENSSH| DSA| EC| PGP)? PRIVATE KEY( BLOCK)?-----"], "Triage": "Red"}, "KeepPassOrKeyInCode": {"EnumerationScope": "ContentsEnumeration", "RuleName": "KeepPassOrKeyInCode", "MatchAction": "Snaffle", "Description": "Files with contents matching these regexen are very interesting.", "MatchLocation": "FileContentAsString", "WordListType": "Regex", "MatchLength": 0, "WordList": ["passw?o?r?d\\s*=\\s*[\\'\\\"][^\\'\\\"]....", "api[Kk]ey\\s*=\\s*[\\'\\\"][^\\'\\\"]....", "passw?o?r?d?>\\s*[^\\s<]+\\s*<", "passw?o?r?d?>.{3,2000}</pass", "[\\s]+-passw?o?r?d?", "api[kK]ey>\\s*[^\\s<]+\\s*<", "[_\\-\\.]oauth\\s*=\\s*[\\'\\\"][^\\'\\\"]....", "client_secret\\s*=*\\s*", "<ExtendedMatchKey>ClientAuth", "GIUserPassword"], "Triage": "Red"}, "KeepS3UriPrefixInCode": {"EnumerationScope": "ContentsEnumeration", "RuleName": "KeepS3UriPrefixInCode", "MatchAction": "Snaffle", "Description": "Files with content matching an AWS S3 or Apache Hadoop S3A URI Prefix", "MatchLocation": "FileContentAsString", "WordListType": "Regex", "MatchLength": 0, "WordList": ["s3[a]?:\\/\\/[a-zA-Z0-9\\-\\+\\/]{2,16}"], "Triage": "Yellow"}, "KeepSlackTokensInCode": {"EnumerationScope": "ContentsEnumeration", "RuleName": "KeepSlackTokensInCode", "MatchAction": "Snaffle", "Description": "Files with contents matching these regexen are very interesting.", "MatchLocation": "FileContentAsString", "WordListType": "Regex", "MatchLength": 0, "WordList": ["(xox[pboa]-[0-9]{12}-[0-9]{12}-[0-9]{12}-[a-z0-9]{32})", "https://hooks.slack.com/services/T[a-zA-Z0-9_]{8}/B[a-zA-Z0-9_]{8}/[a-zA-Z0-9_]{24}"], "Triage": "Red"}, "KeepSqlAccountCreation": {"EnumerationScope": "ContentsEnumeration", "RuleName": "KeepSqlAccountCreation", "MatchAction": "Snaffle", "Description": "Files with contents matching these regexen are very interesting.", "MatchLocation": "FileContentAsString", "WordListType": "Regex", "MatchLength": 0, "WordList": ["CREATE (USER|LOGIN) .{0,200} (IDENTIFIED BY|WITH PASSWORD)"], "Triage": "Red"}, "KeepPhpDbConnStrings": {"EnumerationScope": "ContentsEnumeration", "RuleName": "KeepPhpDbConnStrings", "MatchAction": "Snaffle", "Description": "Files with contents matching these regexen are very interesting.", "MatchLocation": "FileContentAsString", "WordListType": "Regex", "MatchLength": 0, "WordList": ["mysql_connect\\s*\\(.*\\$.*\\)", "mysql_pconnect\\s*\\(.*\\$.*\\)", "mysql_change_user\\s*\\(.*\\$.*\\)", "pg_connect\\s*\\(.*\\$.*\\)", "pg_pconnect\\s*\\(.*\\$.*\\)"], "Triage": "Red"}, "KeepPerlDbConnStrings": {"EnumerationScope": "ContentsEnumeration", "RuleName": "KeepPerlDbConnStrings", "MatchAction": "Snaffle", "Description": "Files with contents matching these regexen are very interesting.", "MatchLocation": "FileContentAsString", "WordListType": "Regex", "MatchLength": 0, "WordList": ["DBI\\-\\>connect\\("], "Triage": "Red"}, "KeepPsCredentials": {"EnumerationScope": "ContentsEnumeration", "RuleName": "KeepPsCredentials", "MatchAction": "Snaffle", "Description": "Files with contents matching these regexen are very interesting.", "MatchLocation": "FileContentAsString", "WordListType": "Regex", "MatchLength": 0, "WordList": ["-SecureString", "-AsPlainText", "\\[Net.NetworkCredential\\]::new\\("], "Triage": "Red"}, "KeepPyDbCo)JSON";
	json += LR"JSON(nnStrings": {"EnumerationScope": "ContentsEnumeration", "RuleName": "KeepPyDbConnStrings", "MatchAction": "Snaffle", "Description": "Files with contents matching these regexen are very interesting.", "MatchLocation": "FileContentAsString", "WordListType": "Regex", "MatchLength": 0, "WordList": ["mysql\\.connector\\.connect\\(", "psycopg2\\.connect\\("], "Triage": "Red"}, "KeepRubyDbConnStrings": {"EnumerationScope": "ContentsEnumeration", "RuleName": "KeepRubyDbConnStrings", "MatchAction": "Snaffle", "Description": "Files with contents matching these regexen are very interesting.", "MatchLocation": "FileContentAsString", "WordListType": "Regex", "MatchLength": 0, "WordList": ["DBI\\.connect\\("], "Triage": "Red"}, "KeepUnattendXmlRegexRed": {"EnumerationScope": "ContentsEnumeration", "RuleName": "KeepUnattendXmlRegexRed", "MatchAction": "Snaffle", "Description": "Files with contents matching these regexen are very interesting.", "MatchLocation": "FileContentAsString", "WordListType": "Regex", "MatchLength": 0, "WordList": ["(?s)<AdministratorPassword>.{0,30}<Value>.*<\\/Value>", "(?s)<AutoLogon>.{0,30}<Value>.*<\\/Value>"], "Triage": "Red"}, "KeepNetConfigCreds": {"EnumerationScope": "ContentsEnumeration", "RuleName": "KeepNetConfigCreds", "MatchAction": "Snaffle", "Description": "A description of what a rule does.", "MatchLocation": "FileContentAsString", "WordListType": "Regex", "MatchLength": 0, "WordList": ["NVRAM config last updated", "enable password \\.", "simple-bind authenticated encrypt", "pac key [0-7] ", "snmp-server community\\s.+\\sRW"], "Triage": "Red"}, "KeepFFRegexRed": {"EnumerationScope": "ContentsEnumeration", "RuleName": "KeepFFRegexRed", "MatchAction": "Snaffle", "Description": "Files with contents matching these regexes are very interesting.", "MatchLocation": "FileContentAsString", "WordListType": "Regex", "MatchLength": 0, "WordList": ["\"encryptedPassword\":\"[A-Za-z0-9+/=]+\""], "Triage": "Red"}, "KeepRdpPasswords": {"EnumerationScope": "ContentsEnumeration", "RuleName": "KeepRdpPasswords", "MatchAction": "Snaffle", "Description": "Files with contents matching these regexen are very interesting.", "MatchLocation": "FileContentAsString", "WordListType": "Regex", "MatchLength": 0, "WordList": ["password 51\\:b"], "Triage": "Red"}}, "relay": {}}})JSON";

	JSONValue* snaffle = JSON::Parse(json.c_str());
	if (snaffle == NULL)
	{
		(*output)[L"status"] = new JSONValue(L"error");
		(*output)[L"completed"] = new JSONValue(true);
		(*output)[L"user_output"] = new JSONValue(L"Failed to parse the JSON");
		return;
	}

	std::wstring output_str = L"";
	search(snaffle, path, recurse, output_str);

	(*output)[L"status"] = new JSONValue(L"success");
	(*output)[L"completed"] = new JSONValue(true);
	(*output)[L"user_output"] = new JSONValue(output_str);
}

void search(JSONValue* snaffle, const std::wstring path, int recurse, std::wstring& output)
{
	//wprintf(L"Processing: %s\n", path.c_str());

	// Check if file or folder
	WIN32_FILE_ATTRIBUTE_DATA fileInfo;
	if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &fileInfo)) {
		return;
	}


	// if file => file checks
	if (fileInfo.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) // if folder => check if can continue, if yes => recurse if possible
	{
		// TODO: Checks if valid
		bool match = folder_checks(snaffle->Child(L"folders")->Child(L"discard"), path);

		if (!match && recurse >= 0)
		{
			std::list<std::wstring> subfiles = list_subfolders(path);

			for (const std::wstring& subfile : subfiles)
			{
				search(snaffle, subfile, recurse - 1, output);
			}
		}
	}
	else // if file => file checks
	{
		// TODO: Checks if valid
		std::wstring status = file_checks(snaffle, path);

		if (status.size() != 0)
		{
			output += L"[" + status + L"] " + path + L"\n";
		}
	}

}

// Returns true if a match
bool folder_checks(JSONValue* snaffle_dirs, std::wstring path)
{
	if (snaffle_dirs && snaffle_dirs->IsObject())
	{
		for (const auto& entry : snaffle_dirs->AsObject())
		{
			const std::wstring& key = entry.first;
			JSONValue* value = entry.second;

			if (!value->IsObject())
				continue;

			JSONObject dir_check = value->AsObject();

			std::wstring enumeration_scope = dir_check[L"EnumerationScope"]->AsString();
			std::wstring name = dir_check[L"RuleName"]->AsString();


			if (enumeration_scope.compare(L"DirectoryEnumeration") == 0)
			{
				// for each, check the contains
				JSONArray checks = dir_check[L"WordList"]->AsArray();

				std::list<std::wregex> regex_list = get_regex_list(name, checks);

				for (const std::wregex item : regex_list)
				{
					if (std::regex_search(path, item))
					{
						// MATCH, return true
						//wprintf(L"Match: discarding folder !!!!!! %s\n", path.c_str());
						return true;
					}
					
				}
			}
		}
	}

	return false;
}

// Returns true if a match
std::wstring file_checks(JSONValue* snaffle, std::wstring path)
{
	JSONValue* snaffle_files = snaffle->Child(L"files");
	JSONValue* snaffle_files_discard = snaffle_files->Child(L"discard");
	JSONValue* snaffle_files_snaffle = snaffle_files->Child(L"snaffle");
	JSONValue* snaffle_files_relay = snaffle_files->Child(L"relay");
	JSONValue* snaffle_content_snaffle = snaffle->Child(L"content")->Child(L"snaffle");

	std::wstring filename = get_filename(path);
	std::wstring extension = get_extension(filename);

	// Discard useless files
	if (snaffle_files_discard && snaffle_files_discard->IsObject())
	{
		for (const auto& entry : snaffle_files_discard->AsObject())
		{
			const std::wstring& key = entry.first;
			JSONValue* value = entry.second;

			if (!value->IsObject())
				continue;

			JSONObject file_check = value->AsObject();

			std::wstring match = file_match(file_check, path, filename, extension);

			if (match.size() != 0) // Match, discard
			{
				//wprintf(L"Match: discarding file: %s\n", path.c_str());
				return L"";
			}
		}
	}

	// Direct match
	if (snaffle_files_snaffle && snaffle_files_snaffle->IsObject())
	{
		for (const auto& entry : snaffle_files_snaffle->AsObject())
		{
			const std::wstring& key = entry.first;
			JSONValue* value = entry.second;

			if (!value->IsObject())
				continue;

			JSONObject file_check = value->AsObject();

			std::wstring match = file_match(file_check, path, filename, extension);

			if (match.size() != 0) // Match, keep
			{
				//wprintf(L"Match: keeping file: %s\n", path.c_str());
				return match;
			}
		}
	}

	// Relay, do further analysis
	if (snaffle_files_relay && snaffle_files_relay->IsObject())
	{
		for (const auto& entry : snaffle_files_relay->AsObject())
		{
			const std::wstring& key = entry.first;
			JSONValue* value = entry.second;

			if (!value->IsObject())
				continue;

			JSONObject file_check = value->AsObject();

			std::wstring match = file_match(file_check, path, filename, extension);

			if (match.size() != 0) // Match, relay
			{
				JSONArray relay_targets = file_check[L"RelayTargets"]->AsArray();
				for (const auto* relay_target : relay_targets)
				{
					if (relay_target && relay_target->IsString())
					{
						JSONValue* relay_info = snaffle_content_snaffle->Child(relay_target->AsString().c_str());

						if (!relay_info || !relay_info->IsObject())
							continue;

						JSONObject content_check = relay_info->AsObject();

						match = content_match(content_check, path);

						if (match.size() != 0)
						{
							//wprintf(L"Match content: keeping file: %s\n", path.c_str());
							return match;
						}
					}
				}
			}
		}
	}

	return L"";
}

std::wstring file_match(JSONObject check_info, std::wstring path, std::wstring filename, std::wstring extension)
{
	std::wstring name = check_info[L"RuleName"]->AsString();
	std::wstring enumeration_scope = check_info[L"EnumerationScope"]->AsString();
	std::wstring match_location = check_info[L"MatchLocation"]->AsString();
	std::wstring wordlist_type = check_info[L"WordListType"]->AsString();
	std::wstring triage = check_info[L"Triage"]->AsString();

	JSONArray checks = check_info[L"WordList"]->AsArray();
	std::list<std::wregex> regex_list = get_regex_list(name, checks);


	// Could be optimized code wide, but meh
	if (enumeration_scope.compare(L"FileEnumeration") == 0)
	{
		if (match_location.compare(L"FileExtension") == 0)
		{
			if (wordlist_type.compare(L"Contains") == 0 || wordlist_type.compare(L"Regex") == 0)
			{
				for (const std::wregex item : regex_list)
				{
						if (std::regex_search(extension, item))
						{
							// MATCH, return true
							return triage;
						}
					
				}
			}
			else if (wordlist_type.compare(L"Exact") == 0)
			{
				for (const std::wregex item : regex_list)
				{
						if (std::regex_match(extension, item))
						{
							// MATCH, return true
							return triage;
						}
					
				}
			}
		}
		else if (match_location.compare(L"FileName") == 0)
		{
			if (wordlist_type.compare(L"Contains") == 0 || wordlist_type.compare(L"Regex") == 0)
			{
				for (const std::wregex item : regex_list)
				{
						if (std::regex_search(filename, item))
						{
							// MATCH, return true
							return triage;
						}
					
				}
			}
			else if (wordlist_type.compare(L"Exact") == 0)
			{
				for (const std::wregex item : regex_list)
				{
						if (std::regex_match(filename, item))
						{
							// MATCH, return true
							return triage;
						}
					
				}
			}
		}
		else if (match_location.compare(L"FilePath") == 0)
		{
			if (wordlist_type.compare(L"Contains") == 0 || wordlist_type.compare(L"Regex") == 0)
			{
				for (const std::wregex item : regex_list)
				{
						if (std::regex_search(path, item))
						{
							// MATCH, return true
							return triage;
						}
					
				}
			}
			else if (wordlist_type.compare(L"Exact") == 0)
			{
				for (const std::wregex item : regex_list)
				{
						if (std::regex_match(path, item))
						{
							// MATCH, return true
							return triage;
						}
					
				}
			}
		}
	}

	return L"";
}



bool regex_file_contains(const std::wstring& path, const std::wregex& pattern)
{
	std::wifstream file(path.c_str());

	if (!file.is_open())
		return false;

	std::wstring content(
		(std::istreambuf_iterator<wchar_t>(file)),
		std::istreambuf_iterator<wchar_t>()
	);

	try
	{
		return std::regex_search(content, pattern);
	}
	catch (const std::regex_error&)
	{
		return false;
	}
}

std::wstring content_match(JSONObject check_info, std::wstring path)
{
	std::wstring name = check_info[L"RuleName"]->AsString();
	std::wstring enumeration_scope = check_info[L"EnumerationScope"]->AsString();
	std::wstring match_location = check_info[L"MatchLocation"]->AsString();
	std::wstring wordlist_type = check_info[L"WordListType"]->AsString();
	std::wstring triage = check_info[L"Triage"]->AsString();

	JSONArray checks = check_info[L"WordList"]->AsArray();
	std::list<std::wregex> regex_list = get_regex_list(name, checks);

	// Could be optimized code wide, but meh
	if (enumeration_scope.compare(L"ContentsEnumeration") == 0)
	{
		if (match_location.compare(L"FileContentAsString") == 0)
		{
			if (wordlist_type.compare(L"Contains") == 0 || wordlist_type.compare(L"Regex") == 0)
			{
				for (const std::wregex item : regex_list)
				{
					if (regex_file_contains(path, item))
					{
						// MATCH, return true
						return triage;
					}
				}
			}
		}
	}

	return L"";
}

std::list<std::wstring> list_subfolders(std::wstring path)
{
	std::list<std::wstring> subfiles;

	WIN32_FIND_DATAW findData;
	std::wstring searchPath = path + L"\\*";

	HANDLE hFind = FindFirstFileW(searchPath.c_str(), &findData);

	if (hFind != INVALID_HANDLE_VALUE)
	{
		do {
			const std::wstring name = findData.cFileName;

			if (name == L"." || name == L"..") {
				continue; // skip current and parent dir
			}

			JSONObject subfile_json;

			std::wstring subfile = path + L"\\" + findData.cFileName;

			subfiles.push_back(subfile);

		} while (FindNextFileW(hFind, &findData));

		FindClose(hFind);
	}

	return subfiles;
}