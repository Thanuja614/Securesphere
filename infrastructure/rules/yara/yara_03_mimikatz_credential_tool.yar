rule Mimikatz_Credential_Dumper
{
    meta:
        description = "Mimikatz module strings"
        author = "SecureSphere Threat Research"
    strings:
        $a = "sekurlsa::logonpasswords"
        $b = "gentilkiwi"
    condition:
        any of them
}
