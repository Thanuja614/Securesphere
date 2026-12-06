rule Browser_Credential_Harvester
{
    meta:
        description = "Browser Login Data SQLite exfil script"
        author = "SecureSphere Threat Research"
    strings:
        $a = "Login Data"
        $b = "CryptUnprotectData"
    condition:
        any of them
}
