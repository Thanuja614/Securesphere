rule PowerShell_IEX_DownloadString
{
    meta:
        description = "In-memory PowerShell download cradle"
        author = "SecureSphere Threat Research"
    strings:
        $a = "Invoke-Expression"
        $b = "DownloadString"
    condition:
        any of them
}
