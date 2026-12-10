rule Office_VBA_AutoOpen_Shell
{
    meta:
        description = "Macro auto-execution spawning shell"
        author = "SecureSphere Threat Research"
    strings:
        $a = "AutoOpen"
        $b = "WScript.Shell"
    condition:
        any of them
}
