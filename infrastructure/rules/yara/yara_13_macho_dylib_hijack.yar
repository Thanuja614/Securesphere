rule MachO_Dylib_Injection
{
    meta:
        description = "macOS DYLD_INSERT_LIBRARIES persistence"
        author = "SecureSphere Threat Research"
    strings:
        $a = "DYLD_INSERT_LIBRARIES"
        $b = "osascript"
    condition:
        any of them
}
