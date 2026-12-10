rule CobaltStrike_Beacon_Strings
{
    meta:
        description = "Cobalt Strike beacon indicator markers"
        author = "SecureSphere Threat Research"
    strings:
        $a = "ReflectiveLoader"
        $b = "beacon.dll"
    condition:
        any of them
}
