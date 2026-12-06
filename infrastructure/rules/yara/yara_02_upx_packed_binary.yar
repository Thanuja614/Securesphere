rule UPX_Packed_Executable
{
    meta:
        description = "UPX section packer signature"
        author = "SecureSphere Threat Research"
    strings:
        $a = "UPX0"
        $b = "UPX1"
    condition:
        any of them
}
