rule ELF_DevTcp_ReverseShell
{
    meta:
        description = "Unix /dev/tcp reverse shell payload"
        author = "SecureSphere Threat Research"
    strings:
        $a = "/dev/tcp/"
        $b = "bash -i"
    condition:
        any of them
}
