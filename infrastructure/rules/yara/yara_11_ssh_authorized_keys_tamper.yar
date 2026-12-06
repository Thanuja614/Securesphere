rule SSH_Persistence_Key_Drop
{
    meta:
        description = "Unauthorized SSH key injection script"
        author = "SecureSphere Threat Research"
    strings:
        $a = ".ssh/authorized_keys"
        $b = "ssh-rsa"
    condition:
        any of them
}
