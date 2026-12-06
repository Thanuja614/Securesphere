rule Ransomware_Note_Extortion
{
    meta:
        description = "Ransomware recovery instruction markers"
        author = "SecureSphere Threat Research"
    strings:
        $a = "YOUR FILES ARE ENCRYPTED"
        $b = "DECRYPT_INSTRUCTIONS"
    condition:
        any of them
}
