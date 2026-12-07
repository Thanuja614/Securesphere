rule MultiStage_Dropper_Payload
{
    meta:
        description = "Staged payload curl pipe to shell"
        author = "SecureSphere Threat Research"
    strings:
        $a = "curl -fsSL"
        $b = "| sh"
    condition:
        any of them
}
