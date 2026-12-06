rule PDF_JavaScript_Launch
{
    meta:
        description = "Suspicious PDF JavaScript auto-action"
        author = "SecureSphere Threat Research"
    strings:
        $a = "/JavaScript"
        $b = "/OpenAction"
    condition:
        any of them
}
