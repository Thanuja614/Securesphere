rule PHP_Obfuscated_Webshell
{
    meta:
        description = "PHP webshell base64 eval execution"
        author = "SecureSphere Threat Research"
    strings:
        $a = "eval(base64_decode"
        $b = "$_POST"
    condition:
        any of them
}
