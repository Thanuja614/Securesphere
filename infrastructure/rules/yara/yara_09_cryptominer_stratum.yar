rule CryptoMiner_Stratum_Pool
{
    meta:
        description = "Unauthorized Stratum mining protocol"
        author = "SecureSphere Threat Research"
    strings:
        $a = "stratum+tcp://"
        $b = "xmrig"
    condition:
        any of them
}
