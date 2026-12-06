rule Python_Pty_Reverse_Shell
{
    meta:
        description = "Python PTY interactive shell spawn"
        author = "SecureSphere Threat Research"
    strings:
        $a = "pty.spawn"
        $b = "socket.socket"
    condition:
        any of them
}
