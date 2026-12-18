/*
  Stellar Membrane starter YARA rules (heuristics, not proof).
  Drop more .yar files into ~/.stellar-membrane/yara-rules/ — community rule sets such as
  YARA-Forge or the Neo23x0 signature-base work well.
*/

rule Membrane_Tor_Onion_Address
{
    meta:
        description = "Contains hard-coded Tor hidden-service addresses"
        severity = "medium"
    strings:
        $onion = /[a-z2-7]{56}\.onion/ ascii wide
    condition:
        $onion
}

rule Membrane_Crypto_Miner_Pool
{
    meta:
        description = "Mining pool protocol strings (possible hidden crypto miner)"
        severity = "high"
    strings:
        $s1 = "stratum+tcp://" ascii wide nocase
        $s2 = "stratum+ssl://" ascii wide nocase
        $s3 = "xmrig" ascii wide nocase
        $s4 = "\"donate-level\"" ascii
    condition:
        any of them
}

rule Membrane_PowerShell_Encoded_Launcher
{
    meta:
        description = "Launches PowerShell with an encoded/hidden command"
        severity = "high"
    strings:
        $p = "powershell" ascii wide nocase
        $e1 = "-enc" ascii wide nocase
        $e2 = "-encodedcommand" ascii wide nocase
        $h = "-w hidden" ascii wide nocase
        $b = "FromBase64String" ascii wide nocase
    condition:
        $p and 2 of ($e1, $e2, $h, $b)
}

rule Membrane_Shell_Download_And_Run
{
    meta:
        description = "Downloads something and pipes it straight into a shell"
        severity = "medium"
    strings:
        $a = /(curl|wget)[^\n]{1,200}\|\s*(ba)?sh/ ascii
        $b = /chmod \+x[^\n]{1,120}&&/ ascii
    condition:
        any of them
}

rule Membrane_Android_Stalkerware_Combo
{
    meta:
        description = "Android app combining accessibility, SMS and hidden-icon tricks (stalkerware pattern)"
        severity = "high"
    strings:
        $a = "android.accessibilityservice.AccessibilityService" ascii wide
        $b = "android.permission.READ_SMS" ascii wide
        $c = "setComponentEnabledSetting" ascii wide
        $d = "android.permission.RECORD_AUDIO" ascii wide
        $e = "android.permission.ACCESS_BACKGROUND_LOCATION" ascii wide
    condition:
        $a and 3 of ($b, $c, $d, $e)
}

rule Membrane_Keylogger_APIs_Windows
{
    meta:
        description = "Windows keyboard hook plus key-state polling (keylogger pattern)"
        severity = "medium"
    strings:
        $h = "SetWindowsHookEx" ascii wide
        $k = "GetAsyncKeyState" ascii wide
        $w = "GetForegroundWindow" ascii wide
    condition:
        uint16(0) == 0x5A4D and all of them
}

rule Membrane_Process_Injection_APIs_Windows
{
    meta:
        description = "Classic remote process injection API set"
        severity = "medium"
    strings:
        $a = "VirtualAllocEx" ascii wide
        $b = "WriteProcessMemory" ascii wide
        $c = "CreateRemoteThread" ascii wide
    condition:
        uint16(0) == 0x5A4D and all of them
}
