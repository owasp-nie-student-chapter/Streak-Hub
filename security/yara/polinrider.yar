/*
 * Streak-Hub YARA Rules — PolinRider & Supply-Chain Malware Vectors
 * Reference: https://github.com/OpenSourceMalware/PolinRider
 * Runs automatically when the `yara` CLI binary is available.
 */

rule PolinRider_VSCode_FolderOpen_Task
{
    meta:
        description = "Detects stealth VS Code folderOpen auto-execution tasks used by PolinRider"
        severity = "CRITICAL"
        campaign = "PolinRider"
    strings:
        $run_on = /"runOn"\s*:\s*"folderOpen"/ nocase
        $hide = /"hide"\s*:\s*true/ nocase
        $reveal = /"reveal"\s*:\s*"never"/ nocase
        $asset_exec = /\.(ttf|otf|woff2?|eot|png|jpe?g|gif|ico|llf)/ nocase
    condition:
        $run_on and ($hide or $reveal or $asset_exec)
}

rule PolinRider_Config_Injection_Loader
{
    meta:
        description = "Detects PolinRider-style obfuscated JS loader markers injected into config files"
        severity = "CRITICAL"
        campaign = "PolinRider"
    strings:
        $marker1 = /global\s*\[\s*['"]!['"]\s*\]/
        $marker2 = /global\s*\[\s*['"]_V['"]\s*\]/
        $marker3 = /_\$_[0-9a-f]{3,6}/
        $req = "createRequire"
    condition:
        ($marker1 and $marker2) or ($marker3 and $req)
}

rule PolinRider_Git_Timestamp_Tamper
{
    meta:
        description = "Detects scripts tampering with git commit timestamps and force-pushing"
        severity = "HIGH"
        campaign = "PolinRider"
    strings:
        $amend = /git\s+commit\s+--amend/ nocase
        $date_env = "GIT_AUTHOR_DATE"
        $committer = "GIT_COMMITTER_DATE"
        $push_f = /git\s+push\s+(-f|--force)\b/ nocase
    condition:
        $amend and ($date_env or $committer) and $push_f
}

rule Generic_Remote_Pipe_To_Shell
{
    meta:
        description = "Detects download-and-execute shell commands"
        severity = "HIGH"
    strings:
        $pipe = /(curl|wget)[^|\r\n;]{1,200}\|\s*(sh|bash|zsh|node|python3?)/ nocase
    condition:
        $pipe
}
