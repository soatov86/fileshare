$ErrorActionPreference = 'Stop'
$static = Join-Path $PSScriptRoot 'static'

function Get-DocText([string]$p) {
    $c = [IO.File]::ReadAllText($p, [Text.Encoding]::UTF8)
    $n = if ($c -match "`r`n") { "`r`n" } else { "`n" }
    return , @([regex]::Replace($c, "`r`n", "`n"), $n)
}
function Save-DocText([string]$p, [string]$c, [string]$n) {
    if ($n -eq "`r`n") { $c = $c -replace "`n", "`r`n" }
    [IO.File]::WriteAllText($p, $c, (New-Object Text.UTF8Encoding($false)))
}
function Apply-Pairs([string]$path, [object[]]$list) {
    $r = Get-DocText $path; $c = $r[0]; $n = $r[1]
    foreach ($pr in $list) {
        $old = $pr[0] -replace "`r`n", "`n"
        $new = $pr[1] -replace "`r`n", "`n"
        $i = $c.IndexOf($old)
        if ($i -lt 0) { throw "TOPILMADI ($($pr[2])): $($old.Substring(0, [Math]::Min(60, $old.Length)))" }
        if ($c.IndexOf($old, $i + 1) -ge 0) { throw "BIR NECHTA JOYDA ($($pr[2]))" }
        $c = $c.Substring(0, $i) + $new + $c.Substring($i + $old.Length)
    }
    Save-DocText $path $c $n
}

# ---- 1) Har mavzuda qatiq (notransparent) sirt rangi ----
foreach ($f in @('style.css', 'designs.css')) {
    $p = Join-Path $static $f
    $r = Get-DocText $p; $c = $r[0]; $n = $r[1]
    $re = [regex]'(?m)^([ \t]*)--thead-bg: ([^;]+);[ \t]*$'
    $cnt = $re.Matches($c).Count
    if ($cnt -eq 0) { throw "$f : --thead-bg topilmadi" }
    $c2 = $re.Replace($c, {
        param($m)
        $m.Groups[1].Value + '--thead-bg: ' + $m.Groups[2].Value + ';' + $n +
        $m.Groups[1].Value + '--surface-solid: ' + $m.Groups[2].Value + ';'
    })
    Save-DocText $p $c2 $n
    Write-Host "$f : $cnt ta --surface-solid qo'shildi"
}

# ---- 2) style.css : qatib turuvchi sirtlar qatiq fon olsin ----
$style = Join-Path $static 'style.css'
Apply-Pairs $style @(
    , @("    margin-top: 4px;`n    background: var(--bg-elevated);",
        "    margin-top: 4px;`n    background: var(--surface-solid);", 'settings-bar')

    , @(".lang-switcher {`n    position: fixed;`n    top: 20px;`n    right: 72px;`n    z-index: 100;`n    display: flex;`n    gap: 3px;`n    align-items: center;`n}",
        ".lang-switcher {`n    position: fixed;`n    top: 16px;`n    right: 60px;`n    z-index: 100;`n    display: flex;`n    gap: 3px;`n    align-items: center;`n    padding: 3px;`n    background: var(--surface-solid);`n    border: 1px solid var(--border);`n    border-radius: var(--radius);`n    box-shadow: var(--shadow);`n}", 'lang-switcher')

    , @("    border-radius: var(--radius-sm);`n    background: var(--bg-elevated);`n    color: var(--text-muted);`n    font-size: 0.75rem;",
        "    border-radius: var(--radius-sm);`n    background: transparent;`n    color: var(--text-muted);`n    font-size: 0.75rem;", 'lang-btn')
)
Write-Host 'style.css : settings-bar / lang-switcher / lang-btn qatiq fonda'

# ---- 3) style.css : preview zoom bari (fixed) ----
Apply-Pairs $style @(
    , @(".pv-zoom-controls {`n    display: flex;`n    align-items: center;`n    gap: 8px;`n    background: var(--bg-elevated);",
        ".pv-zoom-controls {`n    display: flex;`n    align-items: center;`n    gap: 8px;`n    background: var(--surface-solid);", 'pv-zoom')
)
Write-Host 'style.css : pv-zoom-controls qatiq fonda'

# ---- 4) designs.css : lang-switcher o'ngi va glass qatlamlari ----
$designs = Join-Path $static 'designs.css'
Apply-Pairs $designs @(
    , @(".design-menu {`n    min-width: 232px;`n    padding: 6px;`n    background: var(--bg-elevated);",
        ".design-menu {`n    min-width: 232px;`n    padding: 6px;`n    background: var(--surface-solid);", 'design-menu')

    , @("[data-design=`"glass`"] .lang-btn,`n[data-design=`"glass`"] .theme-toggle,`n[data-design=`"glass`"] .design-toggle {`n    background: var(--bg-elevated);`n    backdrop-filter: blur(12px);`n    -webkit-backdrop-filter: blur(12px);`n}",
        "[data-design=`"glass`"] .theme-toggle,`n[data-design=`"glass`"] .design-toggle {`n    background: var(--surface-solid);`n}`n`n[data-design=`"glass`"] .lang-btn {`n    background: transparent;`n}", 'glass toggles')

    , @("[data-design=`"glass`"] .design-menu {`n    background: var(--bg-elevated);`n    backdrop-filter: blur(20px);`n    -webkit-backdrop-filter: blur(20px);`n}",
        "[data-design=`"glass`"] .design-menu {`n    background: var(--surface-solid);`n}", 'glass menu')
)
Write-Host 'designs.css : design-menu / glass qatiq fonda'

# ---- 5) light.css : tema tugmasi ----
Apply-Pairs (Join-Path $static 'light.css') @(
    , @("    border: 1px solid var(--border);`n    background: var(--bg-elevated);`n    cursor: pointer;",
        "    border: 1px solid var(--border);`n    background: var(--surface-solid);`n    cursor: pointer;", 'theme-toggle')
)
Write-Host 'light.css : theme-toggle qatiq fonda'
Write-Host 'HAMMASI OK'
