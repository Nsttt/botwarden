# CI only (Windows): runs the real unlock dialog script, but draws the form to a PNG instead of
# showing it, so the dialog's code is exercised and its look can be reviewed from the artifact.
param([string]$Out = 'dialog.png', [string]$Title = 'Unlock Bitwarden for an agent',
  [string]$Detail = "$([char]0x201C)botwarden find$([char]0x201D) in my-app needs your vault. The agent never sees your master password.`n`nThe vault stays unlocked until you run $([char]0x201C)botwarden lock$([char]0x201D).")
$ErrorActionPreference = 'Stop'
$script = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..\..\src\unlock.win.ps1')
$marker = '$result = $form.ShowDialog()'
if (-not $script.Contains($marker)) { throw 'The dialog script no longer shows its form the expected way' }
$render = @'
$form.Show()
[System.Windows.Forms.Application]::DoEvents()
$bitmap = New-Object System.Drawing.Bitmap($form.Width, $form.Height)
$form.DrawToBitmap($bitmap, (New-Object System.Drawing.Rectangle(0, 0, $form.Width, $form.Height)))
$bitmap.Save($env:BOTWARDEN_RENDER_OUT, [System.Drawing.Imaging.ImageFormat]::Png)
$form.Close()
return
'@
$env:BOTWARDEN_PROMPT_TITLE = $Title
$env:BOTWARDEN_PROMPT_DETAIL = $Detail
$env:BOTWARDEN_RENDER_OUT = [IO.Path]::GetFullPath($Out)
& ([scriptblock]::Create($script.Replace($marker, $render)))
if (-not (Test-Path -LiteralPath $env:BOTWARDEN_RENDER_OUT)) { throw 'The dialog did not render' }
Write-Output "rendered $env:BOTWARDEN_RENDER_OUT"
