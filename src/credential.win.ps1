# Run only through Session's private capture. Windows counterpart of keychain.jxa.js, with the
# same operations: the session key is encrypted with DPAPI (CurrentUser scope) into a file
# under %LOCALAPPDATA%. The key crosses stdin and stdout only, never argv.
param([string]$Action, [string]$Service, [string]$Account)
$ErrorActionPreference = 'Stop'
if (-not $Service -or -not $Account -or @('get', 'fingerprint', 'set', 'remove') -notcontains $Action) {
  throw 'Invalid credential operation'
}
Add-Type -AssemblyName System.Security
$dir = Join-Path $env:LOCALAPPDATA $Service
$file = Join-Path $dir ($Account + '.dpapi')
$entropy = [Text.Encoding]::UTF8.GetBytes($Service + '/' + $Account)
$scope = [Security.Cryptography.DataProtectionScope]::CurrentUser
switch ($Action) {
  { $_ -eq 'get' -or $_ -eq 'fingerprint' } {
    # No output means nothing is saved; a stored session key is never empty.
    if (Test-Path -LiteralPath $file) {
      $plain = [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($file), $entropy, $scope)
      if ($Action -eq 'fingerprint') {
        $sha = [Security.Cryptography.SHA256]::Create()
        try { [Console]::Out.Write([Convert]::ToBase64String($sha.ComputeHash($plain))) }
        finally { $sha.Dispose() }
        return
      }
      $out = [Console]::OpenStandardOutput()
      $out.Write($plain, 0, $plain.Length)
      $out.Flush()
    }
  }
  'remove' {
    if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force }
    # Leave nothing behind: drop the service folder once it is empty.
    if ((Test-Path -LiteralPath $dir) -and -not (Get-ChildItem -LiteralPath $dir -Force)) {
      Remove-Item -LiteralPath $dir -Force
    }
    'removed'
  }
  'set' {
    $stdin = [Console]::OpenStandardInput()
    $buffer = New-Object IO.MemoryStream
    $stdin.CopyTo($buffer)
    $data = $buffer.ToArray()
    if ($data.Length -eq 0) { throw 'Empty credential input' }
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $protected = [Security.Cryptography.ProtectedData]::Protect($data, $entropy, $scope)
    # Replace the single saved session in one step, so a failed write never leaves half a file.
    $temporary = $file + '.tmp'
    [IO.File]::WriteAllBytes($temporary, $protected)
    Move-Item -LiteralPath $temporary -Destination $file -Force
    'saved'
  }
}
