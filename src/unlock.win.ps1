# Run only through Prompt's private capture. Windows counterpart of unlock.jxa: shows the unlock dialog
# and writes "ok:" followed by the master password, or "cancel" when the user cancels or it times out.
# The message and timeout arrive in BOTWARDEN_PROMPT_MESSAGE and BOTWARDEN_PROMPT_SECONDS, so no text
# is spliced into code; the password leaves only on stdout, to botwarden.
$ErrorActionPreference = 'Stop'
$message = $env:BOTWARDEN_PROMPT_MESSAGE
$seconds = [int]$env:BOTWARDEN_PROMPT_SECONDS
if (-not $message -or $seconds -le 0) { throw 'Invalid prompt' }
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$form = New-Object System.Windows.Forms.Form
$form.Text = 'Unlock Bitwarden'
$form.FormBorderStyle = 'FixedDialog'
$form.StartPosition = 'CenterScreen'
$form.MinimizeBox = $false
$form.MaximizeBox = $false
$form.ShowInTaskbar = $true
# Keep the dialog in front of the agent's terminal or editor.
$form.TopMost = $true
$form.AutoScaleMode = 'Font'
$form.ClientSize = New-Object System.Drawing.Size(440, 180)

$label = New-Object System.Windows.Forms.Label
$label.Text = $message
$label.Location = New-Object System.Drawing.Point(12, 12)
$label.Size = New-Object System.Drawing.Size(416, 84)

$box = New-Object System.Windows.Forms.TextBox
$box.UseSystemPasswordChar = $true
$box.Location = New-Object System.Drawing.Point(12, 104)
$box.Size = New-Object System.Drawing.Size(416, 24)

$unlock = New-Object System.Windows.Forms.Button
$unlock.Text = 'Unlock'
$unlock.DialogResult = [System.Windows.Forms.DialogResult]::OK
$unlock.Location = New-Object System.Drawing.Point(272, 142)
$unlock.Size = New-Object System.Drawing.Size(75, 26)

$cancel = New-Object System.Windows.Forms.Button
$cancel.Text = 'Cancel'
$cancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
$cancel.Location = New-Object System.Drawing.Point(353, 142)
$cancel.Size = New-Object System.Drawing.Size(75, 26)

$form.AcceptButton = $unlock
$form.CancelButton = $cancel
$form.Controls.AddRange(@($label, $box, $unlock, $cancel))
$form.Add_Shown({ $form.Activate(); $box.Focus() })

# Give up after the timeout, as the macOS dialog does, so a command never waits forever.
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = $seconds * 1000
$timer.Add_Tick({ $timer.Stop(); $form.DialogResult = [System.Windows.Forms.DialogResult]::Cancel; $form.Close() })
$timer.Start()

$result = $form.ShowDialog()
$timer.Stop()
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false
if ($result -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Out.Write('ok:' + $box.Text) } else { [Console]::Out.Write('cancel') }
$form.Dispose()
