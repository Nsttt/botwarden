# Run only through Prompt's private capture. Approval returns once, session or cancel.
# Unlock writes "ok:" followed by the master password, or "cancel". The title and detail arrive in
# BOTWARDEN_PROMPT_TITLE and BOTWARDEN_PROMPT_DETAIL, so no text is spliced into code; the password
# leaves only on stdout, to botwarden. botwarden stops this helper when the dialog times out.
$ErrorActionPreference = 'Stop'
$approval = $env:BOTWARDEN_PROMPT_MODE -eq 'approve'
$title = $env:BOTWARDEN_PROMPT_TITLE
$detail = $env:BOTWARDEN_PROMPT_DETAIL
if (-not $title -or -not $detail) { throw 'Invalid prompt' }
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

# Without the Bitwarden app: a blue tile with a white padlock from Windows' own icon font. Not the
# system shield, which Windows uses to mean "needs administrator rights".
function New-LockTile([int]$size) {
  $tile = New-Object System.Drawing.Bitmap($size, $size)
  $g = [System.Drawing.Graphics]::FromImage($tile)
  $g.SmoothingMode = 'AntiAlias'
  $g.TextRenderingHint = 'AntiAliasGridFit'
  $radius = [int]($size * 0.22)
  $path = New-Object System.Drawing.Drawing2D.GraphicsPath
  $path.AddArc(0, 0, 2 * $radius, 2 * $radius, 180, 90)
  $path.AddArc($size - 2 * $radius - 1, 0, 2 * $radius, 2 * $radius, 270, 90)
  $path.AddArc($size - 2 * $radius - 1, $size - 2 * $radius - 1, 2 * $radius, 2 * $radius, 0, 90)
  $path.AddArc(0, $size - 2 * $radius - 1, 2 * $radius, 2 * $radius, 90, 90)
  $path.CloseFigure()
  $g.FillPath((New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(23, 93, 220))), $path)
  $glyphs = New-Object System.Drawing.Font('Segoe MDL2 Assets', [single]($size * 0.5), [System.Drawing.GraphicsUnit]::Pixel)
  $format = New-Object System.Drawing.StringFormat
  $format.Alignment = 'Center'; $format.LineAlignment = 'Center'
  # U+E72E is the padlock in Segoe MDL2 Assets, present on every Windows 10 and 11 system.
  $g.DrawString([string][char]0xE72E, $glyphs, [System.Drawing.Brushes]::White, (New-Object System.Drawing.RectangleF(0, 0, $size, $size)), $format)
  $g.Dispose()
  $tile
}

# The Bitwarden app's icon when it is installed, otherwise the lock tile, with an "AI" badge in its
# corner so the dialog reads as botwarden, an agent asking, rather than the Bitwarden app itself.
function New-BadgedIcon([int]$size) {
  $base = $null
  foreach ($candidate in @(
      (Join-Path $env:LOCALAPPDATA 'Programs\Bitwarden\Bitwarden.exe'),
      (Join-Path $env:ProgramFiles 'Bitwarden\Bitwarden.exe'))) {
    if ($candidate -and (Test-Path -LiteralPath $candidate)) {
      $base = [System.Drawing.Icon]::ExtractAssociatedIcon($candidate).ToBitmap()
      break
    }
  }
  if ($null -eq $base) { $base = New-LockTile 256 }
  $bitmap = New-Object System.Drawing.Bitmap($size, $size)
  $g = [System.Drawing.Graphics]::FromImage($bitmap)
  $g.SmoothingMode = 'AntiAlias'
  $g.InterpolationMode = 'HighQualityBicubic'
  $g.TextRenderingHint = 'AntiAliasGridFit'
  $g.DrawImage($base, 0, 0, $size, $size)
  # A violet pill in the bottom-right corner, ringed in white so it stands off the icon.
  $w = [int]($size * 0.58); $h = [int]($size * 0.38)
  $x = $size - $w - 1; $y = $size - $h - 1
  $pill = {
    param($left, $top, $width, $height)
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $height
    $path.AddArc($left, $top, $d, $d, 90, 180)
    $path.AddArc($left + $width - $d, $top, $d, $d, 270, 180)
    $path.CloseFigure()
    $path
  }
  $g.FillPath([System.Drawing.Brushes]::White, (& $pill ($x - 2) ($y - 2) ($w + 4) ($h + 4)))
  $violet = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(125, 59, 237))
  $g.FillPath($violet, (& $pill $x $y $w $h))
  $font = New-Object System.Drawing.Font('Segoe UI', [single]($h * 0.52), [System.Drawing.FontStyle]::Bold, [System.Drawing.GraphicsUnit]::Pixel)
  $format = New-Object System.Drawing.StringFormat
  $format.Alignment = 'Center'; $format.LineAlignment = 'Center'
  $g.DrawString('AI', $font, [System.Drawing.Brushes]::White, (New-Object System.Drawing.RectangleF($x, $y, $w, $h)), $format)
  $g.Dispose()
  $bitmap
}

$text = New-Object System.Drawing.Font('Segoe UI', 9)
$margin = 20
$iconSize = 48
$column = $margin + $iconSize + 16
$width = 440
$textWidth = $width - $column - $margin

$form = New-Object System.Windows.Forms.Form
$form.Text = 'botwarden'
$form.Font = $text
$form.FormBorderStyle = 'FixedDialog'
$form.StartPosition = 'CenterScreen'
$form.MinimizeBox = $false
$form.MaximizeBox = $false
$form.ShowIcon = $false
$form.ShowInTaskbar = $true
# Keep the dialog in front of the agent's terminal or editor.
$form.TopMost = $true
$form.BackColor = [System.Drawing.SystemColors]::Window

$picture = New-Object System.Windows.Forms.PictureBox
$picture.Image = New-BadgedIcon $iconSize
$picture.SizeMode = 'Zoom'
$picture.SetBounds($margin, $margin, $iconSize, $iconSize)

$heading = New-Object System.Windows.Forms.Label
$heading.Text = $title
$heading.Font = New-Object System.Drawing.Font('Segoe UI Semibold', 12)
$heading.ForeColor = [System.Drawing.Color]::FromArgb(0, 51, 153)
$heading.AutoSize = $true
$heading.MaximumSize = New-Object System.Drawing.Size($textWidth, 0)
$heading.Location = New-Object System.Drawing.Point($column, ($margin - 2))

$body = New-Object System.Windows.Forms.Label
$body.UseMnemonic = $false
$body.Text = $detail
$body.AutoSize = $true
$body.MaximumSize = New-Object System.Drawing.Size($textWidth, 0)

$caption = New-Object System.Windows.Forms.Label
$caption.Text = 'Master password'
$caption.AutoSize = $true

$box = New-Object System.Windows.Forms.TextBox
$box.UseSystemPasswordChar = $true
$box.Width = $textWidth

# A grey strip along the bottom for the buttons, as in Windows' own dialogs.
$strip = New-Object System.Windows.Forms.Panel
$strip.BackColor = [System.Drawing.SystemColors]::Control
$strip.Dock = 'Bottom'
$strip.Height = 52

$unlock = New-Object System.Windows.Forms.Button
$unlock.Text = 'Unlock'
$unlock.DialogResult = [System.Windows.Forms.DialogResult]::OK
$unlock.SetBounds(($width - $margin - 2 * 88 - 8), 13, 88, 26)

$cancel = New-Object System.Windows.Forms.Button
$cancel.Text = 'Cancel'
$cancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
$cancel.SetBounds(($width - $margin - 88), 13, 88, 26)

$strip.Controls.AddRange(@($unlock, $cancel))
$form.Controls.AddRange(@($picture, $heading, $body, $caption, $box, $strip))

# Stack the text from its measured height, so a long folder name never overlaps the field.
$form.ClientSize = New-Object System.Drawing.Size($width, 400)
$form.PerformLayout()
$body.Location = New-Object System.Drawing.Point($column, ($heading.Bottom + 8))
$caption.Location = New-Object System.Drawing.Point($column, ($body.Bottom + 14))
$box.Location = New-Object System.Drawing.Point($column, ($caption.Bottom + 4))
$form.ClientSize = New-Object System.Drawing.Size($width, ([Math]::Max($box.Bottom, $picture.Bottom) + $margin + $strip.Height))

$form.AcceptButton = $unlock
$form.CancelButton = $cancel
$form.Add_Shown({ $form.Activate(); $box.Focus() })

if ($approval) {
  $box.Visible = $false
  $caption.Visible = $false
  $form.ClientSize = New-Object System.Drawing.Size($width, ([Math]::Max($body.Bottom, $picture.Bottom) + $margin + $strip.Height))
  $cancel.Text = 'Deny'
  $cancel.SetBounds($margin, 13, 88, 26)
  $unlock.Text = 'Allow once'
  $unlock.SetBounds(($width - $margin - 248), 13, 106, 26)
  $session = New-Object System.Windows.Forms.Button
  $session.Text = 'Allow for session'
  $session.DialogResult = [System.Windows.Forms.DialogResult]::Yes
  $session.SetBounds(($width - $margin - 134), 13, 134, 26)
  $strip.Controls.Add($session)
  $form.AcceptButton = $cancel
  $form.Add_Shown({ $cancel.Focus() })
}

$result = $form.ShowDialog()
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false
if ($approval) {
  if ($result -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Out.Write('once') }
  elseif ($result -eq [System.Windows.Forms.DialogResult]::Yes) { [Console]::Out.Write('session') }
  else { [Console]::Out.Write('cancel') }
} elseif ($result -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Out.Write('ok:' + $box.Text) } else { [Console]::Out.Write('cancel') }
$form.Dispose()
