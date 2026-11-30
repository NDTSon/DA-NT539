Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Windows.Forms
[System.Windows.Forms.Application]::EnableVisualStyles()

$form = New-Object System.Windows.Forms.Form
$form.Text = 'Containerlab - mo desktop va PowerShell'
$form.StartPosition = 'CenterScreen'
$form.ClientSize = New-Object System.Drawing.Size(1040, 620)
$form.MinimumSize = New-Object System.Drawing.Size(1056, 659)

$title = New-Object System.Windows.Forms.Label
$title.Text = 'Containerlab - chon node de mo'
$title.Font = New-Object System.Drawing.Font('Segoe UI', 16, [System.Drawing.FontStyle]::Bold)
$title.AutoSize = $true
$title.Location = New-Object System.Drawing.Point(20, 15)
$form.Controls.Add($title)

$hint = New-Object System.Windows.Forms.Label
$hint.Text = 'Node xanh mo desktop noVNC; cac node con lai mo cua so PowerShell vao shell Linux cua node.'
$hint.Font = New-Object System.Drawing.Font('Segoe UI', 9)
$hint.AutoSize = $true
$hint.Location = New-Object System.Drawing.Point(22, 52)
$form.Controls.Add($hint)

$canvas = New-Object System.Windows.Forms.Panel
$canvas.Location = New-Object System.Drawing.Point(20, 85)
$canvas.Size = New-Object System.Drawing.Size(1000, 480)
$canvas.BackColor = [System.Drawing.Color]::FromArgb(16, 26, 43)
$canvas.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle
$canvas.Add_Paint({
    $pen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(100, 116, 139), 3)
    $graphics = $_.Graphics
    $graphics.DrawLine($pen, 185, 290, 285, 290)
    $graphics.DrawLine($pen, 425, 290, 485, 290)
    $graphics.DrawLine($pen, 625, 290, 685, 290)
    $graphics.DrawLine($pen, 185, 105, 285, 145)
    $graphics.DrawLine($pen, 425, 145, 515, 250)
    $graphics.DrawLine($pen, 825, 290, 865, 115)
    $graphics.DrawLine($pen, 825, 290, 865, 290)
    $graphics.DrawLine($pen, 825, 290, 865, 405)
    $graphics.DrawLine($pen, 755, 325, 755, 375)
    $graphics.DrawLine($pen, 555, 330, 555, 385)
    $pen.Dispose()
})

$nodes = @(
    @{ Name = 'client1'; Description = 'LAN - Desktop'; X = 35; Y = 255; Width = 150; Height = 70; Port = 6081 },
    @{ Name = 'attacker1'; Description = 'WAN gia lap - Desktop'; X = 35; Y = 70; Width = 150; Height = 70; Port = 6082 },
    @{ Name = 'sw-users'; Description = 'Linux bridge'; X = 285; Y = 255; Width = 140; Height = 70 },
    @{ Name = 'sw-wan'; Description = 'Linux bridge'; X = 285; Y = 110; Width = 140; Height = 70 },
    @{ Name = 'fw1'; Description = 'Firewall / router'; X = 485; Y = 250; Width = 140; Height = 80 },
    @{ Name = 'ids1'; Description = 'Suricata'; X = 485; Y = 385; Width = 140; Height = 65 },
    @{ Name = 'sw-dmz'; Description = 'Linux bridge'; X = 685; Y = 255; Width = 140; Height = 70 },
    @{ Name = 'web1'; Description = 'Nginx'; X = 865; Y = 80; Width = 125; Height = 70 },
    @{ Name = 'ai-api1'; Description = 'FastAPI'; X = 865; Y = 255; Width = 125; Height = 70 },
    @{ Name = 'nt101-web'; Description = 'Next.js'; X = 865; Y = 370; Width = 125; Height = 70 },
    @{ Name = 'attack-target'; Description = 'DMZ - no service - .40'; X = 685; Y = 375; Width = 140; Height = 65 }
)

foreach ($node in $nodes) {
    $button = New-Object System.Windows.Forms.Button
    $button.Text = "$($node.Name)`r`n$($node.Description)"
    $button.Location = New-Object System.Drawing.Point($node.X, $node.Y)
    $button.Size = New-Object System.Drawing.Size($node.Width, $node.Height)
    $button.Tag = $node
    $button.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
    $button.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $button.FlatAppearance.BorderSize = 1
    $button.FlatAppearance.BorderColor = [System.Drawing.Color]::FromArgb(100, 116, 139)
    $button.BackColor = [System.Drawing.Color]::FromArgb(30, 41, 59)
    $button.ForeColor = [System.Drawing.Color]::FromArgb(226, 232, 240)

    if ($node.ContainsKey('Port')) {
        $button.BackColor = [System.Drawing.Color]::FromArgb(18, 53, 83)
        $button.FlatAppearance.BorderColor = [System.Drawing.Color]::FromArgb(56, 189, 248)
    }

    $button.Add_Click({
        $selectedNode = $this.Tag
        if ($selectedNode.ContainsKey('Port')) {
            $url = "http://localhost:$($selectedNode.Port)/vnc.html?autoconnect=true&resize=scale"
            Start-Process $url
            return
        }

        $command = "wsl.exe -d Ubuntu-24.04 -u root -- docker exec -it clab-ids-lab-$($selectedNode.Name) bash"
        $encodedCommand = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
        Start-Process -FilePath 'powershell.exe' -ArgumentList "-NoLogo -NoExit -EncodedCommand $encodedCommand"
    })

    $canvas.Controls.Add($button)
}

$form.Controls.Add($canvas)

$footer = New-Object System.Windows.Forms.Label
$footer.Text = 'Can WSL Ubuntu-24.04 va topology phai dang chay. Trong terminal, go exit de dong shell node.'
$footer.Font = New-Object System.Drawing.Font('Segoe UI', 9)
$footer.AutoSize = $true
$footer.Location = New-Object System.Drawing.Point(22, 576)
$form.Controls.Add($footer)

[void]$form.ShowDialog()
