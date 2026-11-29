<#
.SYNOPSIS
    Copies the feature payload from Windows Server installation media into a
    folder, so it can be carried to a server that cannot reach Windows Update.

.DESCRIPTION
    A feature install fails with 0x800F0906, 0x800F081F or 0x800F0954 when it
    needs payload the machine does not carry. The common case is the .NET 3.5
    stack, which current Server builds ship without: the payload lives in
    sources\SxS on the installation media, and Windows will try to download it
    from Windows Update if no source is given.

    There is no supported way to export that payload from a server that already
    has the feature installed - DISM's /Export-Source only handles capabilities,
    and it copies from a repository rather than from a running system. The media
    is the payload, so this script takes the media and copies out just the part
    that is needed.

    Sharing C:\Windows and pointing at it also works, and Microsoft documents it,
    but it is not offered here: that folder holds the SAM, SECURITY and SYSTEM
    hives and the machine key containers, and a share on it is a far larger
    exposure than the payload is worth.

    The copy is roughly 300 MB and contains only .cab files and their manifests.

.PARAMETER IsoPath
    An ISO file to mount, copy from, and dismount. Use this when the media is an
    image rather than a drive.

.PARAMETER MediaPath
    The root of media that is already mounted or on a drive, for example D:\.
    Mutually exclusive with -IsoPath.

.PARAMETER Destination
    Folder to copy sources\SxS into. Created if it does not exist.

.PARAMETER Force
    Overwrite an existing non-empty destination.

.EXAMPLE
    .\Export-NdesFeatureSource.ps1 -IsoPath D:\en_windows_server_2019.iso -Destination C:\NDESMigration\sxs

    Mounts the ISO, copies sources\SxS into C:\NDESMigration\sxs, and prints the
    -FeatureSource value to pass on the target server.

.EXAMPLE
    .\Export-NdesFeatureSource.ps1 -MediaPath E:\ -Destination \\fileserver\payload\w2019-sxs

    Copies from media already mounted as E: onto a share.

.NOTES
    Run elevated: mounting an image and reading its filesystem both need it.
#>
[CmdletBinding(DefaultParameterSetName = 'Iso')]
param(
    [Parameter(ParameterSetName = 'Iso', Mandatory = $true)]
    [string]$IsoPath,

    [Parameter(ParameterSetName = 'Media', Mandatory = $true)]
    [string]$MediaPath,

    [Parameter(Mandatory = $true)]
    [string]$Destination,

    [switch]$Force
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Write-Step {
    param([string]$Message)
    Write-Host ''
    Write-Host "== $Message" -ForegroundColor Cyan
}

function Write-Info {
    param([string]$Message, [ValidateSet('Ok', 'Warn', 'Info')][string]$Level = 'Info')
    $prefix = switch ($Level) { 'Ok' { '  [ok]  ' } 'Warn' { '  [warn]' } default { '  ' } }
    $colour = switch ($Level) { 'Ok' { 'Green' } 'Warn' { 'Yellow' } default { 'Gray' } }
    Write-Host ($prefix + ' ' + $Message) -ForegroundColor $colour
}

function Test-Elevated {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$identity).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Elevated)) {
    throw 'This script must run elevated: mounting an image and reading its filesystem both need it.'
}

$mountedImage = $null
try {
    # --- work out where the media is -------------------------------------
    if ($PSCmdlet.ParameterSetName -eq 'Iso') {
        $iso = (Resolve-Path -LiteralPath $IsoPath -ErrorAction Stop).Path
        Write-Step ('Mounting {0}' -f $iso)
        $mountedImage = Mount-DiskImage -ImagePath $iso -PassThru -ErrorAction Stop
        $volume = $mountedImage | Get-Volume -ErrorAction Stop
        if (-not $volume -or -not $volume.DriveLetter) {
            throw ("{0} mounted but has no drive letter, so its files cannot be read." -f $iso)
        }
        $root = ('{0}:\' -f $volume.DriveLetter)
        Write-Info ('Mounted as {0}' -f $root) 'Ok'
    }
    else {
        $root = $MediaPath
        if (-not (Test-Path -LiteralPath $root)) { throw ("Media path does not exist: {0}" -f $root) }
        Write-Info ('Using media already available at {0}' -f $root) 'Ok'
    }

    # --- locate sources\SxS ----------------------------------------------
    $sxs = Join-Path $root 'sources\SxS'
    if (-not (Test-Path -LiteralPath $sxs)) {
        Write-Step 'No sources\SxS on this media'
        Write-Info ('{0} does not exist.' -f $sxs) 'Warn'
        Write-Info 'Not every image carries it. Check what is there:' 'Warn'
        $sources = Join-Path $root 'sources'
        if (Test-Path -LiteralPath $sources) {
            Get-ChildItem -LiteralPath $sources -ErrorAction SilentlyContinue |
                Select-Object -First 20 |
                ForEach-Object { Write-Info ('  {0}' -f $_.Name) 'Warn' }
        }
        Write-Info 'If the image has install.wim instead, you can point -FeatureSource straight at it:' 'Warn'
        Write-Info ('  wim:{0}:1' -f (Join-Path $root 'sources\install.wim')) 'Warn'
        Write-Info 'That needs the media available on the target. If it will not be, use media that does carry sources\SxS.' 'Warn'
        throw 'sources\SxS not found on this media'
    }

    $cabs = @(Get-ChildItem -LiteralPath $sxs -Filter '*.cab' -File -Recurse -ErrorAction SilentlyContinue)
    if ($cabs.Count -eq 0) {
        throw ("{0} exists but contains no .cab files, so it is not usable as a source." -f $sxs)
    }

    $bytes = ($cabs | Measure-Object -Property Length -Sum).Sum
    Write-Info ('Found {0:N0} cab file(s), {1:N1} MB' -f $cabs.Count, ($bytes / 1MB)) 'Ok'

    # --- copy ------------------------------------------------------------
    Write-Step ('Copying to {0}' -f $Destination)

    if (Test-Path -LiteralPath $Destination) {
        $existing = @(Get-ChildItem -LiteralPath $Destination -Force -ErrorAction SilentlyContinue)
        if ($existing.Count -gt 0 -and -not $Force) {
            throw ("{0} already exists and is not empty. Use -Force to overwrite, or pick another -Destination." -f $Destination)
        }
    }
    else {
        $null = New-Item -ItemType Directory -Path $Destination -Force
    }

    $copied = 0
    foreach ($cab in $cabs) {
        $relative = $cab.FullName.Substring($sxs.Length).TrimStart('\')
        $target = Join-Path $Destination $relative
        $targetDir = Split-Path -Parent $target
        if (-not (Test-Path -LiteralPath $targetDir)) { $null = New-Item -ItemType Directory -Path $targetDir -Force }
        Copy-Item -LiteralPath $cab.FullName -Destination $target -Force
        $copied++
    }

    # Manifests sit beside the cabs and are part of what servicing reads.
    $others = @(Get-ChildItem -LiteralPath $sxs -File -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.Extension -ne '.cab' })
    foreach ($file in $others) {
        $relative = $file.FullName.Substring($sxs.Length).TrimStart('\')
        $target = Join-Path $Destination $relative
        $targetDir = Split-Path -Parent $target
        if (-not (Test-Path -LiteralPath $targetDir)) { $null = New-Item -ItemType Directory -Path $targetDir -Force }
        Copy-Item -LiteralPath $file.FullName -Destination $target -Force
    }

    $written = @(Get-ChildItem -LiteralPath $Destination -Filter '*.cab' -File -Recurse -ErrorAction SilentlyContinue)
    $writtenBytes = ($written | Measure-Object -Property Length -Sum).Sum
    Write-Info ('Copied {0:N0} file(s) plus {1:N0} manifest(s), {2:N1} MB' -f $copied, $others.Count, ($writtenBytes / 1MB)) 'Ok'

    if ($written.Count -ne $cabs.Count) {
        Write-Info ('{0} cab(s) on the media but {1} at the destination - the copy is incomplete.' -f $cabs.Count, $written.Count) 'Warn'
    }

    # --- how to use it ---------------------------------------------------
    Write-Step 'Use it on the target'
    Write-Info ('  .\NDESMigration.ps1 -Restore -Path <bundle> -FeatureSource {0}' -f $Destination)
    Write-Info ''
    Write-Info 'The source must be at the same patch level as the target, or newer. If the target is' 'Warn'
    Write-Info 'patched past this media, the install can fail because it needs files the media lacks.' 'Warn'
}
finally {
    if ($mountedImage) {
        Write-Step 'Dismounting'
        # Dismount-DiskImage can fail if a handle is still open; the mount is
        # reported rather than silently left behind.
        try {
            Dismount-DiskImage -ImagePath $mountedImage.ImagePath -ErrorAction Stop | Out-Null
            Write-Info ('Dismounted {0}' -f $mountedImage.ImagePath) 'Ok'
        }
        catch {
            Write-Info ('Could not dismount {0}: {1}' -f $mountedImage.ImagePath, $_.Exception.Message) 'Warn'
            Write-Info ('Dismount it by hand: Dismount-DiskImage -ImagePath "{0}"' -f $mountedImage.ImagePath) 'Warn'
        }
    }
}
