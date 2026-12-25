# Windows PowerShell 5.1 installer entry point. Dot-source to test publication in an isolated directory.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-DeviceId([string]$Path) {
    $stream = [IO.File]::OpenRead($Path)
    try {
        if ($stream.Length -ne 36) { throw 'heartbeat_device_id_invalid' }
        $reader = [IO.BinaryReader]::new($stream)
        $value = [Text.Encoding]::ASCII.GetString($reader.ReadBytes(36))
        if ($value -cnotmatch '\A[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z') {
            throw 'heartbeat_device_id_invalid'
        }
    } finally { $stream.Dispose() }
}

function Publish-DeviceId([string]$Directory) {
    $path = Join-Path $Directory 'device-id'
    try { Assert-DeviceId $path; return }
    catch [IO.FileNotFoundException] { }

    $temporary = Join-Path $Directory ([Guid]::NewGuid().ToString('N') + '.tmp')
    $file = [IO.File]::Open($temporary, 'CreateNew', 'Write', 'None')
    try {
        try {
            # Guid.NewGuid on Windows uses CoCreateGuid (122 random bits).
            $bytes = [Text.Encoding]::ASCII.GetBytes([Guid]::NewGuid().ToString('D'))
            $file.Write($bytes, 0, $bytes.Length)
            $file.Flush($true)
        } finally { $file.Dispose() }
        try { [IO.File]::Move($temporary, $path) }
        catch [IO.IOException] {
            if (($_.Exception.GetBaseException().HResult -band 0xffff) -notin @(80, 183)) { throw }
        }
        Assert-DeviceId $path
    } finally { [IO.File]::Delete($temporary) }
}

if ($MyInvocation.InvocationName -ne '.') {
    $directory = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'simple-vpn'
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)')
    $dir = [IO.Directory]::CreateDirectory($directory, $acl)
    # An existing product directory must already be controlled by the installer.
    $actual = $dir.GetAccessControl()
    $sections = [Security.AccessControl.AccessControlSections]'Owner,Access'
    if (($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $actual.GetSecurityDescriptorSddlForm($sections) -ne $acl.GetSecurityDescriptorSddlForm($sections)) {
        throw 'heartbeat_device_directory_permissions'
    }
    Publish-DeviceId $directory
    Write-Output 'sdk_device_identity_ready=1'
}
