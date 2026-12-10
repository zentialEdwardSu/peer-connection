# Windows PowerShell 5.1 exposes the .NET Framework overloads that pass
# the security descriptor atomically with directory and file creation.
$ErrorActionPreference = 'Stop'
$path = $env:PEER_IPC_ACL_PATH
$sidType = [System.Security.Principal.SecurityIdentifier]
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$rights = [System.Security.AccessControl.FileSystemRights]::FullControl
$allow = [System.Security.AccessControl.AccessControlType]::Allow
$children = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
$none = [System.Security.AccessControl.PropagationFlags]::None

function Assert-Private($acl, $directory) {
    if (($acl.GetOwner($sidType) -ne $sid) -or ($directory -and !$acl.AreAccessRulesProtected)) {
        throw 'Unexpected IPC owner or inheritance'
    }
    $descriptor = [System.Security.AccessControl.RawSecurityDescriptor]::new(
        $acl.GetSecurityDescriptorBinaryForm(), 0)
    $dacl = $descriptor.DiscretionaryAcl
    if (($null -eq $dacl) -or ($dacl.Count -ne 1) -or
        ($dacl[0].AceType -ne [System.Security.AccessControl.AceType]::AccessAllowed)) {
        throw 'Unexpected IPC discretionary ACL'
    }
    $rules = @($acl.GetAccessRules($true, $true, $sidType))
    if (($rules.Count -ne 1) -or ($rules[0].IdentityReference -ne $sid) -or
        ($rules[0].AccessControlType -ne $allow) -or ($rules[0].FileSystemRights -ne $rights) -or
        ($directory -and (($rules[0].InheritanceFlags -ne $children) -or
                         ($rules[0].PropagationFlags -ne $none)))) {
        throw 'Unexpected IPC access rules'
    }
}

switch ($env:PEER_IPC_ACL_ACTION) {
    'ensure-directory' {
        if (![System.IO.Directory]::Exists($path)) {
            $acl = [System.Security.AccessControl.DirectorySecurity]::new()
            $acl.SetAccessRuleProtection($true, $false)
            $acl.SetOwner($sid)
            $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
                $sid, $rights, $children, $none, $allow))
            [System.IO.DirectoryInfo]::new($path).Create($acl)
        }
        Assert-Private ([System.IO.Directory]::GetAccessControl($path)) $true
    }
    'verify-directory' {
        Assert-Private ([System.IO.Directory]::GetAccessControl($path)) $true
    }
    'verify-file' {
        Assert-Private ([System.IO.File]::GetAccessControl($path)) $false
    }
    'write-new' {
        $acl = [System.Security.AccessControl.FileSecurity]::new()
        $acl.SetAccessRuleProtection($true, $false)
        $acl.SetOwner($sid)
        $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($sid, $rights, $allow))
        try {
            $file = [System.IO.FileStream]::new(
                $path,
                [System.IO.FileMode]::CreateNew,
                [System.Security.AccessControl.FileSystemRights]::Write,
                [System.IO.FileShare]::Read, 4096, [System.IO.FileOptions]::None, $acl)
        } catch {
            if ([System.IO.File]::Exists($path) -or [System.IO.Directory]::Exists($path)) { exit 3 }
            throw
        }
        try {
            [Console]::OpenStandardInput().CopyTo($file)
            $file.Flush($true)
        } finally {
            $file.Dispose()
        }
    }
    default { throw 'Unknown IPC ACL operation' }
}


