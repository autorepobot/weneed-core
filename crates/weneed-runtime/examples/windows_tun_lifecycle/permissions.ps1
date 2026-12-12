# SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
# SPDX-License-Identifier: BSD-3-Clause

$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$path=$env:WENEED_TUN_CONTROL_DIRECTORY
if([string]::IsNullOrWhiteSpace($path) -or -not [IO.Path]::IsPathRooted($path)){throw 'Absolute control directory is required'}
$current=[Security.Principal.WindowsIdentity]::GetCurrent().User
$system=[Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$allowed=@($current.Value,$system.Value)
if(-not [IO.Directory]::Exists($path)){
    if($env:WENEED_TUN_CONTROL_INITIALIZE -ne '1'){throw 'Control directory is absent'}
    $security=[Security.AccessControl.DirectorySecurity]::new()
    $security.SetAccessRuleProtection($true,$false)
    foreach($sid in @($current,$system)){
        $rule=[Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
        $security.AddAccessRule($rule)
    }
    [IO.Directory]::CreateDirectory($path,$security)|Out-Null
}
$pending=[Collections.Generic.Stack[string]]::new()
$pending.Push($path)
$checked=0
while($pending.Count -ne 0){
    $entry=$pending.Pop()
    $attributes=[IO.File]::GetAttributes($entry)
    if(($attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Control storage contains a reparse point'}
    $directory=($attributes -band [IO.FileAttributes]::Directory) -ne 0
    if($directory){$security=[IO.Directory]::GetAccessControl($entry)}else{$security=[IO.File]::GetAccessControl($entry)}
    $rules=@($security.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    $ownerAllowed=$false
    foreach($rule in $rules){
        if($rule.AccessControlType -eq 'Allow'){
            if($rule.IdentityReference.Value -notin $allowed){throw 'Control storage has an additional allowed identity'}
            if($rule.IdentityReference.Value -eq $current.Value){$ownerAllowed=$true}
        }
    }
    if(-not $ownerAllowed){throw 'Control storage has no explicit or inherited caller access rule'}
    if($entry -eq $path -and -not $security.AreAccessRulesProtected){throw 'Control directory must have a protected access ACL'}
    $checked++
    if($directory){foreach($child in [IO.Directory]::EnumerateFileSystemEntries($entry)){$pending.Push($child)}}
}
[ordered]@{success=$true;caller_sid=$current.Value;allowed_sids=$allowed;checked_entries=$checked;root_access_acl_protected=$true}|ConvertTo-Json -Compress
