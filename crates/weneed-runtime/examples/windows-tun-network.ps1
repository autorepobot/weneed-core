# SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
# SPDX-License-Identifier: BSD-3-Clause

# weneed-tun-network-transaction-v2
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidateSet('apply-address','remove-address','add-route','remove-route','apply-routes','remove-routes','apply-dns','restore-dns','restore-operation','query')][string]$Action,
    [Parameter(Mandatory=$true)][string]$ReceiptPath,
    [Parameter(Mandatory=$true)][uint32]$InterfaceIndex,
    [Parameter(Mandatory=$true)][Guid]$InterfaceGuid,
    [Parameter(Mandatory=$true)][string]$InterfaceName,
    [string]$Address='',
    [ValidateRange(0,128)][int]$PrefixLength=32,
    [string]$AddressesJson='[]',
    [string]$DestinationPrefix='',
    [ValidateRange(0,65535)][int]$RouteMetric=1,
    [string]$NextHop='0.0.0.0',
    [string]$RoutesJson='[]',
    [string]$DnsServersJson='[]',
    [string]$ExpectedDnsServersJson='[]',
    [string]$OriginalDnsServersJson='[]',
    [ValidateRange(576,65535)][int]$Mtu=1500,
    [string]$BeforePath='',
    [string]$UndoContextPath='',
    [string]$LockPath='',
    [string]$FaultAfter='',
    [switch]$AllowMissingAdapter
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$utf8=[Text.UTF8Encoding]::new($false)
function Unwrap-JsonArray([string]$JsonText) {
    $parsed = ConvertFrom-Json -InputObject $JsonText
    if ($null -eq $parsed) { return ,([object[]]@()) }
    if ($parsed -is [Array]) { return ,([object[]]$parsed) }
    return ,([object[]]@($parsed))
}
$routesRequested=[string[]](Unwrap-JsonArray $RoutesJson)
$dnsRequested=[string[]](Unwrap-JsonArray $DnsServersJson)
$addressesRequested=Unwrap-JsonArray $AddressesJson
if(-not $BeforePath){$BeforePath=$ReceiptPath+'.before.json'}
if(-not $LockPath){$LockPath=Join-Path (Split-Path -Parent $ReceiptPath) 'network.guard'}
$scope=[ordered]@{interface_index=$InterfaceIndex;interface_guid=$InterfaceGuid.ToString();interface_name=$InterfaceName}
$receipt=[ordered]@{
    schema='weneed-tun-network-transaction-v2'
    action=$Action
    scope=$scope
    started_at=[DateTimeOffset]::Now.ToString('o')
    success=$false
    later_modification_preserved=$false
    error=$null
}
$guard=$null
$adapter=$null
function Field($Object,[string]$Name,$Default=$null) {
    if($null -eq $Object){return $Default}
    if($Object -is [Collections.IDictionary]){
        if($Object.Contains($Name)){return $Object[$Name]}
        return $Default
    }
    $property=$Object.PSObject.Properties[$Name]
    if($null -eq $property){return $Default}
    return $property.Value
}
function Same($Left,$Right) {
    (ConvertTo-Json -InputObject $Left -Depth 16 -Compress) -ceq (ConvertTo-Json -InputObject $Right -Depth 16 -Compress)
}
function Read-Json([string]$Path) {
    Get-Content -LiteralPath $Path -Raw -Encoding UTF8|ConvertFrom-Json
}
function Write-NewJson([string]$Path,$Value) {
    if(Test-Path -LiteralPath $Path){throw "Immutable transaction record already exists $Path"}
    $temporary=$Path+'.tmp-'+[Guid]::NewGuid().ToString('N')
    $bytes=$utf8.GetBytes((ConvertTo-Json -InputObject $Value -Depth 20))
    $stream=[IO.FileStream]::new($temporary,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
    try{$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
    if(-not [WeneedTxnFileNative]::MoveFileEx($temporary,$Path,8)){
        throw [ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error())
    }
}
function Fault([string]$Point) {
    if($FaultAfter -eq $Point){[Environment]::Exit(120)}
}
function Norm-Ip([string]$Ip) {
    ([IPAddress]$Ip).IPAddressToString
}
function Ip-Family([string]$Ip) {
    if(([IPAddress]$Ip).AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6){'IPv6'}else{'IPv4'}
}
function Addresses([string]$Family='All') {
    if($Family -eq 'All'){
        @(Get-NetIPAddress -PolicyStore ActiveStore -ErrorAction Stop|Where-Object InterfaceIndex -EQ $InterfaceIndex)
    }else{
        @(Get-NetIPAddress -AddressFamily $Family -PolicyStore ActiveStore -ErrorAction Stop|Where-Object InterfaceIndex -EQ $InterfaceIndex)
    }
}
function Routes([string]$Family='All') {
    if($Family -eq 'All'){
        @(Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop|Where-Object InterfaceIndex -EQ $InterfaceIndex)
    }else{
        @(Get-NetRoute -AddressFamily $Family -PolicyStore ActiveStore -ErrorAction Stop|Where-Object InterfaceIndex -EQ $InterfaceIndex)
    }
}
function Dns-Rows([string]$Family='All') {
    if($Family -eq 'All'){
        @(Get-DnsClientServerAddress -ErrorAction Stop|Where-Object InterfaceIndex -EQ $InterfaceIndex)
    }else{
        @(Get-DnsClientServerAddress -AddressFamily $Family -ErrorAction Stop|Where-Object InterfaceIndex -EQ $InterfaceIndex)
    }
}
function Dns-Servers {
    $rows=@(Dns-Rows 'All')
    if(@($rows|Where-Object {[int]$_.AddressFamily -eq 2}).Count -gt 1){throw 'IPv4 DNS interface identity is ambiguous'}
    if(@($rows|Where-Object {[int]$_.AddressFamily -eq 23}).Count -gt 1){throw 'IPv6 DNS interface identity is ambiguous'}
    $list=[Collections.Generic.List[string]]::new()
    foreach($row in ($rows|Sort-Object AddressFamily)){
        foreach($srv in @($row.ServerAddresses)){
            if(-not [string]::IsNullOrWhiteSpace([string]$srv)){
                $norm=Norm-Ip ([string]$srv)
                if(-not $list.Contains($norm)){$list.Add($norm)}
            }
        }
    }
    return ,([string[]]@($list))
}
function Read-Mtu([string]$Family='IPv4') {
    $rows=@(Get-NetIPInterface -AddressFamily $Family -ErrorAction Stop|Where-Object InterfaceIndex -EQ $InterfaceIndex)
    if($rows.Count -gt 1){throw ($Family+' interface identity is ambiguous')}
    if($rows.Count -eq 0){return $null}
    [int]$rows[0].NlMtu
}
function Enum-Number($Value) {
    try{return [int]$Value}catch{
        switch([string]$Value){
            'No' {return 0}
            'Manual' {return 1}
            'Local' {return 2}
            'NetMgmt' {return 3}
            default {return [string]$Value}
        }
    }
}
function Address-Value($Row) {
    [ordered]@{
        IPAddress=[string]$Row.IPAddress
        PrefixLength=[int]$Row.PrefixLength
        SkipAsSource=[bool]$Row.SkipAsSource
        PrefixOrigin=(Enum-Number (Field $Row 'PrefixOrigin'))
        SuffixOrigin=(Enum-Number (Field $Row 'SuffixOrigin'))
    }
}
function Route-Value($Row) {
    [ordered]@{
        DestinationPrefix=[string]$Row.DestinationPrefix
        NextHop=[string]$Row.NextHop
        RouteMetric=[int]$Row.RouteMetric
        Protocol=(Enum-Number (Field $Row 'Protocol'))
        Publish=(Enum-Number (Field $Row 'Publish'))
    }
}
function Assert-Alias($Rows) {
    if($null -eq $adapter){
        foreach($row in $Rows){
            if([string](Field $row 'InterfaceAlias') -cne $InterfaceName){
                throw 'A surviving record has another interface alias'
            }
        }
    }
}
function Query-State {
    $addresses=@(Addresses 'All')
    $routes=@(Routes 'All')
    $dns=@(Dns-Rows 'All')
    Assert-Alias @($addresses+$routes+$dns)
    [ordered]@{
        adapter_present=($null -ne $adapter)
        addresses=@($addresses|ForEach-Object {Address-Value $_}|Sort-Object IPAddress,PrefixLength)
        routes=@($routes|ForEach-Object {Route-Value $_}|Sort-Object DestinationPrefix,NextHop,RouteMetric)
        dns_servers=(Dns-Servers)
        mtu=(Read-Mtu 'IPv4')
        mtu_ipv6=(Read-Mtu 'IPv6')
    }
}
function Assert-Scope($Value) {
    if([Guid](Field $Value 'interface_guid') -ne $InterfaceGuid -or
       [uint32](Field $Value 'interface_index') -ne $InterfaceIndex -or
       [string](Field $Value 'interface_name') -cne $InterfaceName){
        throw 'Transaction scope differs from the owned creation identity'
    }
}
function Item-Path([string]$Base,[int]$Index,[string]$State) {
    $Base+('.item-{0:d3}-{1}.json' -f $Index,$State)
}
function Prepare-Plan {
    $items=[Collections.Generic.List[object]]::new()
    switch($Action){
        'apply-address' {
            $specs=[Collections.Generic.List[object]]::new()
            if($addressesRequested.Count -gt 0){
                foreach($spec in $addressesRequested){
                    $addrVal=[string](Field $spec 'address')
                    if([string]::IsNullOrWhiteSpace($addrVal)){throw 'Address entry missing address'}
                    $plenVal=[int](Field $spec 'prefix_length')
                    $specs.Add(@{address=(Norm-Ip $addrVal);prefix_length=$plenVal;family=(Ip-Family $addrVal)})
                }
            }else{
                if([string]::IsNullOrWhiteSpace($Address)){throw 'Address is required'}
                $specs.Add(@{address=(Norm-Ip $Address);prefix_length=$PrefixLength;family=(Ip-Family $Address)})
            }
            $families=@($specs|ForEach-Object {$_.family}|Select-Object -Unique)
            foreach($fam in $families){
                $famOld=@(Addresses $fam|Where-Object {$_.IPAddress -in @($specs|Where-Object family -EQ $fam|ForEach-Object address)})
                $curMtu=Read-Mtu $fam
                if($null -ne $curMtu){
                    $items.Add([ordered]@{kind='mtu';address_family=$fam;original=$curMtu;expected=$Mtu;eligible=($famOld.Count -eq 0)})
                }
            }
            foreach($spec in $specs){
                $old=@(Addresses $spec.family|Where-Object IPAddress -EQ $spec.address)
                $items.Add([ordered]@{
                    kind='address'
                    original=@($old|ForEach-Object {Address-Value $_})
                    expected=[ordered]@{IPAddress=$spec.address;PrefixLength=$spec.prefix_length;SkipAsSource=$false;PrefixOrigin=1;SuffixOrigin=1}
                    eligible=($old.Count -eq 0)
                })
            }
        }
        {$_ -in @('add-route','apply-routes')} {
            $prefixes=$routesRequested
            if($Action -eq 'add-route'){$prefixes=[string[]]@($DestinationPrefix)}
            $all=@(Routes 'All')
            foreach($prefix in $prefixes){
                if([string]::IsNullOrWhiteSpace($prefix)){throw 'Route prefix is required'}
                $parts=$prefix.Split('/')
                if($parts.Count -ne 2){throw ("Invalid route prefix: "+$prefix)}
                $normPrefix=(Norm-Ip $parts[0])+'/'+$parts[1]
                $fam=Ip-Family $parts[0]
                $routeNextHop=if($fam -eq 'IPv6' -and $NextHop -eq '0.0.0.0'){'::'}else{$NextHop}
                $old=@($all|Where-Object DestinationPrefix -EQ $normPrefix)
                $items.Add([ordered]@{
                    kind='route'
                    original=@($old|ForEach-Object {Route-Value $_})
                    expected=[ordered]@{DestinationPrefix=$normPrefix;NextHop=$routeNextHop;RouteMetric=$RouteMetric;Protocol=3;Publish=0}
                    eligible=($old.Count -eq 0)
                })
            }
        }
        'apply-dns' {
            $original=Dns-Servers
            $normReq=[string[]]@($dnsRequested|ForEach-Object {Norm-Ip $_})
            $receipt.original_dns_servers=$original
            $receipt.requested_dns_servers=$normReq
            $items.Add([ordered]@{kind='dns';original=$original;expected=$normReq;eligible=$true})
        }
        default {throw 'Unsupported apply action'}
    }
    $eligible=@($items|Where-Object {-not $_.eligible}).Count -eq 0
    $plan=[ordered]@{schema='weneed-tun-before-v2';scope=$scope;action=$Action;eligible=$eligible;items=@($items)}
    Write-NewJson $BeforePath $plan
    $receipt.before_path=$BeforePath
    Fault 'prepared'
    if(-not $eligible){throw 'An apply target already exists; the operation owns no changes'}
    return $plan
}
function Apply-Item($Item) {
    switch($Item.kind){
        'mtu' {
            $fam=[string](Field $Item 'address_family' 'IPv4')
            Set-NetIPInterface -InterfaceIndex $InterfaceIndex -AddressFamily $fam -NlMtuBytes $Item.expected -ErrorAction Stop
            return (Read-Mtu $fam)
        }
        'address' {
            $row=New-NetIPAddress -InterfaceIndex $InterfaceIndex -IPAddress $Item.expected.IPAddress -PrefixLength $Item.expected.PrefixLength -SkipAsSource:$false -PolicyStore ActiveStore -ErrorAction Stop
            return (Address-Value $row)
        }
        'route' {
            $row=New-NetRoute -InterfaceIndex $InterfaceIndex -DestinationPrefix $Item.expected.DestinationPrefix -NextHop $Item.expected.NextHop -RouteMetric $Item.expected.RouteMetric -PolicyStore ActiveStore -ErrorAction Stop
            return (Route-Value $row)
        }
        'dns' {
            if(@($Item.expected).Count -eq 0){
                Set-DnsClientServerAddress -InterfaceIndex $InterfaceIndex -ResetServerAddresses -ErrorAction Stop
            }else{
                Set-DnsClientServerAddress -InterfaceIndex $InterfaceIndex -ServerAddresses ([string[]]@($Item.expected)) -ErrorAction Stop
            }
            return (Dns-Servers)
        }
    }
    throw 'Unknown transaction item'
}
function Apply-Plan($Plan) {
    $completed=[Collections.Generic.List[object]]::new()
    for($index=0;$index -lt $Plan.items.Count;$index++){
        $item=$Plan.items[$index]
        $receipt.current_item=$index
        Write-NewJson (Item-Path $BeforePath $index 'started') @{scope=$scope;item_index=$index;kind=$item.kind}
        $actual=Apply-Item $item
        Fault ('mutate-'+$item.kind)
        Fault ('mutate-'+$item.kind+'-'+$index)
        Write-NewJson (Item-Path $BeforePath $index 'applied') @{scope=$scope;item_index=$index;kind=$item.kind;actual=$actual}
        $completed.Add(@{index=$index;kind=$item.kind;actual=$actual})
        $receipt.applied_items=@($completed)
        if($item.kind -eq 'address'){
            $fam=Ip-Family $item.expected.IPAddress
            $deadline=[DateTime]::UtcNow.AddSeconds(10)
            while(@(Addresses $fam|Where-Object {$_.IPAddress -eq $item.expected.IPAddress -and [string]$_.AddressState -eq 'Preferred'}).Count -ne 1){
                if([DateTime]::UtcNow -ge $deadline){throw 'Owned address did not become Preferred'}
                Start-Sleep -Milliseconds 50
            }
        }
        if($item.kind -eq 'dns' -and -not(Same ([string[]]@($actual)) ([string[]]@($item.expected)))){throw 'Applied DNS list differs from request'}
    }
    $receipt.applied=$true
}
function Restore-Item($Item,$Expected) {
    switch($Item.kind){
        'mtu' {
            $fam=[string](Field $Item 'address_family' 'IPv4')
            $current=Read-Mtu $fam
            if($null -eq $current -or $current -eq $Item.original){return}
            if($current -ne $Expected){throw 'MTU changed after this operation'}
            Set-NetIPInterface -InterfaceIndex $InterfaceIndex -AddressFamily $fam -NlMtuBytes ([int]$Item.original) -ErrorAction Stop
        }
        'address' {
            $fam=Ip-Family $Expected.IPAddress
            $rows=@(Addresses $fam|Where-Object IPAddress -EQ $Expected.IPAddress)
            Assert-Alias $rows
            if($rows.Count -eq 0){return}
            if($rows.Count -ne 1 -or -not(Same (Address-Value $rows[0]) $Expected)){throw 'Address properties changed after this operation'}
            $rows[0]|Remove-NetIPAddress -Confirm:$false -ErrorAction Stop
        }
        'route' {
            $fam=Ip-Family ($Expected.DestinationPrefix.Split('/')[0])
            $rows=@(Routes $fam|Where-Object DestinationPrefix -EQ $Expected.DestinationPrefix)
            Assert-Alias $rows
            if($rows.Count -eq 0){return}
            if($rows.Count -ne 1 -or -not(Same (Route-Value $rows[0]) $Expected)){throw 'Route properties changed after this operation'}
            $rows[0]|Remove-NetRoute -Confirm:$false -ErrorAction Stop
        }
        'dns' {
            $rows=@(Dns-Rows 'All')
            Assert-Alias $rows
            if($rows.Count -eq 0){return}
            $current=Dns-Servers
            if(Same @($current) @($Item.original)){return}
            if(-not(Same @($current) @($Expected))){throw 'DNS servers changed after this operation'}
            Set-DnsClientServerAddress -InterfaceIndex $InterfaceIndex -ResetServerAddresses -ErrorAction Stop
            if(@($Item.original).Count -gt 0){
                Set-DnsClientServerAddress -InterfaceIndex $InterfaceIndex -ServerAddresses ([string[]]@($Item.original)) -ErrorAction Stop
            }
        }
        default {throw 'Unknown restore item'}
    }
    Fault ('restore-'+$Item.kind)
}
function Legacy-Plan($Context,$Original) {
    $items=[Collections.Generic.List[object]]::new()
    $parameters=$Context.parameters
    switch($Context.action){
        'apply-address' {
            if((Field $Original 'success' $false) -and (Field $Original 'applied' $false)){
                $addressValue=Field $Original 'address'
                if($null -eq $addressValue){throw 'Legacy address ownership receipt is incomplete'}
                $items.Add(@{kind='address';original=@();eligible=$true;expected=[ordered]@{IPAddress=[string]$addressValue.ip;PrefixLength=[int]$addressValue.prefix_length;SkipAsSource=[bool]$addressValue.skip_as_source;PrefixOrigin=1;SuffixOrigin=1}})
            }
        }
        {$_ -in @('apply-routes','add-route')} {
            $prefixes=@(Field $Original 'applied_routes' @())
            if($Context.action -eq 'add-route' -and (Field $Original 'success' $false)){$prefixes=@($parameters.destination_prefix)}
            foreach($prefix in $prefixes){$items.Add(@{kind='route';original=@();eligible=$true;expected=[ordered]@{DestinationPrefix=[string]$prefix;NextHop='0.0.0.0';RouteMetric=1;Protocol=3;Publish=0}})}
        }
        'apply-dns' {
            $originalProperty=$Original.PSObject.Properties['original_dns_servers']
            if($null -eq $originalProperty){throw 'Legacy original DNS receipt is absent'}
            $originalDns=@($originalProperty.Value)
            $items.Add(@{kind='dns';original=@($originalDns);eligible=$true;expected=@($parameters.servers)})
        }
        default {throw 'Unsupported legacy operation'}
    }
    @{items=@($items);eligible=$true;legacy=$true}
}
function Restore-Plan {
    if([string]::IsNullOrWhiteSpace($UndoContextPath)){throw 'Destructive recovery requires the operation ownership context'}
    $context=Read-Json $UndoContextPath
    Assert-Scope $context.scope
    $parent=[IO.Path]::GetFullPath((Split-Path -Parent $UndoContextPath))
    foreach($path in @($context.before_path,$context.receipt_path)){
        if([IO.Path]::GetFullPath((Split-Path -Parent $path)) -ine $parent){throw 'Recovery evidence escaped its journal directory'}
    }
    $original=$null
    if(Test-Path -LiteralPath $context.receipt_path){$original=Read-Json $context.receipt_path}
    $legacy=$false
    if(Test-Path -LiteralPath $context.before_path){
        $plan=Read-Json $context.before_path
        Assert-Scope $plan.scope
        if($plan.schema -ne 'weneed-tun-before-v2' -or $plan.action -ne $context.action){throw 'Before-image action differs'}
    }else{
        if((Field $context 'operation_schema') -eq 'weneed-tun-operation-v2'){
            $receipt.skipped_before_image_absent=$true
            return
        }
        if($null -eq $original){throw 'Legacy operation has no ownership evidence'}
        $plan=Legacy-Plan $context $original
        $legacy=$true
    }
    $receipt.legacy_evidence=$legacy
    if(-not $plan.eligible){$receipt.skipped_preexisting=$true;return}
    $failures=[Collections.Generic.List[string]]::new()
    $results=[Collections.Generic.List[object]]::new()
    for($index=$plan.items.Count-1;$index -ge 0;$index--){
        $item=$plan.items[$index]
        try{
            $expected=$item.expected
            if(-not $legacy){
                $started=Item-Path $context.before_path $index 'started'
                $applied=Item-Path $context.before_path $index 'applied'
                if(-not(Test-Path -LiteralPath $started)){$results.Add(@{index=$index;outcome='not_started'});continue}
                Assert-Scope (Read-Json $started).scope
                if(Test-Path -LiteralPath $applied){
                    $completed=Read-Json $applied
                    Assert-Scope $completed.scope
                    $expected=$completed.actual
                }elseif($null -ne $original -and -not(Field $original 'success' $false) -and $item.kind -in @('address','route')){
                    $remaining=@()
                    if($item.kind -eq 'address'){$remaining=@(Addresses 'All'|Where-Object IPAddress -EQ $expected.IPAddress)}
                    if($item.kind -eq 'route'){$remaining=@(Routes 'All'|Where-Object DestinationPrefix -EQ $expected.DestinationPrefix)}
                    if($remaining.Count -eq 0){$results.Add(@{index=$index;outcome='failed_creation_absent'});continue}
                    throw 'The helper reported failure before confirming creation of this item'
                }
            }
            Restore-Item $item $expected
            $results.Add(@{index=$index;kind=$item.kind;outcome='restored_or_absent'})
        }catch{
            $failures.Add(('item '+$index+' '+$item.kind+': '+$_.Exception.Message))
        }
    }
    $receipt.restore_items=@($results)
    $receipt.pending=@($failures)
    if($failures.Count -ne 0){$receipt.later_modification_preserved=$true;throw ($failures -join "`n")}
}
if(-not ('WeneedTxnFileNative' -as [type])){
    Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
public static class WeneedTxnFileNative {
    [DllImport("kernel32.dll", EntryPoint="MoveFileExW", CharSet=CharSet.Unicode, SetLastError=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool MoveFileEx(string source, string destination, uint flags);
}
'@
}
try {
    $deadline=[DateTime]::UtcNow.AddSeconds(20)
    while($null -eq $guard){
        try{$guard=[IO.FileStream]::new($LockPath,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::Read)}catch [IO.IOException]{
            if([DateTime]::UtcNow -ge $deadline){throw 'Another network transaction still holds the operation guard'}
            Start-Sleep -Milliseconds 50
        }
    }
    $allAdapters=@(Get-NetAdapter -IncludeHidden -ErrorAction Stop)
    $matching=@($allAdapters|Where-Object {[Guid]$_.InterfaceGuid -eq $InterfaceGuid})
    if($matching.Count -eq 0 -and $AllowMissingAdapter){
        if(@($allAdapters|Where-Object ifIndex -EQ $InterfaceIndex).Count -ne 0){throw 'The old interface index now belongs to another adapter'}
    }elseif($matching.Count -eq 1 -and [uint32]$matching[0].ifIndex -eq $InterfaceIndex -and [string]$matching[0].Name -ceq $InterfaceName){
        $adapter=$matching[0]
    }else{throw 'Owned adapter identity differs'}
    if($Action -like 'apply-*' -or $Action -eq 'add-route'){
        if($null -eq $adapter){throw 'Apply requires the exact live adapter'}
        $plan=Prepare-Plan
        Apply-Plan $plan
    }elseif($Action -ne 'query'){
        Restore-Plan
    }
    $receipt.state=Query-State
    $receipt.success=$true
}catch{
    $receipt.error=$_.Exception.ToString()
    try{$receipt.state=Query-State}catch{$receipt.query_error=$_.Exception.Message}
}finally{
    try{
        $receipt.finished_at=[DateTimeOffset]::Now.ToString('o')
        Write-NewJson $ReceiptPath $receipt
    }finally{if($null -ne $guard){$guard.Dispose()}}
}
if(-not $receipt.success){exit 1}
