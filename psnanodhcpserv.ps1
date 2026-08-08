#!/usr/bin/env pwsh
<#
        MIT License

        Copyright (c) 2018 ytmknd

        Permission is hereby granted, free of charge, to any person obtaining a copy
        of this software and associated documentation files (the "Software"), to deal
        in the Software without restriction, including without limitation the rights
        to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
        copies of the Software, and to permit persons to whom the Software is
        furnished to do so, subject to the following conditions:

        The above copyright notice and this permission notice shall be included in all
        copies or substantial portions of the Software.

        THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
        IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
        FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
        AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
        LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
        OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
        SOFTWARE.

Usage:
    sudo pwsh ./psnanodhcpserv.ps1 -clientIPAddresses 192.168.1.1-192.168.1.5 `
        -subnetMask 255.255.255.0 -defaultGatewayAddress 192.168.1.254 -dnsServerAddress 8.8.8.8

This file is organised in two sections:
  1. Function definitions (pure, side-effect free logic + thin socket I/O wrappers)
  2. Entry point, guarded so that dot-sourcing the file (e.g. from Pester tests)
     only loads the functions without starting the server.
#>

[CmdletBinding()]
Param(
    # Single address "a.b.c.d" or inclusive range "a.b.c.d-a.b.c.e".
    [Parameter(Position = 1)]
    [string]$clientIPAddresses,

    [Parameter(Position = 2)]
    [string]$subnetMask,

    [Parameter(Position = 3)]
    [string]$defaultGatewayAddress,

    [Parameter(Position = 4)]
    [string]$dnsServerAddress,

    # Optional DHCP options.
    [string]$domainName = 'localdomain',
    [string]$serverIdentifier,
    [string]$netbiosNameServer,
    [int]$leaseTimeSeconds = 86400,

    # How long a DHCPOFFER reserves an address while waiting for the REQUEST.
    [int]$offerTimeoutSeconds = 60,

    # Persist leases to this JSON file and restore them on startup.
    [string]$leaseFile,

    # Static reservations, each "mac-or-clientid=a.b.c.d" (MAC may use : or -).
    [string[]]$staticLeases,

    # Addresses inside the range that must never be handed out:
    # "a.b.c.d" or "a.b.c.d-a.b.c.e".
    [string[]]$excludeAddresses,

    # Ping an address before offering it and quarantine ones that answer.
    [switch]$conflictDetection,

    # Extra options not covered by a named parameter, each "code=type:value"
    # (e.g. "42=ip-list:10.0.0.5", "121=classless-routes:10.0.1.0/24=10.0.0.1").
    # Supported types: ip, ip-list, uint16, uint32, int32, byte, string, hex,
    # domain-list, classless-routes.
    [string[]]$customOptions,

    # PXE/network boot: next-server address (siaddr) and boot file name
    # (BOOTP 'file' field + option 67); TFTP server name is sent as option 66.
    [string]$nextServer,
    [string]$bootFile,
    [string]$tftpServerName,

    # Path to a JSON file describing one or more scopes; when given, all of
    # the positional/scope parameters above are ignored in favor of the file.
    [string]$configFile,

    # Append a plain-text log (INFO/WARN/ERROR) alongside the console output.
    [string]$logFile,

    # Periodically write a JSON snapshot of leases/offers/stats to this path.
    [string]$statusFile,

    # Listen only and never reply (useful for inspecting DHCP traffic).
    [switch]$noreplymode
)

# ----------------------------------------------------------------------------
# Constants
# ----------------------------------------------------------------------------

# DHCP message types (option 53).
$script:DhcpMessageTypes = @{
    1 = 'DHCPDISCOVER'
    2 = 'DHCPOFFER'
    3 = 'DHCPREQUEST'
    4 = 'DHCPDECLINE'
    5 = 'DHCPACK'
    6 = 'DHCPNAK'
    7 = 'DHCPRELEASE'
    8 = 'DHCPINFORM'
}

# BOOTP magic cookie that precedes the DHCP option block (RFC 2131).
$script:MagicCookie = [byte[]]@(0x63, 0x82, 0x53, 0x63)

# A DHCP packet sized to the default minimum maximum DHCP message size.
$script:PacketSize = 576

# Set by the Ctrl+C handler registered in Start-DhcpServer; polled by the
# receive loop so the blocking UDP read can still be interrupted promptly.
$script:ShutdownRequested = $false

# ----------------------------------------------------------------------------
# IPv4 helpers (pure)
# ----------------------------------------------------------------------------

function ConvertTo-IPv4Octets {
    <# Parse a dotted-decimal IPv4 string into an int[4]; throw on invalid input. #>
    [OutputType([int[]])]
    param([Parameter(Mandatory)][string]$Value)

    $parts = $Value.Split('.')
    if ($parts.Count -ne 4) { throw "Invalid IPv4 address: '$Value'" }

    $octets = foreach ($part in $parts) {
        if ($part -notmatch '^[0-9]+$') { throw "Invalid IPv4 address: '$Value'" }
        $n = [int]$part
        if ($n -lt 0 -or $n -gt 255) { throw "Invalid IPv4 address: '$Value'" }
        $n
    }
    return , [int[]]$octets
}

function Test-IPv4String {
    <# Return $true when the string is a valid dotted-decimal IPv4 address. #>
    [OutputType([bool])]
    param([string]$Value)
    try { [void](ConvertTo-IPv4Octets $Value); return $true } catch { return $false }
}

function ConvertTo-UInt32IP {
    <# Convert a dotted-decimal IPv4 string into its 32-bit numeric form. #>
    [OutputType([uint32])]
    param([Parameter(Mandatory)][string]$Value)
    $o = ConvertTo-IPv4Octets $Value
    return [uint32]((([uint32]$o[0]) -shl 24) -bor (([uint32]$o[1]) -shl 16) -bor (([uint32]$o[2]) -shl 8) -bor ([uint32]$o[3]))
}

function ConvertFrom-UInt32IP {
    <# Convert a 32-bit numeric IPv4 value back into dotted-decimal form. #>
    [OutputType([string])]
    param([Parameter(Mandatory)][uint32]$Value)
    return ('{0}.{1}.{2}.{3}' -f (($Value -shr 24) -band 0xFF), (($Value -shr 16) -band 0xFF), (($Value -shr 8) -band 0xFF), ($Value -band 0xFF))
}

function ConvertFrom-HexString {
    <# Convert an even-length hex string (e.g. a MAC "112233445566") into bytes. #>
    [OutputType([byte[]])]
    param([Parameter(Mandatory)][string]$Hex)
    if ($Hex.Length % 2 -ne 0) { throw "Hex string must have an even length: '$Hex'" }
    $bytes = [byte[]]::new($Hex.Length / 2)
    for ($i = 0; $i -lt $bytes.Length; $i++) {
        $bytes[$i] = [Convert]::ToByte($Hex.Substring($i * 2, 2), 16)
    }
    return , $bytes
}

function ConvertTo-IPv4ListBytes {
    <#
        Encode one or more IPv4 addresses as concatenated 4-byte groups. Accepts
        either an array of address strings or a single comma-separated string
        (whitespace around entries is trimmed). Used both for single-address
        DHCP options and for options that legitimately carry a list (e.g. DNS
        servers, routers, NTP servers).
    #>
    [OutputType([byte[]])]
    param([Parameter(Mandatory)]$Value)

    $entries = if ($Value -is [array]) { $Value } else { ([string]$Value) -split ',' }
    $bytes = [System.Collections.Generic.List[byte]]::new()
    foreach ($entry in $entries) {
        $ip = ([string]$entry).Trim()
        if ([string]::IsNullOrEmpty($ip)) { continue }
        $bytes.AddRange([byte[]](ConvertTo-IPv4Octets $ip))
    }
    if ($bytes.Count -eq 0) { throw "At least one IPv4 address is required." }
    return , $bytes.ToArray()
}

function ConvertTo-UInt32Bytes {
    <# Encode an unsigned 32-bit integer as 4 big-endian bytes. #>
    [OutputType([byte[]])]
    param([Parameter(Mandatory)]$Value)
    $v = [uint32]$Value
    return , [byte[]]@(
        [byte](($v -shr 24) -band 0xFF), [byte](($v -shr 16) -band 0xFF),
        [byte](($v -shr 8) -band 0xFF), [byte]($v -band 0xFF)
    )
}

function ConvertTo-UInt16Bytes {
    <# Encode an unsigned 16-bit integer as 2 big-endian bytes. #>
    [OutputType([byte[]])]
    param([Parameter(Mandatory)]$Value)
    $v = [uint16]$Value
    return , [byte[]]@([byte](($v -shr 8) -band 0xFF), [byte]($v -band 0xFF))
}

function ConvertTo-Int32Bytes {
    <#
        Encode a signed 32-bit integer as 4 big-endian bytes. Kept separate
        from ConvertTo-UInt32Bytes: casting a negative value to [uint32] throws
        an OverflowException, but options like the time offset (2) are signed.
    #>
    [OutputType([byte[]])]
    param([Parameter(Mandatory)]$Value)
    $v = [int32]$Value
    return , [byte[]]@(
        [byte](($v -shr 24) -band 0xFF), [byte](($v -shr 16) -band 0xFF),
        [byte](($v -shr 8) -band 0xFF), [byte]($v -band 0xFF)
    )
}

function ConvertTo-DomainListBytes {
    <#
        Encode one or more domain names as uncompressed RFC 1035 labels for
        the domain search list option (119, RFC 3397). Accepts an array or a
        comma-separated string. Compression is intentionally not implemented;
        uncompressed labels are valid per RFC 3397, though a few very old
        clients (pre-Vista Windows) require compression to parse this option.
    #>
    [OutputType([byte[]])]
    param([Parameter(Mandatory)]$Value)

    $domains = if ($Value -is [array]) { $Value } else { ([string]$Value) -split ',' }
    $bytes = [System.Collections.Generic.List[byte]]::new()
    foreach ($domain in $domains) {
        $name = ([string]$domain).Trim()
        if ([string]::IsNullOrEmpty($name)) { continue }
        foreach ($label in $name.Split('.')) {
            $labelBytes = [System.Text.Encoding]::ASCII.GetBytes($label)
            if ($labelBytes.Length -eq 0 -or $labelBytes.Length -gt 63) {
                throw "Invalid DNS label in domain search entry: '$name'"
            }
            $bytes.Add([byte]$labelBytes.Length)
            $bytes.AddRange($labelBytes)
        }
        $bytes.Add([byte]0)
    }
    if ($bytes.Count -eq 0) { throw "At least one domain name is required." }
    return , $bytes.ToArray()
}

function ConvertTo-ClasslessRouteBytes {
    <#
        Encode one or more classless static routes for option 121 (RFC 3442).
        Each entry has the form "network/prefix=gateway"; entries are
        comma-separated when passed as a single string. Wire format per route:
        [prefix length byte][significant octets of the network][4-byte gateway].
        Host bits beyond the prefix are ignored rather than rejected.
    #>
    [OutputType([byte[]])]
    param([Parameter(Mandatory)]$Value)

    $entries = if ($Value -is [array]) { $Value } else { ([string]$Value) -split ',' }
    $bytes = [System.Collections.Generic.List[byte]]::new()
    foreach ($entry in $entries) {
        $spec = ([string]$entry).Trim()
        if ([string]::IsNullOrEmpty($spec)) { continue }
        if ($spec -notmatch '^(?<net>[^/]+)/(?<prefix>\d{1,2})=(?<gw>.+)$') {
            throw "Invalid classless static route (expected 'network/prefix=gateway'): '$spec'"
        }
        $prefix = [int]$Matches.prefix
        if ($prefix -lt 0 -or $prefix -gt 32) { throw "Invalid prefix length in route '$spec'" }
        $netOctets = ConvertTo-IPv4Octets $Matches.net.Trim()
        $gwOctets = ConvertTo-IPv4Octets $Matches.gw.Trim()
        $significantOctets = [int][math]::Ceiling($prefix / 8)
        $bytes.Add([byte]$prefix)
        for ($i = 0; $i -lt $significantOctets; $i++) { $bytes.Add([byte]$netOctets[$i]) }
        $bytes.AddRange([byte[]]$gwOctets)
    }
    if ($bytes.Count -eq 0) { throw "At least one classless static route is required." }
    return , $bytes.ToArray()
}

function Get-IPRange {
    <#
        Parse a client-address specification into start/end 32-bit bounds.
        Accepts a single address "a.b.c.d" or an inclusive range "a.b.c.d-a.b.c.e".
    #>
    [OutputType([psobject])]
    param([Parameter(Mandatory)][string]$Spec)

    if ($Spec.Contains('-')) {
        $parts = $Spec.Split('-')
        if ($parts.Count -ne 2) { throw "Invalid IP range: '$Spec'" }
        $start = ConvertTo-UInt32IP $parts[0].Trim()
        $end = ConvertTo-UInt32IP $parts[1].Trim()
        if ($start -gt $end) { throw "Invalid IP range (start is greater than end): '$Spec'" }
    }
    else {
        $start = ConvertTo-UInt32IP $Spec.Trim()
        $end = $start
    }
    return [PSCustomObject]@{ Start = $start; End = $end }
}

function ConvertTo-StaticLeaseTable {
    <#
        Parse static reservation specs ("mac-or-clientid=a.b.c.d") into a
        hashtable of lowercase hex key -> IP. MACs may use ':' or '-' separators.
    #>
    [OutputType([hashtable])]
    param([string[]]$Specs)

    $table = @{}
    foreach ($spec in @($Specs)) {
        if ([string]::IsNullOrWhiteSpace($spec)) { continue }
        $parts = $spec.Split('=')
        if ($parts.Count -ne 2) { throw "Invalid static lease (expected 'clientkey=ip'): '$spec'" }
        $key = $parts[0].Trim().ToLower().Replace(':', '').Replace('-', '')
        if ($key -notmatch '^[0-9a-f]+$' -or $key.Length % 2 -ne 0 -or $key.Length -eq 0) {
            throw "Invalid client key in static lease: '$spec'"
        }
        $ip = $parts[1].Trim()
        [void](ConvertTo-IPv4Octets $ip)
        if ($table.ContainsKey($key)) { throw "Duplicate static lease for client '$key'" }
        $table[$key] = $ip
    }
    return $table
}

# ----------------------------------------------------------------------------
# Server configuration & lease allocation
# ----------------------------------------------------------------------------

function New-DhcpServerConfig {
    <#
        Validate inputs and build the immutable-ish server configuration object.
        The Leases hashtable (MAC -> IP string) is the only mutable state and is
        updated as addresses are handed out.
    #>
    [OutputType([psobject])]
    param(
        [Parameter(Mandatory)][string]$ClientIPAddresses,
        [Parameter(Mandatory)][string]$SubnetMask,
        [Parameter(Mandatory)][string]$Router,
        [Parameter(Mandatory)][string]$DnsServer,
        [string]$DomainName = 'localdomain',
        [string]$ServerIdentifier,
        [string]$NetBIOSNameServer,
        [int]$LeaseTimeSeconds = 86400,
        [int]$OfferTimeoutSeconds = 60,
        [string]$LeaseFile,
        [string[]]$StaticLeases,
        [string[]]$ExcludeAddresses,
        [switch]$ConflictDetection,
        [string[]]$CustomOptions,
        [string]$NextServer,
        [string]$BootFile,
        [string]$TftpServerName
    )

    $range = Get-IPRange $ClientIPAddresses
    [void](ConvertTo-IPv4Octets $SubnetMask)

    # Router/DnsServer may each be a comma-separated list (options 3/6 support
    # multiple addresses); every entry is validated individually.
    foreach ($entry in ($Router -split ',')) {
        $trimmed = $entry.Trim()
        if ([string]::IsNullOrEmpty($trimmed)) { throw "Router list contains an empty entry: '$Router'" }
        [void](ConvertTo-IPv4Octets $trimmed)
    }
    foreach ($entry in ($DnsServer -split ',')) {
        $trimmed = $entry.Trim()
        if ([string]::IsNullOrEmpty($trimmed)) { throw "DNS server list contains an empty entry: '$DnsServer'" }
        [void](ConvertTo-IPv4Octets $trimmed)
    }

    if ([string]::IsNullOrEmpty($ServerIdentifier)) {
        # Without an explicit identifier, fall back to the first router address
        # (option 54 is a single IP even when Router carries a list), which in
        # small rescue setups is usually the machine running this server.
        $ServerIdentifier = ($Router -split ',')[0].Trim()
    }
    else {
        [void](ConvertTo-IPv4Octets $ServerIdentifier)
    }

    if (-not [string]::IsNullOrEmpty($NetBIOSNameServer)) {
        [void](ConvertTo-IPv4Octets $NetBIOSNameServer)
    }
    else {
        $NetBIOSNameServer = $null
    }

    if ($LeaseTimeSeconds -le 0) { throw "LeaseTimeSeconds must be positive." }
    if ($OfferTimeoutSeconds -le 0) { throw "OfferTimeoutSeconds must be positive." }

    $staticTable = ConvertTo-StaticLeaseTable -Specs $StaticLeases
    $exclusions = @(foreach ($spec in @($ExcludeAddresses)) {
            if (-not [string]::IsNullOrWhiteSpace($spec)) { Get-IPRange $spec }
        })
    $customOptionList = ConvertTo-CustomOptionList -Specs $CustomOptions

    if (-not [string]::IsNullOrEmpty($NextServer)) { [void](ConvertTo-IPv4Octets $NextServer) } else { $NextServer = $null }
    if (-not [string]::IsNullOrEmpty($BootFile)) {
        if ([System.Text.Encoding]::ASCII.GetByteCount($BootFile) -gt 127) {
            throw "BootFile exceeds the 127-byte BOOTP 'file' field: '$BootFile'"
        }
    }
    else {
        $BootFile = $null
    }
    if ([string]::IsNullOrEmpty($TftpServerName)) { $TftpServerName = $null }

    return [PSCustomObject]@{
        RangeStart          = $range.Start
        RangeEnd            = $range.End
        SubnetMask          = $SubnetMask
        Router              = $Router
        DnsServer           = $DnsServer
        DomainName          = $DomainName
        ServerIdentifier    = $ServerIdentifier
        NetBIOSNameServer   = $NetBIOSNameServer
        LeaseTimeSeconds    = $LeaseTimeSeconds
        OfferTimeoutSeconds = $OfferTimeoutSeconds
        LeaseFile           = $(if ([string]::IsNullOrEmpty($LeaseFile)) { $null } else { $LeaseFile })
        StaticLeases        = $staticTable
        Exclusions          = $exclusions
        ConflictDetection   = [bool]$ConflictDetection
        CustomOptions       = $customOptionList
        NextServer          = $NextServer
        BootFile            = $BootFile
        TftpServerName      = $TftpServerName
        Leases              = @{}
        LeaseExpiresAtUtc   = @{}
        Offers              = @{}
        OfferExpiresAtUtc   = @{}
        DeclinedAddresses   = @{}
    }
}

function ConvertTo-CustomOptionList {
    <#
        Parse "-CustomOptions" specs ("code=type:value") into an ordered list of
        {Code;Type;Value}. Each spec is validated immediately by round-tripping
        it through New-DhcpOption, which also rejects an unrecognized -Type.
    #>
    [OutputType([psobject[]])]
    param([string[]]$Specs)

    $result = @()
    foreach ($spec in @($Specs)) {
        if ([string]::IsNullOrWhiteSpace($spec)) { continue }
        if ($spec -notmatch '^(?<code>\d{1,3})=(?<type>[a-z0-9-]+):(?<value>.*)$') {
            throw "Invalid custom option (expected 'code=type:value'): '$spec'"
        }
        $code = [int]$Matches.code
        if ($code -lt 1 -or $code -gt 254) { throw "Custom option code out of range (1-254): '$spec'" }
        $type = $Matches.type
        $value = $Matches.value
        [void](New-DhcpOption -Code $code -Value $value -Type $type)
        $result += [PSCustomObject]@{ Code = $code; Type = $type; Value = $value }
    }
    return , $result
}

function Test-IPExcluded {
    <# Return $true when the address falls inside a configured exclusion range. #>
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][psobject]$Config,
        [Parameter(Mandatory)][string]$IPAddress
    )

    $value = ConvertTo-UInt32IP $IPAddress
    foreach ($ex in $Config.Exclusions) {
        if ($value -ge $ex.Start -and $value -le $ex.End) { return $true }
    }
    return $false
}

function Test-AddressUsableByClient {
    <#
        Return $true when this server may hand the address to this client: the
        client's static reservation when one exists, otherwise any in-range,
        non-excluded address that is not reserved for someone else.
    #>
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][psobject]$Config,
        [Parameter(Mandatory)][string]$ClientKey,
        [Parameter(Mandatory)][string]$IPAddress
    )

    $key = $ClientKey.ToLower()
    if ($Config.StaticLeases.ContainsKey($key)) {
        return $IPAddress -eq $Config.StaticLeases[$key]
    }
    if (-not (Test-IPInRange -Config $Config -IPAddress $IPAddress)) { return $false }
    if (Test-IPExcluded -Config $Config -IPAddress $IPAddress) { return $false }
    foreach ($reserved in $Config.StaticLeases.Values) {
        if ($reserved -eq $IPAddress) { return $false }
    }
    return $true
}

function Test-IPAddressInUse {
    <#
        Probe an address with a single ping before offering it (conflict
        detection). Probe failures never block allocation.
    #>
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][string]$IPAddress,
        [int]$TimeoutSeconds = 1
    )

    try {
        return [bool](Test-Connection -TargetName $IPAddress -Count 1 -TimeoutSeconds $TimeoutSeconds -Quiet -ErrorAction Stop)
    }
    catch {
        return $false
    }
}

function Test-IPInRange {
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][psobject]$Config,
        [Parameter(Mandatory)][string]$IPAddress
    )

    $value = ConvertTo-UInt32IP $IPAddress
    return ($value -ge $Config.RangeStart -and $value -le $Config.RangeEnd)
}

function Remove-ExpiredDhcpState {
    param(
        [Parameter(Mandatory)][psobject]$Config,
        [datetime]$NowUtc = (Get-Date).ToUniversalTime()
    )

    foreach ($key in @($Config.LeaseExpiresAtUtc.Keys)) {
        if ($Config.LeaseExpiresAtUtc[$key] -le $NowUtc) {
            $Config.LeaseExpiresAtUtc.Remove($key)
            $Config.Leases.Remove($key)
        }
    }

    foreach ($key in @($Config.OfferExpiresAtUtc.Keys)) {
        if ($Config.OfferExpiresAtUtc[$key] -le $NowUtc) {
            $Config.OfferExpiresAtUtc.Remove($key)
            $Config.Offers.Remove($key)
        }
    }

    foreach ($ip in @($Config.DeclinedAddresses.Keys)) {
        if ($Config.DeclinedAddresses[$ip] -le $NowUtc) {
            $Config.DeclinedAddresses.Remove($ip)
        }
    }
}

function Get-LeasableIPAddress {
    <#
        Return an address for the given client key (option 61 client identifier
        when present, otherwise the chaddr MAC). With -Offer the address is only
        reserved for OfferTimeoutSeconds (DHCPDISCOVER); a later call without
        -Offer promotes that reservation to a real lease (DHCPREQUEST). A key
        that already holds a lease always receives the same address, and a
        repeated lease call extends the lease expiry. Throws when no address
        can be served.
    #>
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][psobject]$Config,
        [Parameter(Mandatory)][string]$ClientKey,
        [string]$PreferredIP,
        [switch]$Offer,
        [datetime]$NowUtc = (Get-Date).ToUniversalTime()
    )

    Remove-ExpiredDhcpState -Config $Config -NowUtc $NowUtc

    $key = $ClientKey.ToLower()

    # A static reservation always wins, even over previously recorded state.
    if ($Config.StaticLeases.ContainsKey($key)) {
        $static = $Config.StaticLeases[$key]
        if (-not $Offer -and -not [string]::IsNullOrEmpty($PreferredIP) -and $PreferredIP -ne $static) {
            throw "Client has a static reservation for $static"
        }
        Set-DhcpAllocation -Config $Config -ClientKey $key -IPAddress $static -Offer:$Offer -NowUtc $NowUtc
        return $static
    }

    if ($Config.Leases.ContainsKey($key)) {
        if (-not $Offer -and -not [string]::IsNullOrEmpty($PreferredIP) -and $Config.Leases[$key] -ne $PreferredIP) {
            throw "Client already has a different lease: $($Config.Leases[$key])"
        }
        if (-not $Offer) {
            $Config.LeaseExpiresAtUtc[$key] = $NowUtc.AddSeconds($Config.LeaseTimeSeconds) # renew
        }
        return $Config.Leases[$key]
    }

    if ($Config.Offers.ContainsKey($key)) {
        $offeredIP = $Config.Offers[$key]
        if ($Offer) {
            $Config.OfferExpiresAtUtc[$key] = $NowUtc.AddSeconds($Config.OfferTimeoutSeconds)
            return $offeredIP
        }
        $Config.Offers.Remove($key)
        $Config.OfferExpiresAtUtc.Remove($key)
        if ([string]::IsNullOrEmpty($PreferredIP) -or $PreferredIP -eq $offeredIP) {
            $Config.Leases[$key] = $offeredIP
            $Config.LeaseExpiresAtUtc[$key] = $NowUtc.AddSeconds($Config.LeaseTimeSeconds)
            return $offeredIP
        }
        # The client requested something other than what we offered; fall
        # through and try to honor the request as a fresh allocation.
    }

    $used = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($ip in $Config.Leases.Values) { [void]$used.Add($ip) }
    foreach ($ip in $Config.Offers.Values) { [void]$used.Add($ip) }
    foreach ($ip in $Config.DeclinedAddresses.Keys) { [void]$used.Add($ip) }
    foreach ($ip in $Config.StaticLeases.Values) { [void]$used.Add($ip) }

    if (-not [string]::IsNullOrEmpty($PreferredIP)) {
        [void](ConvertTo-IPv4Octets $PreferredIP)
        $inRange = Test-IPInRange -Config $Config -IPAddress $PreferredIP
        $available = $inRange -and -not $used.Contains($PreferredIP) -and
            -not (Test-IPExcluded -Config $Config -IPAddress $PreferredIP)
        if ($available -and $Offer -and $Config.ConflictDetection -and (Test-IPAddressInUse -IPAddress $PreferredIP)) {
            $Config.DeclinedAddresses[$PreferredIP] = $NowUtc.AddSeconds($Config.LeaseTimeSeconds)
            [void]$used.Add($PreferredIP)
            $available = $false
        }
        if ($available) {
            Set-DhcpAllocation -Config $Config -ClientKey $key -IPAddress $PreferredIP -Offer:$Offer -NowUtc $NowUtc
            return $PreferredIP
        }
        if (-not $Offer) {
            # A REQUEST is a commitment, so an unavailable address is an error;
            # a DISCOVER preference is only a hint and falls through to scan.
            if (-not $inRange) { throw "Requested IP address is outside the configured range: $PreferredIP" }
            throw "Requested IP address is not available: $PreferredIP"
        }
    }

    for ($value = $Config.RangeStart; $value -le $Config.RangeEnd; $value++) {
        $ipStr = ConvertFrom-UInt32IP $value
        if (-not $used.Contains($ipStr) -and -not (Test-IPExcluded -Config $Config -IPAddress $ipStr)) {
            if ($Offer -and $Config.ConflictDetection -and (Test-IPAddressInUse -IPAddress $ipStr)) {
                # Someone is already using this address; quarantine it like a decline.
                $Config.DeclinedAddresses[$ipStr] = $NowUtc.AddSeconds($Config.LeaseTimeSeconds)
            }
            else {
                Set-DhcpAllocation -Config $Config -ClientKey $key -IPAddress $ipStr -Offer:$Offer -NowUtc $NowUtc
                return $ipStr
            }
        }
        if ($value -eq [uint32]::MaxValue) { break } # guard against $value++ wrap-around
    }

    throw "No leasable IP address available in the configured range."
}

function Set-DhcpAllocation {
    <# Record an allocation as either a short-lived offer or a full lease. #>
    param(
        [Parameter(Mandatory)][psobject]$Config,
        [Parameter(Mandatory)][string]$ClientKey,
        [Parameter(Mandatory)][string]$IPAddress,
        [switch]$Offer,
        [datetime]$NowUtc = (Get-Date).ToUniversalTime()
    )

    if ($Offer) {
        $Config.Offers[$ClientKey] = $IPAddress
        $Config.OfferExpiresAtUtc[$ClientKey] = $NowUtc.AddSeconds($Config.OfferTimeoutSeconds)
    }
    else {
        $Config.Offers.Remove($ClientKey)
        $Config.OfferExpiresAtUtc.Remove($ClientKey)
        $Config.Leases[$ClientKey] = $IPAddress
        $Config.LeaseExpiresAtUtc[$ClientKey] = $NowUtc.AddSeconds($Config.LeaseTimeSeconds)
    }
}

function Remove-DhcpLease {
    <# Forget both the lease and any pending offer held by the client key. #>
    param(
        [Parameter(Mandatory)][psobject]$Config,
        [Parameter(Mandatory)][string]$ClientKey
    )

    $key = $ClientKey.ToLower()
    $Config.Leases.Remove($key)
    $Config.LeaseExpiresAtUtc.Remove($key)
    $Config.Offers.Remove($key)
    $Config.OfferExpiresAtUtc.Remove($key)
}

function Remove-DhcpOffer {
    <# Forget only the pending offer, e.g. when the client selects another server. #>
    param(
        [Parameter(Mandatory)][psobject]$Config,
        [Parameter(Mandatory)][string]$ClientKey
    )

    $key = $ClientKey.ToLower()
    $Config.Offers.Remove($key)
    $Config.OfferExpiresAtUtc.Remove($key)
}

function Add-DhcpDecline {
    param(
        [Parameter(Mandatory)][psobject]$Config,
        [Parameter(Mandatory)][psobject]$Request,
        [datetime]$NowUtc = (Get-Date).ToUniversalTime()
    )

    $key = $Request.LeaseKey.ToLower()
    $declinedIP = $Request.RequestedIP
    if ([string]::IsNullOrEmpty($declinedIP) -and $Config.Leases.ContainsKey($key)) {
        $declinedIP = $Config.Leases[$key]
    }
    if ([string]::IsNullOrEmpty($declinedIP) -and $Config.Offers.ContainsKey($key)) {
        $declinedIP = $Config.Offers[$key]
    }

    Remove-DhcpLease -Config $Config -ClientKey $key
    if (-not [string]::IsNullOrEmpty($declinedIP) -and (Test-IPInRange -Config $Config -IPAddress $declinedIP)) {
        $Config.DeclinedAddresses[$declinedIP] = $NowUtc.AddSeconds($Config.LeaseTimeSeconds)
    }
}

# ----------------------------------------------------------------------------
# Lease persistence
# ----------------------------------------------------------------------------

function ConvertTo-UtcDateTime {
    <# Normalize the string-or-datetime values that ConvertFrom-Json produces. #>
    [OutputType([datetime])]
    param([Parameter(Mandatory)]$Value)

    $dt = if ($Value -is [datetime]) { $Value }
    else {
        [datetime]::Parse([string]$Value, [System.Globalization.CultureInfo]::InvariantCulture,
            [System.Globalization.DateTimeStyles]::RoundtripKind)
    }
    if ($dt.Kind -eq [System.DateTimeKind]::Local) { return $dt.ToUniversalTime() }
    if ($dt.Kind -eq [System.DateTimeKind]::Unspecified) { return [datetime]::SpecifyKind($dt, [System.DateTimeKind]::Utc) }
    return $dt
}

function Save-DhcpLeases {
    <#
        Persist leases and declined addresses as JSON. Offers are deliberately
        not persisted: they live shorter than any plausible server restart.
    #>
    param(
        [Parameter(Mandatory)][psobject]$Config,
        [Parameter(Mandatory)][string]$Path
    )

    $doc = [ordered]@{
        version    = 1
        savedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
        leases     = @(foreach ($key in @($Config.Leases.Keys | Sort-Object)) {
                [ordered]@{
                    key          = $key
                    ip           = $Config.Leases[$key]
                    expiresAtUtc = $Config.LeaseExpiresAtUtc[$key].ToString('o')
                }
            })
        declined   = @(foreach ($ip in @($Config.DeclinedAddresses.Keys | Sort-Object)) {
                [ordered]@{
                    ip           = $ip
                    expiresAtUtc = $Config.DeclinedAddresses[$ip].ToString('o')
                }
            })
    }

    # Write to a temp file first so a crash cannot truncate the lease database.
    $tmp = "$Path.tmp"
    $doc | ConvertTo-Json -Depth 4 | Set-Content -Path $tmp -Encoding utf8
    Move-Item -Path $tmp -Destination $Path -Force
}

function Restore-DhcpLeases {
    <#
        Load a lease file written by Save-DhcpLeases, dropping entries that are
        expired or no longer valid under the current configuration (range,
        exclusions, or static reservations may have changed). Returns the
        number of leases restored.
    #>
    [OutputType([int])]
    param(
        [Parameter(Mandatory)][psobject]$Config,
        [Parameter(Mandatory)][string]$Path,
        [datetime]$NowUtc = (Get-Date).ToUniversalTime()
    )

    if (-not (Test-Path -Path $Path)) { return 0 }
    $doc = Get-Content -Path $Path -Raw | ConvertFrom-Json

    $restored = 0
    foreach ($entry in @($doc.leases)) {
        if (-not $entry -or [string]::IsNullOrEmpty($entry.key) -or
            [string]::IsNullOrEmpty([string]$entry.ip) -or $null -eq $entry.expiresAtUtc) { continue }
        $expires = ConvertTo-UtcDateTime $entry.expiresAtUtc
        if ($expires -le $NowUtc) { continue }
        if (-not (Test-AddressUsableByClient -Config $Config -ClientKey $entry.key -IPAddress $entry.ip)) { continue }
        $key = ([string]$entry.key).ToLower()
        $Config.Leases[$key] = [string]$entry.ip
        $Config.LeaseExpiresAtUtc[$key] = $expires
        $restored++
    }
    foreach ($entry in @($doc.declined)) {
        if (-not $entry -or [string]::IsNullOrEmpty([string]$entry.ip) -or $null -eq $entry.expiresAtUtc) { continue }
        $expires = ConvertTo-UtcDateTime $entry.expiresAtUtc
        if ($expires -le $NowUtc) { continue }
        if (-not (Test-IPInRange -Config $Config -IPAddress $entry.ip)) { continue }
        $Config.DeclinedAddresses[[string]$entry.ip] = $expires
    }
    return $restored
}

# ----------------------------------------------------------------------------
# Multi-scope configuration (config file support)
# ----------------------------------------------------------------------------

function Get-ScopeLeaseFilePath {
    <#
        Derive a per-scope lease file path so multiple scopes sharing one
        server process never clobber each other's lease database. With a
        single scope the path is returned unchanged; otherwise a 1-based
        scope number is inserted before the extension (e.g. "leases.json" ->
        "leases.1.json" for the first of several scopes).
    #>
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][int]$Index,
        [Parameter(Mandatory)][int]$Count
    )

    if ($Count -le 1) { return $Path }

    $dir = [System.IO.Path]::GetDirectoryName($Path)
    $name = [System.IO.Path]::GetFileNameWithoutExtension($Path)
    $ext = [System.IO.Path]::GetExtension($Path)
    $fileName = '{0}.{1}{2}' -f $name, ($Index + 1), $ext
    if ([string]::IsNullOrEmpty($dir)) { return $fileName }
    return Join-Path $dir $fileName
}

function Read-DhcpServerConfigFile {
    <#
        Load a JSON config file describing one or more DHCP scopes. Top-level
        keys (everything except "scopes") act as defaults applied to every
        scope; a matching key inside a scope object overrides the default.
        Key names match the script's CLI parameter names (clientIPAddresses,
        subnetMask, defaultGatewayAddress, dnsServerAddress, ...), not the
        New-DhcpServerConfig parameter names. Returns an array of Config
        objects, one per scope, in file order.
    #>
    [OutputType([psobject[]])]
    param([Parameter(Mandatory)][string]$Path)

    $doc = Get-Content -Path $Path -Raw | ConvertFrom-Json
    $scopeDefs = @($doc.scopes)
    if ($scopeDefs.Count -eq 0) { throw "Config file must define at least one scope: '$Path'" }

    $globalProps = @($doc.PSObject.Properties | Where-Object { $_.Name -ne 'scopes' })

    $scopes = @()
    for ($i = 0; $i -lt $scopeDefs.Count; $i++) {
        $merged = @{}
        foreach ($p in $globalProps) { $merged[$p.Name] = $p.Value }
        foreach ($p in $scopeDefs[$i].PSObject.Properties) { $merged[$p.Name] = $p.Value }

        $leaseFile = $null
        if ($merged.ContainsKey('leaseFile') -and -not [string]::IsNullOrEmpty([string]$merged['leaseFile'])) {
            # Only auto-suffix a lease file inherited from the global default;
            # a scope that names its own file gets exactly that file.
            $isGlobalOnly = -not ($scopeDefs[$i].PSObject.Properties.Name -contains 'leaseFile')
            $leaseFile = if ($isGlobalOnly) {
                Get-ScopeLeaseFilePath -Path ([string]$merged['leaseFile']) -Index $i -Count $scopeDefs.Count
            }
            else {
                [string]$merged['leaseFile']
            }
        }

        $scopes += New-DhcpServerConfig `
            -ClientIPAddresses ([string]$merged['clientIPAddresses']) `
            -SubnetMask ([string]$merged['subnetMask']) `
            -Router ([string]$merged['defaultGatewayAddress']) `
            -DnsServer ([string]$merged['dnsServerAddress']) `
            -DomainName $(if ($merged.ContainsKey('domainName')) { [string]$merged['domainName'] } else { 'localdomain' }) `
            -ServerIdentifier $(if ($merged.ContainsKey('serverIdentifier')) { [string]$merged['serverIdentifier'] } else { $null }) `
            -NetBIOSNameServer $(if ($merged.ContainsKey('netbiosNameServer')) { [string]$merged['netbiosNameServer'] } else { $null }) `
            -LeaseTimeSeconds $(if ($merged.ContainsKey('leaseTimeSeconds')) { [int]$merged['leaseTimeSeconds'] } else { 86400 }) `
            -OfferTimeoutSeconds $(if ($merged.ContainsKey('offerTimeoutSeconds')) { [int]$merged['offerTimeoutSeconds'] } else { 60 }) `
            -LeaseFile $leaseFile `
            -StaticLeases $(if ($merged.ContainsKey('staticLeases')) { [string[]]$merged['staticLeases'] } else { @() }) `
            -ExcludeAddresses $(if ($merged.ContainsKey('excludeAddresses')) { [string[]]$merged['excludeAddresses'] } else { @() }) `
            -ConflictDetection:$(if ($merged.ContainsKey('conflictDetection')) { [bool]$merged['conflictDetection'] } else { $false }) `
            -CustomOptions $(if ($merged.ContainsKey('customOptions')) { [string[]]$merged['customOptions'] } else { @() }) `
            -NextServer $(if ($merged.ContainsKey('nextServer')) { [string]$merged['nextServer'] } else { $null }) `
            -BootFile $(if ($merged.ContainsKey('bootFile')) { [string]$merged['bootFile'] } else { $null }) `
            -TftpServerName $(if ($merged.ContainsKey('tftpServerName')) { [string]$merged['tftpServerName'] } else { $null })
    }
    return , $scopes
}

function Select-DhcpScope {
    <#
        Pick which scope's Config a received packet belongs to. With a single
        scope the giaddr is never checked (preserves prior single-scope
        behavior regardless of relay topology). With multiple scopes, a
        non-relayed packet (giaddr 0.0.0.0) falls back to the first scope,
        and a relayed packet is matched by giaddr falling inside a scope's
        subnet (giaddr & mask == scope network & mask); no match returns $null
        so the caller can drop the packet instead of guessing.
    #>
    [OutputType([psobject])]
    param(
        [Parameter(Mandatory)][psobject[]]$Scopes,
        [Parameter(Mandatory)][psobject]$Request
    )

    if ($Scopes.Count -le 1) { return $Scopes[0] }
    if ($Request.RelayIP -eq '0.0.0.0') { return $Scopes[0] }

    $relayValue = ConvertTo-UInt32IP $Request.RelayIP
    foreach ($scope in $Scopes) {
        $maskValue = ConvertTo-UInt32IP $scope.SubnetMask
        if (($relayValue -band $maskValue) -eq ($scope.RangeStart -band $maskValue)) { return $scope }
    }
    return $null
}

# ----------------------------------------------------------------------------
# DHCP option encoding (pure)
# ----------------------------------------------------------------------------

function New-DhcpOption {
    <#
        Encode a single DHCP option as bytes: code, length, value...

        Without -Type, a fixed set of well-known codes is recognized: 1/3/6/28/44/54
        (IPv4, comma-separated lists allowed), 15/66/67 (ASCII), 51/58/59
        (uint32 seconds), 53 (message type, single byte). Unknown codes throw.

        With -Type, any code (including unassigned/vendor ones) can be encoded
        explicitly; this is how -CustomOptions specs are turned into bytes.
    #>
    [OutputType([byte[]])]
    param(
        [Parameter(Mandatory)][int]$Code,
        [Parameter(Mandatory)]$Value,
        [ValidateSet('ip', 'ip-list', 'uint16', 'uint32', 'int32', 'byte', 'string', 'hex', 'domain-list', 'classless-routes')]
        [string]$Type
    )

    if ($PSBoundParameters.ContainsKey('Type')) {
        switch ($Type) {
            'ip' { $data = ConvertTo-IPv4ListBytes $Value; break }
            'ip-list' { $data = ConvertTo-IPv4ListBytes $Value; break }
            'uint16' { $data = ConvertTo-UInt16Bytes $Value; break }
            'uint32' { $data = ConvertTo-UInt32Bytes $Value; break }
            'int32' { $data = ConvertTo-Int32Bytes $Value; break }
            'byte' { $data = [byte[]]@([byte]$Value); break }
            'string' { $data = [System.Text.Encoding]::ASCII.GetBytes([string]$Value); break }
            'hex' { $data = ConvertFrom-HexString $Value; break }
            'domain-list' { $data = ConvertTo-DomainListBytes $Value; break }
            'classless-routes' { $data = ConvertTo-ClasslessRouteBytes $Value; break }
        }
    }
    else {
        switch ($Code) {
            { $_ -in 1, 3, 6, 28, 44, 54 } { $data = ConvertTo-IPv4ListBytes $Value; break }
            { $_ -in 15, 66, 67 } { $data = [System.Text.Encoding]::ASCII.GetBytes([string]$Value); break }
            { $_ -in 51, 58, 59 } { $data = ConvertTo-UInt32Bytes $Value; break }
            53 { $data = [byte[]]@([byte][int]$Value); break }
            default { throw "Unsupported DHCP option code: $Code (pass -Type to encode an arbitrary option)" }
        }
    }

    if ($data.Length -gt 255) { throw "DHCP option $Code is too long: $($data.Length) bytes." }
    $bytes = [byte[]]@([byte]$Code, [byte]$data.Length) + [byte[]]$data
    return , [byte[]]$bytes
}

# ----------------------------------------------------------------------------
# Packet building & parsing (pure)
# ----------------------------------------------------------------------------

function Get-DhcpMessageTypeName {
    [OutputType([string])]
    param($Type)
    if ($null -ne $Type -and $script:DhcpMessageTypes.ContainsKey([int]$Type)) {
        return $script:DhcpMessageTypes[[int]$Type]
    }
    return "UNKNOWN($Type)"
}

function New-DhcpReplyPacket {
    <#
        Build a complete BOOTP/DHCP reply (OFFER, ACK, or NAK) for the parsed
        request. OFFER replies reserve the address as a short-lived offer; ACK
        replies promote it to (or extend) a lease. The packet is sized to its
        content, padded to the 300-byte BOOTP minimum, and never exceeds the
        client's maximum message size (option 57, default 576).
    #>
    [OutputType([byte[]])]
    param(
        [Parameter(Mandatory)][psobject]$Config,
        [Parameter(Mandatory)][psobject]$Request,
        [Parameter(Mandatory)][ValidateSet('OFFER', 'ACK', 'NAK')][string]$MessageType,
        [string]$PreferredIP,
        [switch]$NoAddressLease
    )

    # Build options before mutating lease state so an oversized option cannot
    # allocate an address and then fail before a reply is sent.
    $typeValue = switch ($MessageType) {
        'OFFER' { 2 }
        'ACK' { 5 }
        'NAK' { 6 }
    }
    $opts = [System.Collections.Generic.List[byte]]::new()
    $opts.AddRange([byte[]](New-DhcpOption -Code 53 -Value $typeValue))               # message type
    $opts.AddRange([byte[]](New-DhcpOption -Code 54 -Value $Config.ServerIdentifier)) # server identifier
    if ($MessageType -ne 'NAK') {
        $opts.AddRange([byte[]](New-DhcpOption -Code 51 -Value $Config.LeaseTimeSeconds)) # lease time
        $t1 = [uint32][math]::Floor($Config.LeaseTimeSeconds / 2)        # renewal (RFC 2131 4.4.5)
        $t2 = [uint32][math]::Floor($Config.LeaseTimeSeconds * 7 / 8)    # rebinding
        if ($t1 -gt 0) { $opts.AddRange([byte[]](New-DhcpOption -Code 58 -Value $t1)) }
        if ($t2 -gt 0) { $opts.AddRange([byte[]](New-DhcpOption -Code 59 -Value $t2)) }

        # Configurable options, ordered by the client's parameter request list
        # (option 55) when present, otherwise all in default order.
        # NB: an int index into an [ordered] dictionary is positional, so a
        # plain hashtable plus an explicit order array is used instead.
        $available = @{
            1  = $Config.SubnetMask
            3  = $Config.Router
            6  = $Config.DnsServer
            15 = $Config.DomainName
        }
        $defaultOrder = @(1, 3, 6, 15)
        if ($Config.NetBIOSNameServer) {
            $available[44] = $Config.NetBIOSNameServer
            $defaultOrder += 44
        }
        if ($Config.TftpServerName) {
            $available[66] = $Config.TftpServerName
            $defaultOrder += 66
        }
        if ($Config.BootFile) {
            $available[67] = $Config.BootFile
            $defaultOrder += 67
        }

        $codes = if ($Request.ParameterRequestList) {
            @($Request.ParameterRequestList | Where-Object { $available.ContainsKey($_) } | Select-Object -Unique)
        }
        else {
            $defaultOrder
        }
        foreach ($code in $codes) {
            $opts.AddRange([byte[]](New-DhcpOption -Code $code -Value $available[$code]))
        }

        # Operator-configured extra options (-CustomOptions) are always sent,
        # regardless of the client's parameter request list.
        foreach ($custom in $Config.CustomOptions) {
            $opts.AddRange([byte[]](New-DhcpOption -Code $custom.Code -Value $custom.Value -Type $custom.Type))
        }
    }
    $opts.Add([byte]255) # end marker

    $maxSize = $script:PacketSize
    if ($Request.MaxMessageSize -and [int]$Request.MaxMessageSize -gt $maxSize) {
        # Trust larger client-advertised sizes but stay inside one Ethernet frame.
        $maxSize = [Math]::Min([int]$Request.MaxMessageSize, 1472)
    }
    $length = [Math]::Max(300, 240 + $opts.Count) # BOOTP minimum message size
    if ($length -gt $maxSize) { throw "DHCP options exceed the maximum message size ($maxSize bytes)." }

    $packet = [byte[]]::new($length)

    # --- BOOTP header ---
    $packet[0] = 2  # op = BOOTREPLY
    $packet[1] = 1  # htype = Ethernet
    $packet[2] = 6  # hlen
    $packet[3] = 0  # hops
    [Array]::Copy($Request.TransactionIdBytes, 0, $packet, 4, 4) # xid
    # secs(8-9) stay zero

    # flags: echo the client's flags; a relayed NAK must always be broadcast
    # on the client subnet (RFC 2131 4.3.2).
    $packet[10] = [byte](($Request.Flags -shr 8) -band 0xFF)
    $packet[11] = [byte]($Request.Flags -band 0xFF)
    if ($MessageType -eq 'NAK' -and $Request.RelayIP -ne '0.0.0.0') {
        $packet[10] = $packet[10] -bor 0x80
    }

    if ($MessageType -eq 'ACK' -and $Request.ClientIP -ne '0.0.0.0') {
        $ciOctets = ConvertTo-IPv4Octets $Request.ClientIP
        for ($i = 0; $i -lt 4; $i++) { $packet[12 + $i] = [byte]$ciOctets[$i] } # ciaddr
    }

    if ($MessageType -ne 'NAK' -and -not $NoAddressLease) {
        $yiaddr = Get-LeasableIPAddress -Config $Config -ClientKey $Request.LeaseKey `
            -PreferredIP $PreferredIP -Offer:($MessageType -eq 'OFFER')
        $yiOctets = ConvertTo-IPv4Octets $yiaddr
        for ($i = 0; $i -lt 4; $i++) { $packet[16 + $i] = [byte]$yiOctets[$i] } # yiaddr
    }
    if ($MessageType -ne 'NAK' -and $Config.NextServer) {
        $siOctets = ConvertTo-IPv4Octets $Config.NextServer
        for ($i = 0; $i -lt 4; $i++) { $packet[20 + $i] = [byte]$siOctets[$i] } # siaddr
    }

    $giOctets = ConvertTo-IPv4Octets $Request.RelayIP
    for ($i = 0; $i -lt 4; $i++) { $packet[24 + $i] = [byte]$giOctets[$i] } # giaddr

    $macBytes = ConvertFrom-HexString $Request.ClientMac
    [Array]::Copy($macBytes, 0, $packet, 28, 6) # chaddr
    # sname(44-107) stays zero

    if ($MessageType -ne 'NAK' -and $Config.BootFile) {
        $fileBytes = [System.Text.Encoding]::ASCII.GetBytes($Config.BootFile)
        [Array]::Copy($fileBytes, 0, $packet, 108, $fileBytes.Length) # file, null-terminated by the zeroed remainder
    }

    [Array]::Copy($script:MagicCookie, 0, $packet, 236, 4)

    for ($i = 0; $i -lt $opts.Count; $i++) { $packet[240 + $i] = $opts[$i] }

    return , $packet
}

function Read-DhcpPacket {
    <#
        Parse a received BOOTP/DHCP frame into a structured object. Validates the
        minimum length and magic cookie, and tolerates short/truncated option blocks.
    #>
    [OutputType([psobject])]
    param([Parameter(Mandatory)][byte[]]$Bytes)

    if ($Bytes.Length -lt 240) { throw "DHCP packet too short: $($Bytes.Length) bytes." }
    if ($Bytes[236] -ne $script:MagicCookie[0] -or $Bytes[237] -ne $script:MagicCookie[1] -or
        $Bytes[238] -ne $script:MagicCookie[2] -or $Bytes[239] -ne $script:MagicCookie[3]) {
        throw "Invalid DHCP magic cookie."
    }

    $xidBytes = [byte[]]@($Bytes[4], $Bytes[5], $Bytes[6], $Bytes[7])
    $xid = ('{0:x2}{1:x2}{2:x2}{3:x2}' -f $xidBytes[0], $xidBytes[1], $xidBytes[2], $xidBytes[3])
    $flags = (([int]$Bytes[10]) -shl 8) -bor ([int]$Bytes[11])
    $ciaddr = ConvertFrom-UInt32IP ([uint32]((([uint32]$Bytes[12]) -shl 24) -bor (([uint32]$Bytes[13]) -shl 16) -bor (([uint32]$Bytes[14]) -shl 8) -bor ([uint32]$Bytes[15])))
    $giaddr = ConvertFrom-UInt32IP ([uint32]((([uint32]$Bytes[24]) -shl 24) -bor (([uint32]$Bytes[25]) -shl 16) -bor (([uint32]$Bytes[26]) -shl 8) -bor ([uint32]$Bytes[27])))
    $mac = ('{0:x2}{1:x2}{2:x2}{3:x2}{4:x2}{5:x2}' -f $Bytes[28], $Bytes[29], $Bytes[30], $Bytes[31], $Bytes[32], $Bytes[33])

    # --- Option block (TLV, starts after the magic cookie) ---
    $options = @{}
    $pos = 240
    while ($pos -lt $Bytes.Length) {
        $code = $Bytes[$pos]
        if ($code -eq 255) { break }          # end
        if ($code -eq 0) { $pos++; continue }  # pad
        if ($pos + 1 -ge $Bytes.Length) { break }
        $len = $Bytes[$pos + 1]
        if ($pos + 2 + $len -gt $Bytes.Length) { break }
        $val = [byte[]]::new($len)
        if ($len -gt 0) { [Array]::Copy($Bytes, $pos + 2, $val, 0, $len) }
        $options[[int]$code] = $val
        $pos += 2 + $len
    }

    $messageType = $null
    if ($options.ContainsKey(53) -and $options[53].Length -ge 1) { $messageType = [int]$options[53][0] }

    $requestedIP = $null
    if ($options.ContainsKey(50) -and $options[50].Length -eq 4) {
        $requestedIP = '{0}.{1}.{2}.{3}' -f $options[50][0], $options[50][1], $options[50][2], $options[50][3]
    }

    $serverIdentifier = $null
    if ($options.ContainsKey(54) -and $options[54].Length -eq 4) {
        $serverIdentifier = '{0}.{1}.{2}.{3}' -f $options[54][0], $options[54][1], $options[54][2], $options[54][3]
    }

    # Option 61 (client identifier) takes precedence over chaddr as lease key.
    $clientId = $null
    if ($options.ContainsKey(61) -and $options[61].Length -ge 1) {
        $sb = [System.Text.StringBuilder]::new()
        foreach ($b in $options[61]) { [void]$sb.Append($b.ToString('x2')) }
        $clientId = $sb.ToString()
    }

    $parameterRequestList = $null
    if ($options.ContainsKey(55) -and $options[55].Length -ge 1) {
        $prl = [System.Collections.Generic.List[int]]::new()
        foreach ($b in $options[55]) { $prl.Add([int]$b) }
        $parameterRequestList = $prl.ToArray()
    }

    $maxMessageSize = $null
    if ($options.ContainsKey(57) -and $options[57].Length -eq 2) {
        $maxMessageSize = (([int]$options[57][0]) -shl 8) -bor ([int]$options[57][1])
    }

    return [PSCustomObject]@{
        MessageType          = $messageType
        MessageTypeName      = (Get-DhcpMessageTypeName $messageType)
        TransactionId        = $xid
        TransactionIdBytes   = $xidBytes
        Flags                = $flags
        BroadcastFlag        = (($flags -band 0x8000) -ne 0)
        ClientMac            = $mac
        ClientIP             = $ciaddr
        RelayIP              = $giaddr
        ClientId             = $clientId
        LeaseKey             = $(if ($clientId) { $clientId } else { $mac })
        RequestedIP          = $requestedIP
        ServerIdentifier     = $serverIdentifier
        ParameterRequestList = $parameterRequestList
        MaxMessageSize       = $maxMessageSize
        Options              = $options
    }
}

function New-DhcpResponseAction {
    <# Internal helper so every action object carries the same fields. #>
    [OutputType([psobject])]
    param(
        [Parameter(Mandatory)][string]$Action,
        [string]$ReplyType,
        [string]$PreferredIP,
        [bool]$NoAddressLease = $true,
        [string]$Reason,
        [string]$State
    )

    return [PSCustomObject]@{
        Action         = $Action
        ReplyType      = $ReplyType
        PreferredIP    = $PreferredIP
        NoAddressLease = $NoAddressLease
        Reason         = $Reason
        State          = $State
    }
}

function Get-DhcpResponseAction {
    <#
        Decide how to react to a parsed request. DHCPREQUEST is classified into
        its RFC 2131 4.3.2 client states (SELECTING / INIT-REBOOT /
        RENEWING-REBINDING) because each state has different reply rules.
    #>
    [OutputType([psobject])]
    param(
        [Parameter(Mandatory)][psobject]$Config,
        [Parameter(Mandatory)][psobject]$Request
    )

    switch ($Request.MessageType) {
        1 {
            # The requested IP (option 50) is only a hint for the offer.
            return New-DhcpResponseAction -Action 'Reply' -ReplyType 'OFFER' `
                -PreferredIP $Request.RequestedIP -NoAddressLease $false
        }
        3 {
            Remove-ExpiredDhcpState -Config $Config
            $key = $Request.LeaseKey.ToLower()

            # SELECTING: the client answers an OFFER and names the chosen server.
            if (-not [string]::IsNullOrEmpty($Request.ServerIdentifier)) {
                if ($Request.ServerIdentifier -ne $Config.ServerIdentifier) {
                    return New-DhcpResponseAction -Action 'Forget' `
                        -Reason 'client selected another DHCP server' -State 'SELECTING'
                }
                $preferred = $Request.RequestedIP
                if ([string]::IsNullOrEmpty($preferred) -and $Request.ClientIP -ne '0.0.0.0') { $preferred = $Request.ClientIP }
                if ([string]::IsNullOrEmpty($preferred)) {
                    return New-DhcpResponseAction -Action 'Reply' -ReplyType 'NAK' `
                        -Reason 'selecting request without a requested address' -State 'SELECTING'
                }
                if (-not (Test-AddressUsableByClient -Config $Config -ClientKey $key -IPAddress $preferred)) {
                    return New-DhcpResponseAction -Action 'Reply' -ReplyType 'NAK' `
                        -Reason 'requested address is not usable by this client' -State 'SELECTING'
                }
                return New-DhcpResponseAction -Action 'Reply' -ReplyType 'ACK' `
                    -PreferredIP $preferred -NoAddressLease $false -State 'SELECTING'
            }

            # INIT-REBOOT: requested IP without a server identifier; only answer
            # clients we actually know (RFC 2131: otherwise stay silent).
            if (-not [string]::IsNullOrEmpty($Request.RequestedIP)) {
                if (-not (Test-AddressUsableByClient -Config $Config -ClientKey $key -IPAddress $Request.RequestedIP)) {
                    return New-DhcpResponseAction -Action 'Reply' -ReplyType 'NAK' `
                        -Reason 'requested address is not usable by this client' -State 'INIT-REBOOT'
                }
                # A static reservation counts as a record of the client.
                if (-not $Config.StaticLeases.ContainsKey($key)) {
                    $recordedIP = $null
                    if ($Config.Leases.ContainsKey($key)) { $recordedIP = $Config.Leases[$key] }
                    elseif ($Config.Offers.ContainsKey($key)) { $recordedIP = $Config.Offers[$key] }
                    if ($null -eq $recordedIP) {
                        return New-DhcpResponseAction -Action 'Ignore' `
                            -Reason 'no record of this client' -State 'INIT-REBOOT'
                    }
                    if ($recordedIP -ne $Request.RequestedIP) {
                        return New-DhcpResponseAction -Action 'Reply' -ReplyType 'NAK' `
                            -Reason 'requested address does not match the recorded lease' -State 'INIT-REBOOT'
                    }
                }
                return New-DhcpResponseAction -Action 'Reply' -ReplyType 'ACK' `
                    -PreferredIP $Request.RequestedIP -NoAddressLease $false -State 'INIT-REBOOT'
            }

            # RENEWING/REBINDING: the client already uses the address in ciaddr.
            if ($Request.ClientIP -ne '0.0.0.0') {
                if (-not (Test-AddressUsableByClient -Config $Config -ClientKey $key -IPAddress $Request.ClientIP)) {
                    return New-DhcpResponseAction -Action 'Reply' -ReplyType 'NAK' `
                        -Reason 'client address is not usable by this client' -State 'RENEWING/REBINDING'
                }
                if (-not $Config.StaticLeases.ContainsKey($key) -and
                    $Config.Leases.ContainsKey($key) -and $Config.Leases[$key] -ne $Request.ClientIP) {
                    return New-DhcpResponseAction -Action 'Reply' -ReplyType 'NAK' `
                        -Reason 'client address does not match the recorded lease' -State 'RENEWING/REBINDING'
                }
                # Unknown clients are adopted when the address fits the range,
                # which is the friendlier behavior for a rescue tool.
                return New-DhcpResponseAction -Action 'Reply' -ReplyType 'ACK' `
                    -PreferredIP $Request.ClientIP -NoAddressLease $false -State 'RENEWING/REBINDING'
            }

            # Malformed: neither server id, requested IP, nor ciaddr. Leniently
            # ACK clients we already know; otherwise stay silent.
            if ($Config.Leases.ContainsKey($key) -or $Config.Offers.ContainsKey($key) -or
                $Config.StaticLeases.ContainsKey($key)) {
                return New-DhcpResponseAction -Action 'Reply' -ReplyType 'ACK' `
                    -NoAddressLease $false -State 'UNSPECIFIED'
            }
            return New-DhcpResponseAction -Action 'Ignore' `
                -Reason 'request without server id, requested address, or client address' -State 'UNSPECIFIED'
        }
        4 {
            return New-DhcpResponseAction -Action 'Decline' -Reason 'client declined offered address'
        }
        7 {
            return New-DhcpResponseAction -Action 'Release' -Reason 'client released address'
        }
        8 {
            return New-DhcpResponseAction -Action 'Reply' -ReplyType 'ACK' `
                -Reason 'inform does not allocate an address'
        }
        default {
            return New-DhcpResponseAction -Action 'Ignore' -Reason 'unsupported message type'
        }
    }
}

# ----------------------------------------------------------------------------
# Operational logging & status
# ----------------------------------------------------------------------------

function Write-DhcpLog {
    <#
        Write one log line to the console (Write-Host for INFO, Write-Warning
        for WARN/ERROR, matching this server's existing console output) and,
        when -LogFile is given, append the same line as plain text.
    #>
    param(
        [Parameter(Mandatory)][ValidateSet('INFO', 'WARN', 'ERROR')][string]$Level,
        [Parameter(Mandatory)][string]$Message,
        [string]$LogFile
    )

    if ($Level -eq 'INFO') { Write-Host $Message }
    else { Write-Warning $Message }

    if ($LogFile) {
        $line = '{0} [{1}] {2}' -f (Get-Date).ToUniversalTime().ToString('o'), $Level, $Message
        Add-Content -Path $LogFile -Value $line -Encoding utf8
    }
}

function Save-DhcpStatus {
    <#
        Write a JSON snapshot of server state for external monitoring: uptime,
        packet/message-type counters, and a per-scope summary of active
        leases/offers/declines. Uses the same tmp-file-then-move pattern as
        Save-DhcpLeases so a crash mid-write cannot truncate the file.
    #>
    param(
        [Parameter(Mandatory)][psobject[]]$Scopes,
        [Parameter(Mandatory)][psobject]$Stats,
        [Parameter(Mandatory)][string]$Path
    )

    $doc = [ordered]@{
        version      = 1
        startedAtUtc = $Stats.StartedAtUtc.ToString('o')
        nowUtc       = (Get-Date).ToUniversalTime().ToString('o')
        stats        = [ordered]@{
            packetsReceived = $Stats.PacketsReceived
            discover        = $Stats.Discover
            request         = $Stats.Request
            decline         = $Stats.Decline
            release         = $Stats.Release
            inform          = $Stats.Inform
            unknown         = $Stats.Unknown
            offerSent       = $Stats.OfferSent
            ackSent         = $Stats.AckSent
            nakSent         = $Stats.NakSent
            errors          = $Stats.Errors
        }
        scopes       = @(for ($i = 0; $i -lt $Scopes.Count; $i++) {
                $s = $Scopes[$i]
                [ordered]@{
                    index         = $i
                    range         = '{0} - {1}' -f (ConvertFrom-UInt32IP $s.RangeStart), (ConvertFrom-UInt32IP $s.RangeEnd)
                    activeLeases  = $s.Leases.Count
                    activeOffers  = $s.Offers.Count
                    declinedCount = $s.DeclinedAddresses.Count
                    staticCount   = $s.StaticLeases.Count
                }
            })
    }

    $tmp = "$Path.tmp"
    $doc | ConvertTo-Json -Depth 5 | Set-Content -Path $tmp -Encoding utf8
    Move-Item -Path $tmp -Destination $Path -Force
}

function New-DhcpServerStats {
    <# Create the mutable per-run counters object tracked by Start-DhcpServer. #>
    [OutputType([psobject])]
    param([datetime]$StartedAtUtc = (Get-Date).ToUniversalTime())

    return [PSCustomObject]@{
        StartedAtUtc    = $StartedAtUtc
        PacketsReceived = 0
        Discover        = 0
        Request         = 0
        Decline         = 0
        Release         = 0
        Inform          = 0
        Unknown         = 0
        OfferSent       = 0
        AckSent         = 0
        NakSent         = 0
        Errors          = 0
    }
}

# ----------------------------------------------------------------------------
# Socket I/O & server loop (thin wrappers around the pure logic above)
# ----------------------------------------------------------------------------

function Get-DhcpReplyDestination {
    <#
        Pick the reply destination per RFC 2131 section 4.1: relayed requests go
        back through the relay agent (giaddr), a NAK is otherwise broadcast, an
        established client (ciaddr) is unicast, and everything else is broadcast
        because a user-space server cannot unicast to a client that has no
        usable IP address yet (that would require an ARP injection).
    #>
    [OutputType([psobject])]
    param(
        [Parameter(Mandatory)][psobject]$Request,
        [Parameter(Mandatory)][ValidateSet('OFFER', 'ACK', 'NAK')][string]$ReplyType
    )

    if ($Request.RelayIP -ne '0.0.0.0') {
        return [PSCustomObject]@{ Address = $Request.RelayIP; Port = 67 }
    }
    if ($ReplyType -ne 'NAK' -and $Request.ClientIP -ne '0.0.0.0') {
        return [PSCustomObject]@{ Address = $Request.ClientIP; Port = 68 }
    }
    return [PSCustomObject]@{ Address = '255.255.255.255'; Port = 68 }
}

function Send-DhcpReply {
    param(
        [Parameter(Mandatory)][System.Net.Sockets.UdpClient]$UdpClient,
        [Parameter(Mandatory)][byte[]]$Bytes,
        [Parameter(Mandatory)][string]$Address,
        [Parameter(Mandatory)][int]$Port
    )
    $endpoint = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Parse($Address), $Port)
    [void]$UdpClient.Send($Bytes, $Bytes.Length, $endpoint)
}

function Start-DhcpServer {
    param(
        [Parameter(Mandatory)][psobject[]]$Scopes,
        [switch]$NoReply,
        [string]$LogFile,
        [string]$StatusFile
    )

    $script:ShutdownRequested = $false
    $stats = New-DhcpServerStats

    $port = 67
    $udp = [System.Net.Sockets.UdpClient]::new($port)
    $udp.EnableBroadcast = $true
    $udp.Client.ReceiveTimeout = 500 # lets the loop notice Ctrl+C without blocking forever

    # Ctrl+C is handled cooperatively: the handler only flips a script-scope
    # flag (accessible from any scriptblock without relying on closures over
    # locals) and suppresses the default hard-kill; the receive loop below
    # polls that flag every ReceiveTimeout so cleanup in `finally` always runs.
    $cancelHandler = [ConsoleCancelEventHandler] {
        param($sender, $e)
        $e.Cancel = $true
        $script:ShutdownRequested = $true
    }
    [Console]::add_CancelKeyPress($cancelHandler)

    Write-DhcpLog -Level INFO -LogFile $LogFile -Message "PSNanoDHCPServ listening on UDP/$port"
    for ($i = 0; $i -lt $Scopes.Count; $i++) {
        $config = $Scopes[$i]
        $indent = '  '
        if ($Scopes.Count -gt 1) {
            Write-DhcpLog -Level INFO -LogFile $LogFile -Message "  Scope $($i + 1):"
            $indent = '    '
        }
        Write-DhcpLog -Level INFO -LogFile $LogFile -Message ("{0}Range  : {1} - {2}" -f $indent, (ConvertFrom-UInt32IP $config.RangeStart), (ConvertFrom-UInt32IP $config.RangeEnd))
        Write-DhcpLog -Level INFO -LogFile $LogFile -Message ("{0}Mask   : {1}" -f $indent, $config.SubnetMask)
        Write-DhcpLog -Level INFO -LogFile $LogFile -Message ("{0}Router : {1}" -f $indent, $config.Router)
        Write-DhcpLog -Level INFO -LogFile $LogFile -Message ("{0}DNS    : {1}" -f $indent, $config.DnsServer)
        if ($config.StaticLeases.Count -gt 0) { Write-DhcpLog -Level INFO -LogFile $LogFile -Message ("{0}Static : {1} reservation(s)" -f $indent, $config.StaticLeases.Count) }
        if ($config.Exclusions.Count -gt 0) { Write-DhcpLog -Level INFO -LogFile $LogFile -Message ("{0}Excl.  : {1} exclusion range(s)" -f $indent, $config.Exclusions.Count) }
        if ($config.ConflictDetection) { Write-DhcpLog -Level INFO -LogFile $LogFile -Message ("{0}Probe  : conflict detection enabled" -f $indent) }
        if ($config.LeaseFile) {
            Write-DhcpLog -Level INFO -LogFile $LogFile -Message ("{0}Leases : {1}" -f $indent, $config.LeaseFile)
            try {
                $restored = Restore-DhcpLeases -Config $config -Path $config.LeaseFile
                if ($restored -gt 0) { Write-DhcpLog -Level INFO -LogFile $LogFile -Message ("{0}Restored {1} lease(s)" -f $indent, $restored) }
            }
            catch {
                Write-DhcpLog -Level WARN -LogFile $LogFile -Message "Failed to restore leases from $($config.LeaseFile): $_"
            }
        }
    }
    if ($NoReply) { Write-DhcpLog -Level INFO -LogFile $LogFile -Message "  Mode   : no-reply (listening only)" }
    if ($StatusFile) { Write-DhcpLog -Level INFO -LogFile $LogFile -Message "  Status : $StatusFile" }

    try {
        while (-not $script:ShutdownRequested) {
            $remote = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Any, 0)
            try {
                $data = $udp.Receive([ref]$remote)
            }
            catch [System.Net.Sockets.SocketException] {
                if ($_.Exception.SocketErrorCode -eq [System.Net.Sockets.SocketError]::TimedOut) { continue }
                throw
            }

            $stats.PacketsReceived++
            try { $request = Read-DhcpPacket -Bytes $data }
            catch {
                $stats.Errors++
                Write-DhcpLog -Level WARN -LogFile $LogFile -Message "Ignoring packet from $($remote.Address): $_"
                continue
            }

            $config = Select-DhcpScope -Scopes $Scopes -Request $request
            if (-not $config) {
                Write-DhcpLog -Level INFO -LogFile $LogFile -Message ("Received {0} (xid={1}) from {2} via relay {3}: no matching scope, dropped" -f $request.MessageTypeName, $request.TransactionId, $request.ClientMac, $request.RelayIP)
                continue
            }

            switch ($request.MessageType) {
                1 { $stats.Discover++ }
                3 { $stats.Request++ }
                4 { $stats.Decline++ }
                7 { $stats.Release++ }
                8 { $stats.Inform++ }
                default { $stats.Unknown++ }
            }

            $stateNote = ''
            $action = Get-DhcpResponseAction -Config $config -Request $request
            if ($action.State) { $stateNote = " [$($action.State)]" }
            Write-DhcpLog -Level INFO -LogFile $LogFile -Message ("Received {0}{1} (xid={2}) from {3}" -f $request.MessageTypeName, $stateNote, $request.TransactionId, $request.ClientMac)

            # NB: "continue" inside a switch continues the switch, not the
            # enclosing while loop, so the loop control stays outside of it.
            switch ($action.Action) {
                'Ignore' {
                    Write-DhcpLog -Level INFO -LogFile $LogFile -Message "  -> no reply: $($action.Reason)"
                }
                'Forget' {
                    Remove-DhcpOffer -Config $config -ClientKey $request.LeaseKey
                    Write-DhcpLog -Level INFO -LogFile $LogFile -Message "  -> no reply: $($action.Reason)"
                }
                'Decline' {
                    Add-DhcpDecline -Config $config -Request $request
                    Write-DhcpLog -Level INFO -LogFile $LogFile -Message "  -> recorded decline"
                }
                'Release' {
                    Remove-DhcpLease -Config $config -ClientKey $request.LeaseKey
                    Write-DhcpLog -Level INFO -LogFile $LogFile -Message "  -> released lease"
                }
            }
            if ($config.LeaseFile -and $action.Action -in 'Decline', 'Release') {
                try { Save-DhcpLeases -Config $config -Path $config.LeaseFile }
                catch { $stats.Errors++; Write-DhcpLog -Level WARN -LogFile $LogFile -Message "Failed to save leases: $_" }
            }

            if ($action.Action -eq 'Reply') {
                if ($NoReply) {
                    Write-DhcpLog -Level INFO -LogFile $LogFile -Message "  -> no-reply mode, not sending $($action.ReplyType)"
                }
                else {
                    try {
                        $dest = Get-DhcpReplyDestination -Request $request -ReplyType $action.ReplyType
                        $reply = New-DhcpReplyPacket `
                            -Config $config `
                            -Request $request `
                            -MessageType $action.ReplyType `
                            -PreferredIP $action.PreferredIP `
                            -NoAddressLease:$action.NoAddressLease
                        Send-DhcpReply -UdpClient $udp -Bytes $reply -Address $dest.Address -Port $dest.Port
                        switch ($action.ReplyType) { 'OFFER' { $stats.OfferSent++ } 'ACK' { $stats.AckSent++ } 'NAK' { $stats.NakSent++ } }
                        if ($action.NoAddressLease -or $action.ReplyType -eq 'NAK') {
                            Write-DhcpLog -Level INFO -LogFile $LogFile -Message ("  -> sent {0} to {1}:{2}" -f $action.ReplyType, $dest.Address, $dest.Port)
                        }
                        else {
                            $yiaddr = '{0}.{1}.{2}.{3}' -f $reply[16], $reply[17], $reply[18], $reply[19]
                            Write-DhcpLog -Level INFO -LogFile $LogFile -Message ("  -> sent {0} to {1}:{2}, yiaddr={3}" -f $action.ReplyType, $dest.Address, $dest.Port, $yiaddr)
                        }
                        if ($config.LeaseFile -and $action.ReplyType -eq 'ACK' -and -not $action.NoAddressLease) {
                            try { Save-DhcpLeases -Config $config -Path $config.LeaseFile }
                            catch { $stats.Errors++; Write-DhcpLog -Level WARN -LogFile $LogFile -Message "Failed to save leases: $_" }
                        }
                    }
                    catch {
                        $stats.Errors++
                        Write-DhcpLog -Level WARN -LogFile $LogFile -Message "Failed to send $($action.ReplyType) to $($request.ClientMac): $_"
                        if ($action.ReplyType -eq 'ACK') {
                            try {
                                $nak = New-DhcpReplyPacket -Config $config -Request $request -MessageType 'NAK' -NoAddressLease
                                $nakDest = Get-DhcpReplyDestination -Request $request -ReplyType 'NAK'
                                Send-DhcpReply -UdpClient $udp -Bytes $nak -Address $nakDest.Address -Port $nakDest.Port
                                $stats.NakSent++
                                Write-DhcpLog -Level INFO -LogFile $LogFile -Message ("  -> sent NAK to {0}:{1}" -f $nakDest.Address, $nakDest.Port)
                            }
                            catch {
                                $stats.Errors++
                                Write-DhcpLog -Level WARN -LogFile $LogFile -Message "Failed to send NAK to $($request.ClientMac): $_"
                            }
                        }
                    }
                }
            }

            if ($StatusFile) {
                try { Save-DhcpStatus -Scopes $Scopes -Stats $stats -Path $StatusFile }
                catch { Write-DhcpLog -Level WARN -LogFile $LogFile -Message "Failed to save status: $_" }
            }
        }
    }
    finally {
        [Console]::remove_CancelKeyPress($cancelHandler)
        foreach ($config in $Scopes) {
            if ($config.LeaseFile) {
                try { Save-DhcpLeases -Config $config -Path $config.LeaseFile }
                catch { Write-DhcpLog -Level WARN -LogFile $LogFile -Message "Failed to save leases on shutdown: $_" }
            }
        }
        if ($StatusFile) {
            try { Save-DhcpStatus -Scopes $Scopes -Stats $stats -Path $StatusFile }
            catch { Write-DhcpLog -Level WARN -LogFile $LogFile -Message "Failed to save status on shutdown: $_" }
        }
        Write-DhcpLog -Level INFO -LogFile $LogFile -Message ("Stopped. Stats: received={0}, discover={1}, request={2}, offer={3}, ack={4}, nak={5}, decline={6}, release={7}, errors={8}" -f `
                $stats.PacketsReceived, $stats.Discover, $stats.Request, $stats.OfferSent, $stats.AckSent, $stats.NakSent, $stats.Decline, $stats.Release, $stats.Errors)
        $udp.Close()
    }
}

# ----------------------------------------------------------------------------
# Entry point (skipped when the file is dot-sourced, e.g. by the test suite)
# ----------------------------------------------------------------------------

if ($MyInvocation.InvocationName -ne '.') {
    if ($configFile) {
        $scopes = Read-DhcpServerConfigFile -Path $configFile
    }
    else {
        $missing = foreach ($name in 'clientIPAddresses', 'subnetMask', 'defaultGatewayAddress', 'dnsServerAddress') {
            if ([string]::IsNullOrEmpty((Get-Variable -Name $name -ValueOnly))) { "-$name" }
        }
        if ($missing) {
            throw "Missing required parameter(s): $($missing -join ', '). See the usage block at the top of this script."
        }

        $scopes = @(New-DhcpServerConfig `
                -ClientIPAddresses $clientIPAddresses `
                -SubnetMask $subnetMask `
                -Router $defaultGatewayAddress `
                -DnsServer $dnsServerAddress `
                -DomainName $domainName `
                -ServerIdentifier $serverIdentifier `
                -NetBIOSNameServer $netbiosNameServer `
                -LeaseTimeSeconds $leaseTimeSeconds `
                -OfferTimeoutSeconds $offerTimeoutSeconds `
                -LeaseFile $leaseFile `
                -StaticLeases $staticLeases `
                -ExcludeAddresses $excludeAddresses `
                -ConflictDetection:$conflictDetection `
                -CustomOptions $customOptions `
                -NextServer $nextServer `
                -BootFile $bootFile `
                -TftpServerName $tftpServerName)
    }

    Start-DhcpServer -Scopes $scopes -NoReply:$noreplymode -LogFile $logFile -StatusFile $statusFile
}
