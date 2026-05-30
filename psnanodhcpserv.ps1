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
        [int]$LeaseTimeSeconds = 86400
    )

    $range = Get-IPRange $ClientIPAddresses
    [void](ConvertTo-IPv4Octets $SubnetMask)
    [void](ConvertTo-IPv4Octets $Router)
    [void](ConvertTo-IPv4Octets $DnsServer)

    if ([string]::IsNullOrEmpty($ServerIdentifier)) {
        # Without an explicit identifier, fall back to the gateway address, which
        # in small rescue setups is usually the machine running this server.
        $ServerIdentifier = $Router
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

    return [PSCustomObject]@{
        RangeStart        = $range.Start
        RangeEnd          = $range.End
        SubnetMask        = $SubnetMask
        Router            = $Router
        DnsServer         = $DnsServer
        DomainName        = $DomainName
        ServerIdentifier  = $ServerIdentifier
        NetBIOSNameServer = $NetBIOSNameServer
        LeaseTimeSeconds  = $LeaseTimeSeconds
        Leases            = @{}
        LeaseExpiresAtUtc = @{}
        DeclinedAddresses = @{}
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

    foreach ($mac in @($Config.LeaseExpiresAtUtc.Keys)) {
        if ($Config.LeaseExpiresAtUtc[$mac] -le $NowUtc) {
            $Config.LeaseExpiresAtUtc.Remove($mac)
            $Config.Leases.Remove($mac)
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
        Return an address for the given client. A MAC that already holds a lease
        receives the same address again; otherwise the lowest free address in the
        configured range is allocated and recorded. Throws when the pool is empty.
    #>
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][psobject]$Config,
        [Parameter(Mandatory)][string]$ClientMac,
        [string]$PreferredIP,
        [datetime]$NowUtc = (Get-Date).ToUniversalTime()
    )

    Remove-ExpiredDhcpState -Config $Config -NowUtc $NowUtc

    $mac = $ClientMac.ToLower()
    if ($Config.Leases.ContainsKey($mac)) {
        if (-not [string]::IsNullOrEmpty($PreferredIP) -and $Config.Leases[$mac] -ne $PreferredIP) {
            throw "Client already has a different lease: $($Config.Leases[$mac])"
        }
        return $Config.Leases[$mac]
    }

    $used = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($ip in $Config.Leases.Values) { [void]$used.Add($ip) }
    foreach ($ip in $Config.DeclinedAddresses.Keys) { [void]$used.Add($ip) }

    if (-not [string]::IsNullOrEmpty($PreferredIP)) {
        [void](ConvertTo-IPv4Octets $PreferredIP)
        if (-not (Test-IPInRange -Config $Config -IPAddress $PreferredIP)) {
            throw "Requested IP address is outside the configured range: $PreferredIP"
        }
        if ($used.Contains($PreferredIP)) {
            throw "Requested IP address is not available: $PreferredIP"
        }

        $Config.Leases[$mac] = $PreferredIP
        $Config.LeaseExpiresAtUtc[$mac] = $NowUtc.AddSeconds($Config.LeaseTimeSeconds)
        return $PreferredIP
    }

    for ($value = $Config.RangeStart; $value -le $Config.RangeEnd; $value++) {
        $ipStr = ConvertFrom-UInt32IP $value
        if (-not $used.Contains($ipStr)) {
            $Config.Leases[$mac] = $ipStr
            $Config.LeaseExpiresAtUtc[$mac] = $NowUtc.AddSeconds($Config.LeaseTimeSeconds)
            return $ipStr
        }
        if ($value -eq [uint32]::MaxValue) { break } # guard against $value++ wrap-around
    }

    throw "No leasable IP address available in the configured range."
}

function Remove-DhcpLease {
    param(
        [Parameter(Mandatory)][psobject]$Config,
        [Parameter(Mandatory)][string]$ClientMac
    )

    $mac = $ClientMac.ToLower()
    $Config.Leases.Remove($mac)
    $Config.LeaseExpiresAtUtc.Remove($mac)
}

function Add-DhcpDecline {
    param(
        [Parameter(Mandatory)][psobject]$Config,
        [Parameter(Mandatory)][psobject]$Request,
        [datetime]$NowUtc = (Get-Date).ToUniversalTime()
    )

    $mac = $Request.ClientMac.ToLower()
    $declinedIP = $Request.RequestedIP
    if ([string]::IsNullOrEmpty($declinedIP) -and $Config.Leases.ContainsKey($mac)) {
        $declinedIP = $Config.Leases[$mac]
    }

    Remove-DhcpLease -Config $Config -ClientMac $Request.ClientMac
    if (-not [string]::IsNullOrEmpty($declinedIP) -and (Test-IPInRange -Config $Config -IPAddress $declinedIP)) {
        $Config.DeclinedAddresses[$declinedIP] = $NowUtc.AddSeconds($Config.LeaseTimeSeconds)
    }
}

# ----------------------------------------------------------------------------
# DHCP option encoding (pure)
# ----------------------------------------------------------------------------

function New-DhcpOption {
    <#
        Encode a single DHCP option as bytes: code, length, value...
        Supported codes: 1/3/6/44/54 (IPv4), 15 (ASCII), 51 (lease time, uint32),
        53 (message type, single byte).
    #>
    [OutputType([byte[]])]
    param(
        [Parameter(Mandatory)][int]$Code,
        [Parameter(Mandatory)]$Value
    )

    switch ($Code) {
        { $_ -in 1, 3, 6, 44, 54 } { $data = [byte[]](ConvertTo-IPv4Octets $Value); break }
        15 { $data = [System.Text.Encoding]::ASCII.GetBytes([string]$Value); break }
        51 {
            $seconds = [uint32]$Value
            $data = [byte[]]@(
                [byte](($seconds -shr 24) -band 0xFF),
                [byte](($seconds -shr 16) -band 0xFF),
                [byte](($seconds -shr 8) -band 0xFF),
                [byte]($seconds -band 0xFF)
            )
            break
        }
        53 { $data = [byte[]]@([byte][int]$Value); break }
        default { throw "Unsupported DHCP option code: $Code" }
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
        Build a complete BOOTP/DHCP reply (OFFER, ACK, or NAK) for the parsed request.
        Returns a fixed-size byte[] ready to be broadcast.
    #>
    [OutputType([byte[]])]
    param(
        [Parameter(Mandatory)][psobject]$Config,
        [Parameter(Mandatory)][psobject]$Request,
        [Parameter(Mandatory)][ValidateSet('OFFER', 'ACK', 'NAK')][string]$MessageType,
        [string]$PreferredIP,
        [switch]$NoAddressLease
    )

    $packet = [byte[]]::new($script:PacketSize)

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
        $opts.AddRange([byte[]](New-DhcpOption -Code 1 -Value $Config.SubnetMask))        # subnet mask
        $opts.AddRange([byte[]](New-DhcpOption -Code 3 -Value $Config.Router))            # router
        $opts.AddRange([byte[]](New-DhcpOption -Code 6 -Value $Config.DnsServer))         # DNS
        $opts.AddRange([byte[]](New-DhcpOption -Code 15 -Value $Config.DomainName))       # domain name
        if ($Config.NetBIOSNameServer) {
            $opts.AddRange([byte[]](New-DhcpOption -Code 44 -Value $Config.NetBIOSNameServer))
        }
    }
    $opts.Add([byte]255) # end marker

    if (240 + $opts.Count -gt $script:PacketSize) { throw "DHCP options exceed packet size." }

    # --- BOOTP header ---
    $packet[0] = 2  # op = BOOTREPLY
    $packet[1] = 1  # htype = Ethernet
    $packet[2] = 6  # hlen
    $packet[3] = 0  # hops
    [Array]::Copy($Request.TransactionIdBytes, 0, $packet, 4, 4) # xid
    # secs(8-9), flags(10-11), ciaddr(12-15) stay zero

    if ($MessageType -ne 'NAK' -and -not $NoAddressLease) {
        $yiaddr = Get-LeasableIPAddress -Config $Config -ClientMac $Request.ClientMac -PreferredIP $PreferredIP
        $yiOctets = ConvertTo-IPv4Octets $yiaddr
        for ($i = 0; $i -lt 4; $i++) { $packet[16 + $i] = [byte]$yiOctets[$i] } # yiaddr
    }
    # siaddr(20-23), giaddr(24-27) stay zero

    $macBytes = ConvertFrom-HexString $Request.ClientMac
    [Array]::Copy($macBytes, 0, $packet, 28, 6) # chaddr
    # sname(44-107), file(108-235) stay zero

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
    $ciaddr = ConvertFrom-UInt32IP ([uint32]((([uint32]$Bytes[12]) -shl 24) -bor (([uint32]$Bytes[13]) -shl 16) -bor (([uint32]$Bytes[14]) -shl 8) -bor ([uint32]$Bytes[15])))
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

    return [PSCustomObject]@{
        MessageType        = $messageType
        MessageTypeName    = (Get-DhcpMessageTypeName $messageType)
        TransactionId      = $xid
        TransactionIdBytes = $xidBytes
        ClientMac          = $mac
        ClientIP           = $ciaddr
        RequestedIP        = $requestedIP
        ServerIdentifier   = $serverIdentifier
        Options            = $options
    }
}

function Get-DhcpResponseAction {
    [OutputType([psobject])]
    param(
        [Parameter(Mandatory)][psobject]$Config,
        [Parameter(Mandatory)][psobject]$Request
    )

    switch ($Request.MessageType) {
        1 {
            return [PSCustomObject]@{ Action = 'Reply'; ReplyType = 'OFFER'; PreferredIP = $null; NoAddressLease = $false; Reason = $null }
        }
        3 {
            if (-not [string]::IsNullOrEmpty($Request.ServerIdentifier) -and $Request.ServerIdentifier -ne $Config.ServerIdentifier) {
                return [PSCustomObject]@{ Action = 'Ignore'; ReplyType = $null; PreferredIP = $null; NoAddressLease = $true; Reason = 'request is for another DHCP server' }
            }

            $preferred = $Request.RequestedIP
            if ([string]::IsNullOrEmpty($preferred) -and $Request.ClientIP -ne '0.0.0.0') { $preferred = $Request.ClientIP }
            if (-not [string]::IsNullOrEmpty($preferred) -and -not (Test-IPInRange -Config $Config -IPAddress $preferred)) {
                return [PSCustomObject]@{ Action = 'Reply'; ReplyType = 'NAK'; PreferredIP = $null; NoAddressLease = $true; Reason = 'requested address is outside the configured range' }
            }

            return [PSCustomObject]@{ Action = 'Reply'; ReplyType = 'ACK'; PreferredIP = $preferred; NoAddressLease = $false; Reason = $null }
        }
        4 {
            return [PSCustomObject]@{ Action = 'Decline'; ReplyType = $null; PreferredIP = $null; NoAddressLease = $true; Reason = 'client declined offered address' }
        }
        7 {
            return [PSCustomObject]@{ Action = 'Release'; ReplyType = $null; PreferredIP = $null; NoAddressLease = $true; Reason = 'client released address' }
        }
        8 {
            return [PSCustomObject]@{ Action = 'Reply'; ReplyType = 'ACK'; PreferredIP = $null; NoAddressLease = $true; Reason = 'inform does not allocate an address' }
        }
        default {
            return [PSCustomObject]@{ Action = 'Ignore'; ReplyType = $null; PreferredIP = $null; NoAddressLease = $true; Reason = 'unsupported message type' }
        }
    }
}

# ----------------------------------------------------------------------------
# Socket I/O & server loop (thin wrappers around the pure logic above)
# ----------------------------------------------------------------------------

function Send-DhcpBroadcast {
    param(
        [Parameter(Mandatory)][System.Net.Sockets.UdpClient]$UdpClient,
        [Parameter(Mandatory)][byte[]]$Bytes
    )
    $endpoint = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Broadcast, 68)
    [void]$UdpClient.Send($Bytes, $Bytes.Length, $endpoint)
}

function Start-DhcpServer {
    param(
        [Parameter(Mandatory)][psobject]$Config,
        [switch]$NoReply
    )

    $port = 67
    $udp = [System.Net.Sockets.UdpClient]::new($port)
    $udp.EnableBroadcast = $true

    Write-Host "PSNanoDHCPServ listening on UDP/$port"
    Write-Host ("  Range  : {0} - {1}" -f (ConvertFrom-UInt32IP $Config.RangeStart), (ConvertFrom-UInt32IP $Config.RangeEnd))
    Write-Host ("  Mask   : {0}" -f $Config.SubnetMask)
    Write-Host ("  Router : {0}" -f $Config.Router)
    Write-Host ("  DNS    : {0}" -f $Config.DnsServer)
    if ($NoReply) { Write-Host "  Mode   : no-reply (listening only)" }

    try {
        while ($true) {
            $remote = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Any, 0)
            $data = $udp.Receive([ref]$remote)

            try { $request = Read-DhcpPacket -Bytes $data }
            catch { Write-Warning "Ignoring packet from $($remote.Address): $_"; continue }

            Write-Host ("Received {0} (xid={1}) from {2}" -f $request.MessageTypeName, $request.TransactionId, $request.ClientMac)

            $action = Get-DhcpResponseAction -Config $Config -Request $request
            switch ($action.Action) {
                'Ignore' {
                    Write-Host "  -> no reply: $($action.Reason)"
                    continue
                }
                'Decline' {
                    Add-DhcpDecline -Config $Config -Request $request
                    Write-Host "  -> recorded decline"
                    continue
                }
                'Release' {
                    Remove-DhcpLease -Config $Config -ClientMac $request.ClientMac
                    Write-Host "  -> released lease"
                    continue
                }
            }

            if ($NoReply) { Write-Host "  -> no-reply mode, not sending $($action.ReplyType)"; continue }

            try {
                $reply = New-DhcpReplyPacket `
                    -Config $Config `
                    -Request $request `
                    -MessageType $action.ReplyType `
                    -PreferredIP $action.PreferredIP `
                    -NoAddressLease:$action.NoAddressLease
                Send-DhcpBroadcast -UdpClient $udp -Bytes $reply
                if ($action.NoAddressLease -or $action.ReplyType -eq 'NAK') {
                    Write-Host ("  -> sent {0}" -f $action.ReplyType)
                }
                else {
                    Write-Host ("  -> sent {0}, yiaddr={1}" -f $action.ReplyType, $Config.Leases[$request.ClientMac.ToLower()])
                }
            }
            catch {
                Write-Warning "Failed to send $($action.ReplyType) to $($request.ClientMac): $_"
                if ($action.ReplyType -eq 'ACK') {
                    try {
                        $nak = New-DhcpReplyPacket -Config $Config -Request $request -MessageType 'NAK' -NoAddressLease
                        Send-DhcpBroadcast -UdpClient $udp -Bytes $nak
                        Write-Host "  -> sent NAK"
                    }
                    catch {
                        Write-Warning "Failed to send NAK to $($request.ClientMac): $_"
                    }
                }
            }
        }
    }
    finally {
        $udp.Close()
    }
}

# ----------------------------------------------------------------------------
# Entry point (skipped when the file is dot-sourced, e.g. by the test suite)
# ----------------------------------------------------------------------------

if ($MyInvocation.InvocationName -ne '.') {
    $missing = foreach ($name in 'clientIPAddresses', 'subnetMask', 'defaultGatewayAddress', 'dnsServerAddress') {
        if ([string]::IsNullOrEmpty((Get-Variable -Name $name -ValueOnly))) { "-$name" }
    }
    if ($missing) {
        throw "Missing required parameter(s): $($missing -join ', '). See the usage block at the top of this script."
    }

    $config = New-DhcpServerConfig `
        -ClientIPAddresses $clientIPAddresses `
        -SubnetMask $subnetMask `
        -Router $defaultGatewayAddress `
        -DnsServer $dnsServerAddress `
        -DomainName $domainName `
        -ServerIdentifier $serverIdentifier `
        -NetBIOSNameServer $netbiosNameServer `
        -LeaseTimeSeconds $leaseTimeSeconds

    Start-DhcpServer -Config $config -NoReply:$noreplymode
}
