#requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
<#
    Pester tests for PSNanoDHCPServ.

    The script under test is dot-sourced so only its function definitions load;
    the entry-point block at the bottom of the script is skipped because
    $MyInvocation.InvocationName is '.' when dot-sourcing.
#>

BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'psnanodhcpserv.ps1')

    # Build a minimal BOOTP/DHCP request packet for round-trip testing.
    function New-TestRequestPacket {
        param(
            [int]$MessageType,                 # 1 = DISCOVER, 3 = REQUEST, ...
            [string]$Mac = 'aabbccddeeff',
            [byte[]]$Xid = @(0x12, 0x34, 0x56, 0x78),
            [string]$RequestedIP,
            [string]$ServerIdentifier,
            [string]$ClientIP,
            [string]$ClientId,                 # option 61, hex string
            [string]$RelayIP,                  # giaddr
            [switch]$BroadcastFlag,
            [int[]]$ParameterRequestList,      # option 55
            [int]$MaxMessageSize               # option 57
        )
        $p = [byte[]]::new(300)
        $p[0] = 1   # op = BOOTREQUEST
        $p[1] = 1   # htype = Ethernet
        $p[2] = 6   # hlen
        [Array]::Copy($Xid, 0, $p, 4, 4)
        if ($BroadcastFlag) { $p[10] = 0x80 }
        if ($ClientIP) {
            $o = ConvertTo-IPv4Octets $ClientIP
            for ($i = 0; $i -lt 4; $i++) { $p[12 + $i] = [byte]$o[$i] }
        }
        if ($RelayIP) {
            $o = ConvertTo-IPv4Octets $RelayIP
            for ($i = 0; $i -lt 4; $i++) { $p[24 + $i] = [byte]$o[$i] }
        }
        $macBytes = ConvertFrom-HexString $Mac
        [Array]::Copy($macBytes, 0, $p, 28, 6)
        # magic cookie
        $p[236] = 0x63; $p[237] = 0x82; $p[238] = 0x53; $p[239] = 0x63
        $pos = 240
        $opt53 = [byte[]](New-DhcpOption -Code 53 -Value $MessageType)
        [Array]::Copy($opt53, 0, $p, $pos, $opt53.Length); $pos += $opt53.Length
        if ($RequestedIP) {
            $o = ConvertTo-IPv4Octets $RequestedIP
            $p[$pos] = 50; $p[$pos + 1] = 4
            for ($i = 0; $i -lt 4; $i++) { $p[$pos + 2 + $i] = [byte]$o[$i] }
            $pos += 6
        }
        if ($ServerIdentifier) {
            $o = ConvertTo-IPv4Octets $ServerIdentifier
            $p[$pos] = 54; $p[$pos + 1] = 4
            for ($i = 0; $i -lt 4; $i++) { $p[$pos + 2 + $i] = [byte]$o[$i] }
            $pos += 6
        }
        if ($ClientId) {
            $idBytes = ConvertFrom-HexString $ClientId
            $p[$pos] = 61; $p[$pos + 1] = [byte]$idBytes.Length
            [Array]::Copy($idBytes, 0, $p, $pos + 2, $idBytes.Length)
            $pos += 2 + $idBytes.Length
        }
        if ($ParameterRequestList) {
            $p[$pos] = 55; $p[$pos + 1] = [byte]$ParameterRequestList.Count
            for ($i = 0; $i -lt $ParameterRequestList.Count; $i++) { $p[$pos + 2 + $i] = [byte]$ParameterRequestList[$i] }
            $pos += 2 + $ParameterRequestList.Count
        }
        if ($MaxMessageSize) {
            $p[$pos] = 57; $p[$pos + 1] = 2
            $p[$pos + 2] = [byte](($MaxMessageSize -shr 8) -band 0xFF)
            $p[$pos + 3] = [byte]($MaxMessageSize -band 0xFF)
            $pos += 4
        }
        $p[$pos] = 255 # end
        return , $p
    }

    # Read an IPv4 option value (4 bytes) from a parsed packet as a dotted string.
    function Get-IPOption {
        param($Packet, [int]$Code)
        $v = $Packet.Options[$Code]
        return ('{0}.{1}.{2}.{3}' -f $v[0], $v[1], $v[2], $v[3])
    }

    # Read yiaddr (offered address) directly from a raw reply packet.
    function Get-Yiaddr {
        param([byte[]]$Bytes)
        return ('{0}.{1}.{2}.{3}' -f $Bytes[16], $Bytes[17], $Bytes[18], $Bytes[19])
    }

    # Walk the option TLVs of a raw packet and return the codes in wire order.
    function Get-OptionCodeSequence {
        param([byte[]]$Bytes)
        $codes = [System.Collections.Generic.List[int]]::new()
        $pos = 240
        while ($pos -lt $Bytes.Length) {
            $code = $Bytes[$pos]
            if ($code -eq 255) { break }
            if ($code -eq 0) { $pos++; continue }
            $codes.Add([int]$code)
            $pos += 2 + $Bytes[$pos + 1]
        }
        return , $codes.ToArray()
    }
}

Describe 'IPv4 helpers' {
    It 'parses a valid address into octets' {
        (ConvertTo-IPv4Octets '192.168.1.10') -join '.' | Should -Be '192.168.1.10'
    }

    It 'round-trips through uint32' {
        $u = ConvertTo-UInt32IP '10.0.0.255'
        ConvertFrom-UInt32IP $u | Should -Be '10.0.0.255'
    }

    It 'orders addresses numerically as uint32' {
        (ConvertTo-UInt32IP '192.168.1.1') | Should -BeLessThan (ConvertTo-UInt32IP '192.168.1.2')
    }

    It 'decodes a hex MAC string to bytes' {
        (ConvertFrom-HexString 'aabbccddeeff') -join ',' | Should -Be '170,187,204,221,238,255'
    }

    It 'validates good and rejects bad addresses' {
        Test-IPv4String '255.255.255.0' | Should -BeTrue
        Test-IPv4String '256.0.0.1'     | Should -BeFalse
        Test-IPv4String '1.2.3'         | Should -BeFalse
        Test-IPv4String 'abc'           | Should -BeFalse
    }

    It 'throws on out-of-range octets' {
        { ConvertTo-IPv4Octets '192.168.1.300' } | Should -Throw
    }
}

Describe 'Get-IPRange' {
    It 'parses an inclusive range' {
        $r = Get-IPRange '192.168.1.1-192.168.1.5'
        $r.Start | Should -Be (ConvertTo-UInt32IP '192.168.1.1')
        $r.End   | Should -Be (ConvertTo-UInt32IP '192.168.1.5')
    }

    It 'parses a single address as a degenerate range' {
        $r = Get-IPRange '192.168.1.7'
        $r.Start | Should -Be $r.End
        $r.Start | Should -Be (ConvertTo-UInt32IP '192.168.1.7')
    }

    It 'throws when start is greater than end' {
        { Get-IPRange '192.168.1.5-192.168.1.1' } | Should -Throw
    }

    It 'throws on a malformed spec' {
        { Get-IPRange '192.168.1.1-' } | Should -Throw
    }
}

Describe 'New-DhcpServerConfig' {
    It 'keeps the supplied option values' {
        $c = New-DhcpServerConfig -ClientIPAddresses '192.168.1.10-192.168.1.20' `
            -SubnetMask '255.255.255.0' -Router '192.168.1.1' -DnsServer '8.8.8.8' `
            -DomainName 'example.test' -ServerIdentifier '192.168.1.2' -LeaseTimeSeconds 3600
        $c.SubnetMask       | Should -Be '255.255.255.0'
        $c.Router           | Should -Be '192.168.1.1'
        $c.DnsServer        | Should -Be '8.8.8.8'
        $c.DomainName       | Should -Be 'example.test'
        $c.ServerIdentifier | Should -Be '192.168.1.2'
        $c.LeaseTimeSeconds | Should -Be 3600
    }

    It 'defaults the server identifier to the router' {
        $c = New-DhcpServerConfig -ClientIPAddresses '192.168.1.10' `
            -SubnetMask '255.255.255.0' -Router '192.168.1.254' -DnsServer '8.8.8.8'
        $c.ServerIdentifier | Should -Be '192.168.1.254'
    }

    It 'rejects an invalid subnet mask' {
        { New-DhcpServerConfig -ClientIPAddresses '192.168.1.10' -SubnetMask 'nope' `
                -Router '192.168.1.1' -DnsServer '8.8.8.8' } | Should -Throw
    }
}

Describe 'Get-LeasableIPAddress' {
    BeforeEach {
        $script:cfg = New-DhcpServerConfig -ClientIPAddresses '192.168.1.10-192.168.1.12' `
            -SubnetMask '255.255.255.0' -Router '192.168.1.1' -DnsServer '8.8.8.8'
    }

    It 'allocates the lowest free address first' {
        Get-LeasableIPAddress -Config $cfg -ClientKey '001122334455' | Should -Be '192.168.1.10'
    }

    It 'returns the same address for a repeated MAC' {
        $first = Get-LeasableIPAddress -Config $cfg -ClientKey '001122334455'
        $again = Get-LeasableIPAddress -Config $cfg -ClientKey '001122334455'
        $again | Should -Be $first
    }

    It 'gives different addresses to different MACs' {
        $a = Get-LeasableIPAddress -Config $cfg -ClientKey 'aaaaaaaaaaaa'
        $b = Get-LeasableIPAddress -Config $cfg -ClientKey 'bbbbbbbbbbbb'
        $a | Should -Not -Be $b
    }

    It 'is case-insensitive on the MAC key' {
        $lower = Get-LeasableIPAddress -Config $cfg -ClientKey 'aabbccddeeff'
        $upper = Get-LeasableIPAddress -Config $cfg -ClientKey 'AABBCCDDEEFF'
        $upper | Should -Be $lower
    }

    It 'throws when the pool is exhausted' {
        Get-LeasableIPAddress -Config $cfg -ClientKey '111111111111' | Out-Null
        Get-LeasableIPAddress -Config $cfg -ClientKey '222222222222' | Out-Null
        Get-LeasableIPAddress -Config $cfg -ClientKey '333333333333' | Out-Null
        { Get-LeasableIPAddress -Config $cfg -ClientKey '444444444444' } | Should -Throw
    }
}

Describe 'New-DhcpOption' {
    It 'encodes an IPv4 option as code,len,4 bytes' {
        (New-DhcpOption -Code 1 -Value '255.255.255.0') -join ',' | Should -Be '1,4,255,255,255,0'
    }

    It 'encodes the lease time (86400s) as 0x00015180' {
        (New-DhcpOption -Code 51 -Value 86400) -join ',' | Should -Be '51,4,0,1,81,128'
    }

    It 'encodes the DHCP message type as a single byte' {
        (New-DhcpOption -Code 53 -Value 2) -join ',' | Should -Be '53,1,2'
    }

    It 'encodes a domain name as ASCII' {
        (New-DhcpOption -Code 15 -Value 'lan') -join ',' | Should -Be '15,3,108,97,110'
    }

    It 'throws on an unsupported option code' {
        { New-DhcpOption -Code 99 -Value 'x' } | Should -Throw
    }
}

Describe 'Read-DhcpPacket' {
    It 'extracts message type, xid and MAC' {
        $bytes = New-TestRequestPacket -MessageType 1 -Mac 'aabbccddeeff' -Xid @(0xde, 0xad, 0xbe, 0xef)
        $p = Read-DhcpPacket -Bytes $bytes
        $p.MessageType     | Should -Be 1
        $p.MessageTypeName | Should -Be 'DHCPDISCOVER'
        $p.TransactionId   | Should -Be 'deadbeef'
        $p.ClientMac       | Should -Be 'aabbccddeeff'
    }

    It 'extracts the requested IP option (50)' {
        $bytes = New-TestRequestPacket -MessageType 3 -RequestedIP '192.168.1.15'
        (Read-DhcpPacket -Bytes $bytes).RequestedIP | Should -Be '192.168.1.15'
    }

    It 'extracts the server identifier option (54)' {
        $bytes = New-TestRequestPacket -MessageType 3 -ServerIdentifier '192.168.1.2'
        (Read-DhcpPacket -Bytes $bytes).ServerIdentifier | Should -Be '192.168.1.2'
    }

    It 'throws on a too-short packet' {
        { Read-DhcpPacket -Bytes ([byte[]]::new(100)) } | Should -Throw
    }

    It 'throws on a bad magic cookie' {
        $bytes = New-TestRequestPacket -MessageType 1
        $bytes[236] = 0x00
        { Read-DhcpPacket -Bytes $bytes } | Should -Throw
    }
}

Describe 'DISCOVER -> OFFER round-trip' {
    BeforeAll {
        $script:config = New-DhcpServerConfig -ClientIPAddresses '192.168.1.100-192.168.1.110' `
            -SubnetMask '255.255.255.0' -Router '192.168.1.1' -DnsServer '8.8.4.4' `
            -DomainName 'lan' -ServerIdentifier '192.168.1.2' -NetBIOSNameServer '192.168.1.3'

        $discover = New-TestRequestPacket -MessageType 1 -Mac '00aa11bb22cc' -Xid @(0x01, 0x02, 0x03, 0x04)
        $script:request = Read-DhcpPacket -Bytes $discover
        $script:offerBytes = New-DhcpReplyPacket -Config $config -Request $request -MessageType 'OFFER'
        $script:offer = Read-DhcpPacket -Bytes $offerBytes
    }

    It 'replies with a BOOTREPLY opcode' {
        $offerBytes[0] | Should -Be 2
    }

    It 'is a DHCPOFFER message' {
        $offer.MessageType | Should -Be 2
        $offer.MessageTypeName | Should -Be 'DHCPOFFER'
    }

    It 'echoes the client xid and MAC' {
        $offer.TransactionId | Should -Be '01020304'
        $offer.ClientMac     | Should -Be '00aa11bb22cc'
    }

    It 'assigns yiaddr inside the configured range' {
        $yi = ConvertTo-UInt32IP (Get-Yiaddr $offerBytes)
        $yi | Should -BeGreaterOrEqual $config.RangeStart
        $yi | Should -BeLessOrEqual $config.RangeEnd
    }

    It 'carries the configured network options' {
        Get-IPOption $offer 1  | Should -Be '255.255.255.0'   # subnet
        Get-IPOption $offer 3  | Should -Be '192.168.1.1'     # router
        Get-IPOption $offer 6  | Should -Be '8.8.4.4'         # DNS
        Get-IPOption $offer 54 | Should -Be '192.168.1.2'     # server identifier
        Get-IPOption $offer 44 | Should -Be '192.168.1.3'     # NetBIOS
    }

    It 'carries the lease time and domain name' {
        ($offer.Options[51] -join ',') | Should -Be '0,1,81,128'
        [System.Text.Encoding]::ASCII.GetString($offer.Options[15]) | Should -Be 'lan'
    }
}

Describe 'REQUEST -> ACK round-trip' {
    It 'replies with a DHCPACK that reuses the offered address' {
        $config = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50-10.0.0.60' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1'

        # DISCOVER first so the MAC gets a lease, then REQUEST must reuse it.
        $discover = New-TestRequestPacket -MessageType 1 -Mac 'deadbeef0001'
        $offerBytes = New-DhcpReplyPacket -Config $config -Request (Read-DhcpPacket -Bytes $discover) -MessageType 'OFFER'
        $offeredIP = Get-Yiaddr $offerBytes

        $requestPkt = New-TestRequestPacket -MessageType 3 -Mac 'deadbeef0001'
        $ackBytes = New-DhcpReplyPacket -Config $config -Request (Read-DhcpPacket -Bytes $requestPkt) -MessageType 'ACK'
        $ack = Read-DhcpPacket -Bytes $ackBytes

        $ack.MessageType | Should -Be 5            # DHCPACK
        $offeredIP | Should -Be '10.0.0.50'        # lowest free address
        Get-Yiaddr $ackBytes | Should -Be $offeredIP
    }

    It 'honors the requested IP option when it is available' {
        $config = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50-10.0.0.60' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1'

        # SELECTING-state request: requested IP plus our server identifier.
        $request = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 3 `
                -Mac 'deadbeef0002' -RequestedIP '10.0.0.55' -ServerIdentifier '10.0.0.1')
        $action = Get-DhcpResponseAction -Config $config -Request $request
        $ackBytes = New-DhcpReplyPacket -Config $config -Request $request `
            -MessageType $action.ReplyType -PreferredIP $action.PreferredIP `
            -NoAddressLease:$action.NoAddressLease

        $action.ReplyType | Should -Be 'ACK'
        Get-Yiaddr $ackBytes | Should -Be '10.0.0.55'
        $config.Leases['deadbeef0002'] | Should -Be '10.0.0.55'
    }

    It 'forgets the offer when the client selects another DHCP server' {
        $config = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50-10.0.0.60' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1' `
            -ServerIdentifier '10.0.0.1'

        $request = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 3 `
                -RequestedIP '10.0.0.55' -ServerIdentifier '10.0.0.254')
        $action = Get-DhcpResponseAction -Config $config -Request $request

        $action.Action | Should -Be 'Forget'
        $config.Leases.Count | Should -Be 0
    }

    It 'returns NAK for a requested IP outside the configured range' {
        $config = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50-10.0.0.60' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1'

        $request = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 3 -RequestedIP '10.0.1.55')
        $action = Get-DhcpResponseAction -Config $config -Request $request
        $nakBytes = New-DhcpReplyPacket -Config $config -Request $request -MessageType $action.ReplyType -NoAddressLease
        $nak = Read-DhcpPacket -Bytes $nakBytes

        $action.ReplyType | Should -Be 'NAK'
        $nak.MessageType | Should -Be 6
        Get-Yiaddr $nakBytes | Should -Be '0.0.0.0'
        $config.Leases.Count | Should -Be 0
    }
}

Describe 'INFORM -> ACK behavior' {
    It 'does not allocate a lease or set yiaddr' {
        $config = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50-10.0.0.60' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1'

        $request = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 8 `
                -Mac 'deadbeef0003' -ClientIP '10.0.0.99')
        $action = Get-DhcpResponseAction -Config $config -Request $request
        $ackBytes = New-DhcpReplyPacket -Config $config -Request $request `
            -MessageType $action.ReplyType -NoAddressLease:$action.NoAddressLease

        $action.ReplyType | Should -Be 'ACK'
        $action.NoAddressLease | Should -BeTrue
        Get-Yiaddr $ackBytes | Should -Be '0.0.0.0'
        $config.Leases.Count | Should -Be 0
    }
}

Describe 'Lease lifecycle and reply failures' {
    It 'does not mutate leases when option encoding fails' {
        $config = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50-10.0.0.60' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1' `
            -DomainName ('a' * 256)

        $request = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1 -Mac 'deadbeef0004')

        { New-DhcpReplyPacket -Config $config -Request $request -MessageType 'OFFER' } | Should -Throw
        $config.Leases.Count | Should -Be 0
    }

    It 'releases a lease on DHCPRELEASE' {
        $config = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50-10.0.0.60' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1'
        Get-LeasableIPAddress -Config $config -ClientKey 'deadbeef0005' | Should -Be '10.0.0.50'

        $request = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 7 -Mac 'deadbeef0005')
        $action = Get-DhcpResponseAction -Config $config -Request $request
        Remove-DhcpLease -Config $config -ClientKey $request.LeaseKey

        $action.Action | Should -Be 'Release'
        $config.Leases.Count | Should -Be 0
    }

    It 'marks a declined address unavailable for future offers' {
        $config = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50-10.0.0.51' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1'
        Get-LeasableIPAddress -Config $config -ClientKey 'deadbeef0006' | Should -Be '10.0.0.50'

        $decline = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 4 `
                -Mac 'deadbeef0006' -RequestedIP '10.0.0.50')
        Add-DhcpDecline -Config $config -Request $decline

        $config.Leases.Count | Should -Be 0
        Get-LeasableIPAddress -Config $config -ClientKey 'deadbeef0007' | Should -Be '10.0.0.51'
    }

    It 'expires leases after LeaseTimeSeconds' {
        $config = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1' `
            -LeaseTimeSeconds 1
        $now = [datetime]'2026-05-30T00:00:00Z'

        Get-LeasableIPAddress -Config $config -ClientKey 'deadbeef0008' -NowUtc $now | Should -Be '10.0.0.50'
        Get-LeasableIPAddress -Config $config -ClientKey 'deadbeef0009' -NowUtc $now.AddSeconds(2) | Should -Be '10.0.0.50'
    }

    It 'extends the lease expiry when the same client re-requests' {
        $config = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1' `
            -LeaseTimeSeconds 100
        $now = [datetime]'2026-05-30T00:00:00Z'

        Get-LeasableIPAddress -Config $config -ClientKey 'deadbeef000a' -NowUtc $now | Out-Null
        Get-LeasableIPAddress -Config $config -ClientKey 'deadbeef000a' -NowUtc $now.AddSeconds(50) | Out-Null
        $config.LeaseExpiresAtUtc['deadbeef000a'] | Should -Be $now.AddSeconds(150)
    }
}

Describe 'Client identifier (option 61)' {
    BeforeEach {
        $script:cfg = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50-10.0.0.60' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1'
    }

    It 'uses the client identifier as the lease key when present' {
        $p = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1 -Mac 'aabbccddeeff' -ClientId '01aabbccddeeff')
        $p.ClientId | Should -Be '01aabbccddeeff'
        $p.LeaseKey | Should -Be '01aabbccddeeff'
        $p.ClientMac | Should -Be 'aabbccddeeff'
    }

    It 'falls back to the MAC as the lease key without option 61' {
        $p = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1 -Mac 'aabbccddeeff')
        $p.ClientId | Should -BeNullOrEmpty
        $p.LeaseKey | Should -Be 'aabbccddeeff'
    }

    It 'gives the same address to the same client id on different MACs' {
        $r1 = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1 -Mac 'aaaaaaaaaaaa' -ClientId '01deadbeef01')
        $r2 = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1 -Mac 'bbbbbbbbbbbb' -ClientId '01deadbeef01')
        $ip1 = Get-Yiaddr (New-DhcpReplyPacket -Config $cfg -Request $r1 -MessageType 'OFFER')
        $ip2 = Get-Yiaddr (New-DhcpReplyPacket -Config $cfg -Request $r2 -MessageType 'OFFER')
        $ip2 | Should -Be $ip1
    }

    It 'still writes the hardware MAC into chaddr of the reply' {
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1 -Mac 'aabbccddeeff' -ClientId '01deadbeef02')
        $reply = New-DhcpReplyPacket -Config $cfg -Request $r -MessageType 'OFFER'
        (Read-DhcpPacket -Bytes $reply).ClientMac | Should -Be 'aabbccddeeff'
    }
}

Describe 'Get-DhcpReplyDestination (RFC 2131 section 4.1)' {
    It 'unicasts to giaddr port 67 for relayed requests' {
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1 -RelayIP '10.0.0.254')
        $d = Get-DhcpReplyDestination -Request $r -ReplyType 'OFFER'
        $d.Address | Should -Be '10.0.0.254'
        $d.Port    | Should -Be 67
    }

    It 'unicasts an ACK to a non-zero ciaddr on port 68' {
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 8 -ClientIP '10.0.0.99')
        $d = Get-DhcpReplyDestination -Request $r -ReplyType 'ACK'
        $d.Address | Should -Be '10.0.0.99'
        $d.Port    | Should -Be 68
    }

    It 'always broadcasts a NAK to non-relayed clients' {
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 3 -ClientIP '10.0.0.99')
        $d = Get-DhcpReplyDestination -Request $r -ReplyType 'NAK'
        $d.Address | Should -Be '255.255.255.255'
        $d.Port    | Should -Be 68
    }

    It 'broadcasts when the client set the broadcast flag' {
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1 -BroadcastFlag)
        $d = Get-DhcpReplyDestination -Request $r -ReplyType 'OFFER'
        $d.Address | Should -Be '255.255.255.255'
        $d.Port    | Should -Be 68
    }

    It 'falls back to broadcast for a fresh client without ciaddr' {
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1)
        $d = Get-DhcpReplyDestination -Request $r -ReplyType 'OFFER'
        $d.Address | Should -Be '255.255.255.255'
        $d.Port    | Should -Be 68
    }
}

Describe 'Reply packet header fields' {
    BeforeEach {
        $script:cfg = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50-10.0.0.60' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1'
    }

    It 'copies the flags field from the request' {
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1 -BroadcastFlag)
        $reply = New-DhcpReplyPacket -Config $cfg -Request $r -MessageType 'OFFER'
        ($reply[10] -band 0x80) | Should -Be 0x80
    }

    It 'copies giaddr from the request' {
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1 -RelayIP '10.0.0.254')
        $reply = New-DhcpReplyPacket -Config $cfg -Request $r -MessageType 'OFFER'
        ('{0}.{1}.{2}.{3}' -f $reply[24], $reply[25], $reply[26], $reply[27]) | Should -Be '10.0.0.254'
    }

    It 'sets the broadcast bit on a relayed NAK' {
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 3 -RelayIP '10.0.0.254' -RequestedIP '10.0.1.5')
        $reply = New-DhcpReplyPacket -Config $cfg -Request $r -MessageType 'NAK' -NoAddressLease
        ($reply[10] -band 0x80) | Should -Be 0x80
    }

    It 'echoes ciaddr on an ACK' {
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 8 -ClientIP '10.0.0.99')
        $reply = New-DhcpReplyPacket -Config $cfg -Request $r -MessageType 'ACK' -NoAddressLease
        ('{0}.{1}.{2}.{3}' -f $reply[12], $reply[13], $reply[14], $reply[15]) | Should -Be '10.0.0.99'
    }
}

Describe 'REQUEST state machine (RFC 2131 section 4.3.2)' {
    BeforeEach {
        $script:cfg = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50-10.0.0.60' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1' `
            -ServerIdentifier '10.0.0.1'
    }

    It 'ACKs a SELECTING request aimed at this server' {
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 3 -RequestedIP '10.0.0.55' -ServerIdentifier '10.0.0.1')
        $a = Get-DhcpResponseAction -Config $cfg -Request $r
        $a.Action      | Should -Be 'Reply'
        $a.ReplyType   | Should -Be 'ACK'
        $a.PreferredIP | Should -Be '10.0.0.55'
        $a.State       | Should -Be 'SELECTING'
    }

    It 'stays silent for an INIT-REBOOT request from an unknown client' {
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 3 -RequestedIP '10.0.0.55')
        $a = Get-DhcpResponseAction -Config $cfg -Request $r
        $a.Action | Should -Be 'Ignore'
        $a.State  | Should -Be 'INIT-REBOOT'
    }

    It 'ACKs an INIT-REBOOT request that matches the recorded lease' {
        Get-LeasableIPAddress -Config $cfg -ClientKey 'aabbccddeeff' | Should -Be '10.0.0.50'
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 3 -Mac 'aabbccddeeff' -RequestedIP '10.0.0.50')
        $a = Get-DhcpResponseAction -Config $cfg -Request $r
        $a.ReplyType   | Should -Be 'ACK'
        $a.PreferredIP | Should -Be '10.0.0.50'
        $a.State       | Should -Be 'INIT-REBOOT'
    }

    It 'NAKs an INIT-REBOOT request that contradicts the recorded lease' {
        Get-LeasableIPAddress -Config $cfg -ClientKey 'aabbccddeeff' | Should -Be '10.0.0.50'
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 3 -Mac 'aabbccddeeff' -RequestedIP '10.0.0.51')
        (Get-DhcpResponseAction -Config $cfg -Request $r).ReplyType | Should -Be 'NAK'
    }

    It 'ACKs a RENEWING request whose ciaddr matches the lease' {
        Get-LeasableIPAddress -Config $cfg -ClientKey 'aabbccddeeff' | Should -Be '10.0.0.50'
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 3 -Mac 'aabbccddeeff' -ClientIP '10.0.0.50')
        $a = Get-DhcpResponseAction -Config $cfg -Request $r
        $a.ReplyType   | Should -Be 'ACK'
        $a.PreferredIP | Should -Be '10.0.0.50'
        $a.State       | Should -Be 'RENEWING/REBINDING'
    }

    It 'NAKs a RENEWING request whose ciaddr contradicts the lease' {
        Get-LeasableIPAddress -Config $cfg -ClientKey 'aabbccddeeff' | Should -Be '10.0.0.50'
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 3 -Mac 'aabbccddeeff' -ClientIP '10.0.0.51')
        (Get-DhcpResponseAction -Config $cfg -Request $r).ReplyType | Should -Be 'NAK'
    }

    It 'adopts an unknown renewing client whose ciaddr is inside the range' {
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 3 -Mac 'aabbccddeeff' -ClientIP '10.0.0.52')
        $a = Get-DhcpResponseAction -Config $cfg -Request $r
        $a.ReplyType   | Should -Be 'ACK'
        $a.PreferredIP | Should -Be '10.0.0.52'
    }

    It 'NAKs a renewing client whose ciaddr is outside the range' {
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 3 -Mac 'aabbccddeeff' -ClientIP '10.0.1.5')
        (Get-DhcpResponseAction -Config $cfg -Request $r).ReplyType | Should -Be 'NAK'
    }

    It 'ignores a malformed request from a client it does not know' {
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 3 -Mac 'aabbccddeeff')
        (Get-DhcpResponseAction -Config $cfg -Request $r).Action | Should -Be 'Ignore'
    }

    It 'leniently ACKs a malformed request from a client holding an offer' {
        $discover = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1 -Mac 'aabbccddeeff')
        New-DhcpReplyPacket -Config $cfg -Request $discover -MessageType 'OFFER' | Out-Null
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 3 -Mac 'aabbccddeeff')
        (Get-DhcpResponseAction -Config $cfg -Request $r).ReplyType | Should -Be 'ACK'
    }
}

Describe 'OFFER state lifecycle' {
    BeforeEach {
        $script:cfg = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50-10.0.0.60' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1'
    }

    It 'records an offer, not a lease, on DISCOVER' {
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1 -Mac 'aabbccddeeff')
        New-DhcpReplyPacket -Config $cfg -Request $r -MessageType 'OFFER' | Out-Null
        $cfg.Offers.Count | Should -Be 1
        $cfg.Leases.Count | Should -Be 0
    }

    It 'reserves the offered address against other clients' {
        $r1 = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1 -Mac 'aaaaaaaaaaaa')
        $r2 = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1 -Mac 'bbbbbbbbbbbb')
        $ip1 = Get-Yiaddr (New-DhcpReplyPacket -Config $cfg -Request $r1 -MessageType 'OFFER')
        $ip2 = Get-Yiaddr (New-DhcpReplyPacket -Config $cfg -Request $r2 -MessageType 'OFFER')
        $ip1 | Should -Not -Be $ip2
    }

    It 'repeats the same offer for a repeated DISCOVER' {
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1 -Mac 'aabbccddeeff')
        $ip1 = Get-Yiaddr (New-DhcpReplyPacket -Config $cfg -Request $r -MessageType 'OFFER')
        $ip2 = Get-Yiaddr (New-DhcpReplyPacket -Config $cfg -Request $r -MessageType 'OFFER')
        $ip2 | Should -Be $ip1
    }

    It 'promotes the offer to a lease on REQUEST' {
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1 -Mac 'aabbccddeeff')
        New-DhcpReplyPacket -Config $cfg -Request $r -MessageType 'OFFER' | Out-Null
        New-DhcpReplyPacket -Config $cfg -Request $r -MessageType 'ACK' | Out-Null
        $cfg.Leases['aabbccddeeff'] | Should -Be '10.0.0.50'
        $cfg.Offers.Count | Should -Be 0
    }

    It 'expires offers after OfferTimeoutSeconds' {
        $tight = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1' `
            -OfferTimeoutSeconds 60
        $now = [datetime]'2026-05-30T00:00:00Z'

        Get-LeasableIPAddress -Config $tight -ClientKey 'aaaaaaaaaaaa' -Offer -NowUtc $now | Should -Be '10.0.0.50'
        { Get-LeasableIPAddress -Config $tight -ClientKey 'bbbbbbbbbbbb' -Offer -NowUtc $now } | Should -Throw
        Get-LeasableIPAddress -Config $tight -ClientKey 'bbbbbbbbbbbb' -Offer -NowUtc $now.AddSeconds(61) | Should -Be '10.0.0.50'
    }

    It 'treats a DISCOVER preference as a hint and falls back when taken' {
        Get-LeasableIPAddress -Config $cfg -ClientKey 'aaaaaaaaaaaa' | Should -Be '10.0.0.50'
        Get-LeasableIPAddress -Config $cfg -ClientKey 'bbbbbbbbbbbb' -PreferredIP '10.0.0.50' -Offer | Should -Be '10.0.0.51'
    }

    It 'removes the offer with Remove-DhcpOffer' {
        Get-LeasableIPAddress -Config $cfg -ClientKey 'aabbccddeeff' -Offer | Out-Null
        Remove-DhcpOffer -Config $cfg -ClientKey 'aabbccddeeff'
        $cfg.Offers.Count | Should -Be 0
    }
}

Describe 'Parameter request list (option 55)' {
    BeforeEach {
        $script:cfg = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50-10.0.0.60' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1' -DomainName 'lan'
    }

    It 'returns requested options in the requested order after the fixed options' {
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1 -ParameterRequestList @(6, 3, 1))
        $reply = New-DhcpReplyPacket -Config $cfg -Request $r -MessageType 'OFFER'
        (Get-OptionCodeSequence $reply) -join ',' | Should -Be '53,54,51,58,59,6,3,1'
    }

    It 'omits configurable options the client did not request' {
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1 -ParameterRequestList @(1, 3))
        $reply = New-DhcpReplyPacket -Config $cfg -Request $r -MessageType 'OFFER'
        (Read-DhcpPacket -Bytes $reply).Options.ContainsKey(15) | Should -BeFalse
        (Read-DhcpPacket -Bytes $reply).Options.ContainsKey(6)  | Should -BeFalse
    }

    It 'sends the full default set when no list is supplied' {
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1)
        $reply = New-DhcpReplyPacket -Config $cfg -Request $r -MessageType 'OFFER'
        (Get-OptionCodeSequence $reply) -join ',' | Should -Be '53,54,51,58,59,1,3,6,15'
    }
}

Describe 'Renewal times (options 58/59) and packet size' {
    It 'derives T1 (50%) and T2 (87.5%) from the lease time' {
        $cfg = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1' `
            -LeaseTimeSeconds 1000
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1)
        $offer = Read-DhcpPacket -Bytes (New-DhcpReplyPacket -Config $cfg -Request $r -MessageType 'OFFER')
        ($offer.Options[58] -join ',') | Should -Be '0,0,1,244'   # 500
        ($offer.Options[59] -join ',') | Should -Be '0,0,3,107'   # 875
    }

    It 'pads short replies to the 300-byte BOOTP minimum' {
        $cfg = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1' -DomainName 'lan'
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1)
        (New-DhcpReplyPacket -Config $cfg -Request $r -MessageType 'OFFER').Length | Should -Be 300
    }

    It 'grows the packet beyond 300 bytes when options need the room' {
        $cfg = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1' `
            -DomainName ('a' * 255)
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1)
        (New-DhcpReplyPacket -Config $cfg -Request $r -MessageType 'OFFER').Length | Should -Be 543
    }

    It 'parses the maximum message size option (57)' {
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1 -MaxMessageSize 1024)
        $r.MaxMessageSize | Should -Be 1024
    }
}

Describe 'Lease persistence' {
    BeforeEach {
        $script:now = [datetime]::new(2026, 6, 12, 0, 0, 0, [System.DateTimeKind]::Utc)
        $script:path = Join-Path $TestDrive 'leases.json'
        $script:cfg = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50-10.0.0.60' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1'
    }

    It 'round-trips leases and declined addresses through a JSON file' {
        Get-LeasableIPAddress -Config $cfg -ClientKey 'aaaaaaaaaaaa' -NowUtc $now | Should -Be '10.0.0.50'
        Get-LeasableIPAddress -Config $cfg -ClientKey 'bbbbbbbbbbbb' -NowUtc $now | Should -Be '10.0.0.51'
        $cfg.DeclinedAddresses['10.0.0.52'] = $now.AddSeconds(3600)
        Save-DhcpLeases -Config $cfg -Path $path

        $fresh = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50-10.0.0.60' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1'
        $restored = Restore-DhcpLeases -Config $fresh -Path $path -NowUtc $now

        $restored | Should -Be 2
        $fresh.Leases['aaaaaaaaaaaa'] | Should -Be '10.0.0.50'
        $fresh.Leases['bbbbbbbbbbbb'] | Should -Be '10.0.0.51'
        $fresh.LeaseExpiresAtUtc['aaaaaaaaaaaa'] | Should -Be $cfg.LeaseExpiresAtUtc['aaaaaaaaaaaa']
        $fresh.DeclinedAddresses.ContainsKey('10.0.0.52') | Should -BeTrue
    }

    It 'drops leases that are already expired at restore time' {
        Get-LeasableIPAddress -Config $cfg -ClientKey 'aaaaaaaaaaaa' -NowUtc $now | Out-Null
        Save-DhcpLeases -Config $cfg -Path $path

        $fresh = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50-10.0.0.60' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1'
        $restored = Restore-DhcpLeases -Config $fresh -Path $path -NowUtc $now.AddDays(2)

        $restored | Should -Be 0
        $fresh.Leases.Count | Should -Be 0
    }

    It 'drops leases that no longer fit the configured range' {
        Get-LeasableIPAddress -Config $cfg -ClientKey 'aaaaaaaaaaaa' -NowUtc $now | Out-Null
        Save-DhcpLeases -Config $cfg -Path $path

        $moved = New-DhcpServerConfig -ClientIPAddresses '10.0.1.50-10.0.1.60' `
            -SubnetMask '255.255.255.0' -Router '10.0.1.1' -DnsServer '1.1.1.1'
        $restored = Restore-DhcpLeases -Config $moved -Path $path -NowUtc $now

        $restored | Should -Be 0
        $moved.Leases.Count | Should -Be 0
    }

    It 'returns zero when the lease file does not exist' {
        Restore-DhcpLeases -Config $cfg -Path (Join-Path $TestDrive 'missing.json') | Should -Be 0
    }
}

Describe 'Static reservations' {
    BeforeEach {
        $script:cfg = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50-10.0.0.60' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1' `
            -StaticLeases @('aa:bb:cc:dd:ee:ff=10.0.0.55', '112233445566=192.168.99.10')
    }

    It 'parses specs and normalizes MAC separators' {
        $cfg.StaticLeases['aabbccddeeff'] | Should -Be '10.0.0.55'
        $cfg.StaticLeases['112233445566'] | Should -Be '192.168.99.10'
    }

    It 'rejects malformed specs' {
        { New-DhcpServerConfig -ClientIPAddresses '10.0.0.50' -SubnetMask '255.255.255.0' `
                -Router '10.0.0.1' -DnsServer '1.1.1.1' -StaticLeases @('nonsense') } | Should -Throw
        { New-DhcpServerConfig -ClientIPAddresses '10.0.0.50' -SubnetMask '255.255.255.0' `
                -Router '10.0.0.1' -DnsServer '1.1.1.1' -StaticLeases @('aabbcc=not-an-ip') } | Should -Throw
    }

    It 'offers the reserved address to its client' {
        Get-LeasableIPAddress -Config $cfg -ClientKey 'AABBCCDDEEFF' -Offer | Should -Be '10.0.0.55'
    }

    It 'reserves a static address even outside the dynamic range' {
        Get-LeasableIPAddress -Config $cfg -ClientKey '112233445566' | Should -Be '192.168.99.10'
    }

    It 'never hands a reserved address to a dynamic client' {
        foreach ($i in 1..10) {
            $ip = Get-LeasableIPAddress -Config $cfg -ClientKey ('00000000000{0:x}' -f $i)
            $ip | Should -Not -Be '10.0.0.55'
        }
    }

    It 'ACKs a SELECTING request for the reserved address and NAKs any other' {
        $good = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 3 -Mac 'aabbccddeeff' `
                -RequestedIP '10.0.0.55' -ServerIdentifier '10.0.0.1')
        (Get-DhcpResponseAction -Config $cfg -Request $good).ReplyType | Should -Be 'ACK'

        $bad = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 3 -Mac 'aabbccddeeff' `
                -RequestedIP '10.0.0.50' -ServerIdentifier '10.0.0.1')
        (Get-DhcpResponseAction -Config $cfg -Request $bad).ReplyType | Should -Be 'NAK'
    }

    It 'ACKs a renewing static client outside the dynamic range' {
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 3 -Mac '112233445566' `
                -ClientIP '192.168.99.10')
        (Get-DhcpResponseAction -Config $cfg -Request $r).ReplyType | Should -Be 'ACK'
    }
}

Describe 'Exclusion ranges' {
    BeforeEach {
        $script:cfg = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50-10.0.0.60' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1' `
            -ExcludeAddresses @('10.0.0.51-10.0.0.52', '10.0.0.54')
    }

    It 'parses single addresses and ranges' {
        $cfg.Exclusions.Count | Should -Be 2
        Test-IPExcluded -Config $cfg -IPAddress '10.0.0.51' | Should -BeTrue
        Test-IPExcluded -Config $cfg -IPAddress '10.0.0.54' | Should -BeTrue
        Test-IPExcluded -Config $cfg -IPAddress '10.0.0.53' | Should -BeFalse
    }

    It 'skips excluded addresses when allocating' {
        Get-LeasableIPAddress -Config $cfg -ClientKey 'aaaaaaaaaaaa' | Should -Be '10.0.0.50'
        Get-LeasableIPAddress -Config $cfg -ClientKey 'bbbbbbbbbbbb' | Should -Be '10.0.0.53'
        Get-LeasableIPAddress -Config $cfg -ClientKey 'cccccccccccc' | Should -Be '10.0.0.55'
    }

    It 'NAKs a request for an excluded address' {
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 3 `
                -RequestedIP '10.0.0.51' -ServerIdentifier '10.0.0.1')
        (Get-DhcpResponseAction -Config $cfg -Request $r).ReplyType | Should -Be 'NAK'
    }

    It 'refuses to commit a lease on an excluded address' {
        { Get-LeasableIPAddress -Config $cfg -ClientKey 'aaaaaaaaaaaa' -PreferredIP '10.0.0.51' } | Should -Throw
    }
}

Describe 'Conflict detection' {
    BeforeEach {
        $script:cfg = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50-10.0.0.60' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1' `
            -ConflictDetection
    }

    It 'skips an address that answers the probe and quarantines it' {
        Mock Test-IPAddressInUse { $IPAddress -eq '10.0.0.50' }
        Get-LeasableIPAddress -Config $cfg -ClientKey 'aaaaaaaaaaaa' -Offer | Should -Be '10.0.0.51'
        $cfg.DeclinedAddresses.ContainsKey('10.0.0.50') | Should -BeTrue
    }

    It 'does not probe when conflict detection is disabled' {
        $plain = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50-10.0.0.60' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1'
        Mock Test-IPAddressInUse { $true }
        Get-LeasableIPAddress -Config $plain -ClientKey 'aaaaaaaaaaaa' -Offer | Should -Be '10.0.0.50'
        Should -Invoke Test-IPAddressInUse -Times 0 -Exactly
    }

    It 'does not probe again when promoting an existing offer' {
        Mock Test-IPAddressInUse { $false }
        Get-LeasableIPAddress -Config $cfg -ClientKey 'aaaaaaaaaaaa' -Offer | Should -Be '10.0.0.50'
        Get-LeasableIPAddress -Config $cfg -ClientKey 'aaaaaaaaaaaa' | Should -Be '10.0.0.50'
        Should -Invoke Test-IPAddressInUse -Times 1 -Exactly
    }

    It 'probes a preferred DISCOVER hint and falls back when it is in use' {
        Mock Test-IPAddressInUse { $IPAddress -eq '10.0.0.53' }
        Get-LeasableIPAddress -Config $cfg -ClientKey 'aaaaaaaaaaaa' -PreferredIP '10.0.0.53' -Offer | Should -Be '10.0.0.50'
        $cfg.DeclinedAddresses.ContainsKey('10.0.0.53') | Should -BeTrue
    }
}

Describe 'Generic option encoder' {
    It 'encodes an ip-list from a comma-separated string' {
        (New-DhcpOption -Code 6 -Value '8.8.8.8, 1.1.1.1') -join ',' | Should -Be '6,8,8,8,8,8,1,1,1,1'
    }

    It 'encodes a uint16 with an explicit type' {
        (New-DhcpOption -Code 57 -Value 1024 -Type 'uint16') -join ',' | Should -Be '57,2,4,0'
    }

    It 'encodes raw hex with an explicit type' {
        (New-DhcpOption -Code 43 -Value '010203' -Type 'hex') -join ',' | Should -Be '43,3,1,2,3'
    }

    It 'encodes a string for an unknown code with an explicit type' {
        (New-DhcpOption -Code 252 -Value 'ab' -Type 'string') -join ',' | Should -Be '252,2,97,98'
    }

    It 'throws on an unknown type' {
        { New-DhcpOption -Code 99 -Value 'x' -Type 'nope' } | Should -Throw
    }
}

Describe 'Multiple DNS and router values' {
    It 'accepts comma-separated lists and emits them all' {
        $cfg = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50' -SubnetMask '255.255.255.0' `
            -Router '10.0.0.1,10.0.0.2' -DnsServer '8.8.8.8,1.1.1.1'
        $cfg.ServerIdentifier | Should -Be '10.0.0.1'   # first router

        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1)
        $offer = Read-DhcpPacket -Bytes (New-DhcpReplyPacket -Config $cfg -Request $r -MessageType 'OFFER')
        $offer.Options[3].Length | Should -Be 8
        $offer.Options[6].Length | Should -Be 8
        ($offer.Options[6][4..7] -join '.') | Should -Be '1.1.1.1'
    }

    It 'rejects an invalid entry inside a list' {
        { New-DhcpServerConfig -ClientIPAddresses '10.0.0.50' -SubnetMask '255.255.255.0' `
                -Router '10.0.0.1' -DnsServer '8.8.8.8,nope' } | Should -Throw
    }
}

Describe 'Custom options' {
    It 'parses specs and emits them in replies' {
        $cfg = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50' -SubnetMask '255.255.255.0' `
            -Router '10.0.0.1' -DnsServer '8.8.8.8' `
            -CustomOptions @('42=ip-list:10.0.0.7', '252=string:http://wpad/wpad.dat')

        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1)
        $offer = Read-DhcpPacket -Bytes (New-DhcpReplyPacket -Config $cfg -Request $r -MessageType 'OFFER')
        ($offer.Options[42] -join '.') | Should -Be '10.0.0.7'
        [System.Text.Encoding]::ASCII.GetString($offer.Options[252]) | Should -Be 'http://wpad/wpad.dat'
    }

    It 'rejects malformed specs' {
        { New-DhcpServerConfig -ClientIPAddresses '10.0.0.50' -SubnetMask '255.255.255.0' `
                -Router '10.0.0.1' -DnsServer '8.8.8.8' -CustomOptions @('nonsense') } | Should -Throw
        { New-DhcpServerConfig -ClientIPAddresses '10.0.0.50' -SubnetMask '255.255.255.0' `
                -Router '10.0.0.1' -DnsServer '8.8.8.8' -CustomOptions @('42=ip-list:not-an-ip') } | Should -Throw
    }
}

Describe 'PXE boot' {
    BeforeEach {
        $script:cfg = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50' -SubnetMask '255.255.255.0' `
            -Router '10.0.0.1' -DnsServer '8.8.8.8' `
            -NextServer '10.0.0.2' -BootFile 'pxelinux.0' -TftpServerName 'tftp.lan'
        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1)
        $script:reply = New-DhcpReplyPacket -Config $cfg -Request $r -MessageType 'OFFER'
    }

    It 'sets siaddr to the next server' {
        ('{0}.{1}.{2}.{3}' -f $reply[20], $reply[21], $reply[22], $reply[23]) | Should -Be '10.0.0.2'
    }

    It 'writes the boot file into the file field, null-terminated' {
        [System.Text.Encoding]::ASCII.GetString($reply, 108, 10) | Should -Be 'pxelinux.0'
        $reply[118] | Should -Be 0
    }

    It 'emits options 66 and 67' {
        $parsed = Read-DhcpPacket -Bytes $reply
        [System.Text.Encoding]::ASCII.GetString($parsed.Options[66]) | Should -Be 'tftp.lan'
        [System.Text.Encoding]::ASCII.GetString($parsed.Options[67]) | Should -Be 'pxelinux.0'
    }
}

Describe 'Config file and scopes' {
    BeforeEach {
        $script:path = Join-Path $TestDrive 'config.json'
        @{
            leaseFile         = 'leases.json'
            conflictDetection = $true
            scopes            = @(
                @{
                    clientIPAddresses     = '192.168.1.100-192.168.1.110'
                    subnetMask            = '255.255.255.0'
                    defaultGatewayAddress = '192.168.1.1'
                    dnsServerAddress      = '8.8.8.8'
                },
                @{
                    clientIPAddresses     = '10.0.0.50-10.0.0.60'
                    subnetMask            = '255.255.255.0'
                    defaultGatewayAddress = '10.0.0.1'
                    dnsServerAddress      = '1.1.1.1'
                    domainName            = 'b.lan'
                }
            )
        } | ConvertTo-Json -Depth 5 | Set-Content -Path $path
        $script:scopes = Read-DhcpServerConfigFile -Path $path
    }

    It 'loads every scope with its own settings' {
        $scopes.Count | Should -Be 2
        $scopes[0].RangeStart | Should -Be (ConvertTo-UInt32IP '192.168.1.100')
        $scopes[1].DomainName | Should -Be 'b.lan'
    }

    It 'applies global settings to every scope' {
        $scopes[0].ConflictDetection | Should -BeTrue
        $scopes[1].ConflictDetection | Should -BeTrue
    }

    It 'derives a distinct lease file per scope' {
        $scopes[0].LeaseFile | Should -Be 'leases.1.json'
        $scopes[1].LeaseFile | Should -Be 'leases.2.json'
    }

    It 'keeps the exact lease file path for a single scope' {
        Get-ScopeLeaseFilePath -Path 'leases.json' -Index 0 -Count 1 | Should -Be 'leases.json'
    }

    It 'throws when no scopes are defined' {
        $bad = Join-Path $TestDrive 'bad.json'
        '{ "scopes": [] }' | Set-Content -Path $bad
        { Read-DhcpServerConfigFile -Path $bad } | Should -Throw
    }

    It 'selects the scope by giaddr and falls back to the first scope' {
        $local = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1)
        (Select-DhcpScope -Scopes $scopes -Request $local).RangeStart | Should -Be $scopes[0].RangeStart

        $relayed = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1 -RelayIP '10.0.0.254')
        (Select-DhcpScope -Scopes $scopes -Request $relayed).RangeStart | Should -Be $scopes[1].RangeStart

        $unknown = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1 -RelayIP '172.16.0.1')
        Select-DhcpScope -Scopes $scopes -Request $unknown | Should -BeNullOrEmpty
    }

    It 'never checks giaddr when only one scope is configured' {
        $single = @($scopes[0])
        $unrelated = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1 -RelayIP '172.16.0.1')
        (Select-DhcpScope -Scopes $single -Request $unrelated).RangeStart | Should -Be $single[0].RangeStart
    }
}

Describe 'Get-ScopeLeaseFilePath' {
    It 'inserts a 1-based scope number before the extension' {
        Get-ScopeLeaseFilePath -Path 'leases.json' -Index 0 -Count 3 | Should -Be 'leases.1.json'
        Get-ScopeLeaseFilePath -Path 'leases.json' -Index 2 -Count 3 | Should -Be 'leases.3.json'
    }

    It 'keeps the directory component' {
        $path = Join-Path 'var' 'state.json'
        $expected = Join-Path 'var' 'state.2.json'
        Get-ScopeLeaseFilePath -Path $path -Index 1 -Count 2 | Should -Be $expected
    }
}

Describe 'Signed and additional generic option types' {
    It 'encodes a negative int32 without overflowing' {
        (New-DhcpOption -Code 2 -Value -32400 -Type 'int32') -join ',' | Should -Be '2,4,255,255,129,112'
    }

    It 'encodes the same data payload for a positive int32 and an equal uint32' {
        $int32Bytes = New-DhcpOption -Code 2 -Value 32400 -Type 'int32'
        $uint32Bytes = New-DhcpOption -Code 51 -Value 32400
        ($int32Bytes[2..5] -join ',') | Should -Be ($uint32Bytes[2..5] -join ',')
    }

    It 'encodes a single-byte value' {
        (New-DhcpOption -Code 46 -Value 8 -Type 'byte') -join ',' | Should -Be '46,1,8'
    }

    It 'encodes a domain search list (option 119, RFC 3397, uncompressed)' {
        $bytes = New-DhcpOption -Code 119 -Value 'corp.example.com,example.com' -Type 'domain-list'
        # code, length(31), then labels: 4"corp" 7"example" 3"com" 0, 7"example" 3"com" 0
        ($bytes -join ',') | Should -Be '119,31,4,99,111,114,112,7,101,120,97,109,112,108,101,3,99,111,109,0,7,101,120,97,109,112,108,101,3,99,111,109,0'
    }

    It 'rejects an empty domain search list' {
        { New-DhcpOption -Code 119 -Value '' -Type 'domain-list' } | Should -Throw
    }

    It 'encodes a classless static route (option 121, RFC 3442)' {
        $bytes = New-DhcpOption -Code 121 -Value '10.0.1.0/24=10.0.0.1' -Type 'classless-routes'
        # /24 needs 3 significant octets: [prefix][net x3][gateway x4] = 8 bytes
        ($bytes -join ',') | Should -Be '121,8,24,10,0,1,10,0,0,1'
    }

    It 'encodes multiple classless routes and honors a /0 default route' {
        $bytes = New-DhcpOption -Code 121 -Value '0.0.0.0/0=10.0.0.1,10.0.1.0/24=10.0.0.2' -Type 'classless-routes'
        # /0 needs 0 significant octets: [prefix][gateway x4] = 5 bytes; /24 needs 3: 1+3+4 = 8 bytes
        ($bytes -join ',') | Should -Be '121,13,0,10,0,0,1,24,10,0,1,10,0,0,2'
    }

    It 'rejects a malformed classless route' {
        { New-DhcpOption -Code 121 -Value 'not-a-route' -Type 'classless-routes' } | Should -Throw
    }

    It 'expresses the legacy static route option (33) via ip-list' {
        # Legacy option 33 is just alternating destination/gateway IPv4 pairs.
        (New-DhcpOption -Code 33 -Value '10.0.1.0,10.0.0.1' -Type 'ip-list') -join ',' | Should -Be '33,8,10,0,1,0,10,0,0,1'
    }
}

Describe 'Custom option specs with digits in the type name' {
    It 'parses type names containing digits (regression: [a-z-]+ used to reject these)' {
        $cfg = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50' -SubnetMask '255.255.255.0' `
            -Router '10.0.0.1' -DnsServer '8.8.8.8' `
            -CustomOptions @('26=uint16:1500', '2=int32:-32400')

        $r = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 1)
        $offer = Read-DhcpPacket -Bytes (New-DhcpReplyPacket -Config $cfg -Request $r -MessageType 'OFFER')
        ($offer.Options[26] -join ',') | Should -Be '5,220'
        ($offer.Options[2] -join ',') | Should -Be '255,255,129,112'
    }
}

Describe 'Write-DhcpLog' {
    BeforeEach {
        $script:logPath = Join-Path $TestDrive 'server.log'
    }

    It 'appends a timestamped, leveled line to the log file' {
        Write-DhcpLog -Level INFO -Message 'hello' -LogFile $logPath 6>$null
        Write-DhcpLog -Level WARN -Message 'careful' -LogFile $logPath 3>$null

        $lines = Get-Content -Path $logPath
        $lines.Count | Should -Be 2
        $lines[0] | Should -Match '^\S+ \[INFO\] hello$'
        $lines[1] | Should -Match '^\S+ \[WARN\] careful$'
    }

    It 'does not write a file when -LogFile is omitted' {
        $noFile = Join-Path $TestDrive 'unused.log'
        Write-DhcpLog -Level INFO -Message 'no file' 6>$null
        Test-Path -Path $noFile | Should -BeFalse
    }
}

Describe 'Save-DhcpStatus' {
    It 'writes a JSON snapshot of stats and per-scope summaries' {
        $path = Join-Path $TestDrive 'status.json'
        $cfg = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50-10.0.0.51' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1'
        Get-LeasableIPAddress -Config $cfg -ClientKey 'aaaaaaaaaaaa' | Out-Null

        $stats = New-DhcpServerStats -StartedAtUtc ([datetime]'2026-06-12T00:00:00Z')
        $stats.PacketsReceived = 5
        $stats.Discover = 3
        $stats.AckSent = 1

        Save-DhcpStatus -Scopes @($cfg) -Stats $stats -Path $path

        $doc = Get-Content -Path $path -Raw | ConvertFrom-Json
        $doc.stats.packetsReceived | Should -Be 5
        $doc.stats.discover | Should -Be 3
        $doc.stats.ackSent | Should -Be 1
        $doc.scopes.Count | Should -Be 1
        $doc.scopes[0].activeLeases | Should -Be 1
    }
}
