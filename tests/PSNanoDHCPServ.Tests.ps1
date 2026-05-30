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
            [string]$ClientIP
        )
        $p = [byte[]]::new(300)
        $p[0] = 1   # op = BOOTREQUEST
        $p[1] = 1   # htype = Ethernet
        $p[2] = 6   # hlen
        [Array]::Copy($Xid, 0, $p, 4, 4)
        if ($ClientIP) {
            $o = ConvertTo-IPv4Octets $ClientIP
            for ($i = 0; $i -lt 4; $i++) { $p[12 + $i] = [byte]$o[$i] }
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
        Get-LeasableIPAddress -Config $cfg -ClientMac '001122334455' | Should -Be '192.168.1.10'
    }

    It 'returns the same address for a repeated MAC' {
        $first = Get-LeasableIPAddress -Config $cfg -ClientMac '001122334455'
        $again = Get-LeasableIPAddress -Config $cfg -ClientMac '001122334455'
        $again | Should -Be $first
    }

    It 'gives different addresses to different MACs' {
        $a = Get-LeasableIPAddress -Config $cfg -ClientMac 'aaaaaaaaaaaa'
        $b = Get-LeasableIPAddress -Config $cfg -ClientMac 'bbbbbbbbbbbb'
        $a | Should -Not -Be $b
    }

    It 'is case-insensitive on the MAC key' {
        $lower = Get-LeasableIPAddress -Config $cfg -ClientMac 'aabbccddeeff'
        $upper = Get-LeasableIPAddress -Config $cfg -ClientMac 'AABBCCDDEEFF'
        $upper | Should -Be $lower
    }

    It 'throws when the pool is exhausted' {
        Get-LeasableIPAddress -Config $cfg -ClientMac '111111111111' | Out-Null
        Get-LeasableIPAddress -Config $cfg -ClientMac '222222222222' | Out-Null
        Get-LeasableIPAddress -Config $cfg -ClientMac '333333333333' | Out-Null
        { Get-LeasableIPAddress -Config $cfg -ClientMac '444444444444' } | Should -Throw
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

        $request = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 3 `
                -Mac 'deadbeef0002' -RequestedIP '10.0.0.55')
        $action = Get-DhcpResponseAction -Config $config -Request $request
        $ackBytes = New-DhcpReplyPacket -Config $config -Request $request `
            -MessageType $action.ReplyType -PreferredIP $action.PreferredIP `
            -NoAddressLease:$action.NoAddressLease

        $action.ReplyType | Should -Be 'ACK'
        Get-Yiaddr $ackBytes | Should -Be '10.0.0.55'
        $config.Leases['deadbeef0002'] | Should -Be '10.0.0.55'
    }

    It 'ignores requests addressed to another DHCP server' {
        $config = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50-10.0.0.60' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1' `
            -ServerIdentifier '10.0.0.1'

        $request = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 3 `
                -RequestedIP '10.0.0.55' -ServerIdentifier '10.0.0.254')
        $action = Get-DhcpResponseAction -Config $config -Request $request

        $action.Action | Should -Be 'Ignore'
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
        Get-LeasableIPAddress -Config $config -ClientMac 'deadbeef0005' | Should -Be '10.0.0.50'

        $request = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 7 -Mac 'deadbeef0005')
        $action = Get-DhcpResponseAction -Config $config -Request $request
        Remove-DhcpLease -Config $config -ClientMac $request.ClientMac

        $action.Action | Should -Be 'Release'
        $config.Leases.Count | Should -Be 0
    }

    It 'marks a declined address unavailable for future offers' {
        $config = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50-10.0.0.51' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1'
        Get-LeasableIPAddress -Config $config -ClientMac 'deadbeef0006' | Should -Be '10.0.0.50'

        $decline = Read-DhcpPacket -Bytes (New-TestRequestPacket -MessageType 4 `
                -Mac 'deadbeef0006' -RequestedIP '10.0.0.50')
        Add-DhcpDecline -Config $config -Request $decline

        $config.Leases.Count | Should -Be 0
        Get-LeasableIPAddress -Config $config -ClientMac 'deadbeef0007' | Should -Be '10.0.0.51'
    }

    It 'expires leases after LeaseTimeSeconds' {
        $config = New-DhcpServerConfig -ClientIPAddresses '10.0.0.50' `
            -SubnetMask '255.255.255.0' -Router '10.0.0.1' -DnsServer '1.1.1.1' `
            -LeaseTimeSeconds 1
        $now = [datetime]'2026-05-30T00:00:00Z'

        Get-LeasableIPAddress -Config $config -ClientMac 'deadbeef0008' -NowUtc $now | Should -Be '10.0.0.50'
        Get-LeasableIPAddress -Config $config -ClientMac 'deadbeef0009' -NowUtc $now.AddSeconds(2) | Should -Be '10.0.0.50'
    }
}
