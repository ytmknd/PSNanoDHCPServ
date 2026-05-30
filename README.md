# PSNanoDHCPServ

PSNanoDHCPServ is a very tiny, single-file DHCP server intended as a "Rescue Tool".

## Description

This server hands out network settings to a small number of PCs on a network that
has no other DHCP server. It is intentionally minimal and does *not* implement every
feature a full DHCP server has, nor is it fully compliant with
[RFC2131](https://www.ietf.org/rfc/rfc2131.txt).

It is meant to be run temporarily and stopped soon after the target PC has received
its settings.

It answers `DHCPDISCOVER` with `DHCPOFFER`, valid `DHCPREQUEST`/`DHCPINFORM` messages
with `DHCPACK`, and invalid address requests with `DHCPNAK`. Addresses are leased
from the configured range, reused for the same client while the lease is active,
and released on `DHCPRELEASE` or after the configured lease time expires.

## Usage

    sudo pwsh ./psnanodhcpserv.ps1 -clientIPAddresses 192.168.1.1-192.168.1.5 \
        -subnetMask 255.255.255.0 -defaultGatewayAddress 192.168.1.254 -dnsServerAddress 8.8.8.8

- You must *run as administrator (or root)* because it binds to UDP port 67.
- Currently supports *IPv4 addresses only.*
- `-clientIPAddresses` accepts a single address (`a.b.c.d`) or an inclusive range
  (`a.b.c.d-a.b.c.e`).
- Use `-noreplymode` to simply listen to DHCP traffic on your network without replying.

### Optional parameters

| Parameter            | Default        | Description                                    |
| -------------------- | -------------- | ---------------------------------------------- |
| `-domainName`        | `localdomain`  | DHCP option 15 (Domain Name).                  |
| `-serverIdentifier`  | gateway        | DHCP option 54. Defaults to the gateway.       |
| `-netbiosNameServer` | _(none)_       | DHCP option 44. Omitted when not specified.    |
| `-leaseTimeSeconds`  | `86400`        | DHCP option 51 (lease time), in seconds.       |

## Requirement

PowerShell 7+ (`pwsh`). Available on macOS, Linux and Windows.

## Tests

Tests use [Pester](https://pester.dev/) 5.

```pwsh
Install-Module Pester -MinimumVersion 5.0.0 -Scope CurrentUser -Force
Invoke-Pester ./tests -Output Detailed
```

The test suite dot-sources the script (which only loads its functions, without
starting the server) and verifies the IP/range parsing, lease allocation, DHCP
option encoding, and full DISCOVER→OFFER / REQUEST→ACK packet round-trips.

## License
MIT
