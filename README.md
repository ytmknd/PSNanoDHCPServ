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

Core RFC 2131 behaviors are implemented:

- Clients are tracked by their client identifier (option 61) when present,
  falling back to the hardware MAC.
- A `DHCPOFFER` only reserves the address for a short window (`-offerTimeoutSeconds`);
  the lease is committed when the `DHCPREQUEST` arrives.
- `DHCPREQUEST` is classified into its SELECTING / INIT-REBOOT / RENEWING-REBINDING
  client states, each with the reply rules from RFC 2131 §4.3.2 (including staying
  silent for unknown INIT-REBOOT clients and freeing the offer when the client
  selects another server).
- Replies follow the §4.1 addressing rules: back through the relay agent (giaddr)
  when present, unicast to `ciaddr` for renewals/informs, broadcast otherwise.
- Reply options honor the parameter request list (option 55) and its order, and
  include renewal times T1/T2 (options 58/59). Packets are sized to their content
  (minimum 300 bytes, capped by the client's option 57).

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
| `-offerTimeoutSeconds` | `60`         | How long a DHCPOFFER reserves an address.      |
| `-leaseFile`         | _(none)_       | Persist leases to this JSON file and restore them on startup. |
| `-staticLeases`      | _(none)_       | Static reservations, each `mac-or-clientid=a.b.c.d` (MAC may use `:` or `-`). |
| `-excludeAddresses`  | _(none)_       | Addresses never handed out: `a.b.c.d` or `a.b.c.d-a.b.c.e` (repeatable). |
| `-conflictDetection` | off            | Ping an address before offering it; quarantine ones that answer. |

### Lease management

- With `-leaseFile`, the lease database (leases and declined addresses) is written
  as JSON after every change and restored on startup. Entries that are expired or
  no longer fit the configuration are dropped during restore.
- Static reservations always win over dynamic allocation, may live outside the
  dynamic range, and their addresses are never handed to other clients.
- Conflict detection probes only fresh allocations (not existing leases, offers,
  or static reservations); an address that answers the ping is quarantined for
  one lease time, like a declined address.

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
