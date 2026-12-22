# DNSUPD

[DNSUPD](../dns/dnsupd.mac) is a one-shot RSX-11M-Plus task. It reads
configuration on each invocation and sends one RFC 2136 UPDATE over UDP
to replace the host's IPv4 A RRset. The update deletes the RRset and
adds one address with TTL 300 seconds. The request and accepted response
use HMAC-SHA256 TSIG. Site scheduling controls subsequent invocations.
A timeout leaves the outcome of the transmitted update unknown.

## Configuration

| Input | Contract |
|---|---|
| `HOSTNAME` | Host label or absolute DNS name. |
| `DNS$DOMAIN` | Update zone when defined. A short hostname is qualified with this domain. An absolute hostname must belong to the domain. With no domain logical, an absolute hostname supplies its parent domain as the zone. |
| `HOST$<HOSTNAME>` | Numeric IPv4 address. The logical name uses the configured hostname before domain qualification. |
| `DNS$SERVER$UPD` | Preferred numeric IPv4 update endpoint, optionally followed by a decimal port. The default port is 53. |
| `DNS$SERVER$DHCP` | When the update endpoint is absent, use the first DHCP list entry on port 53. |
| `DNS$TSIG` | Optional directory for `TSIG.KEY`. When absent, use `LB:[1,2]TSIG.KEY`. |
| `SYS$UTC_OFFSET` | Signed local offset in minutes from UTC. The default is zero. |

See [configuration parsing](../dns/dnscfg.mac),
[key loading](../dns/dnskey.mac), and [clock conversion](../dns/dnstim.mac).

Install one protected `TSIG.KEY` file with protection
`[RWED,RWED,,]`. Its key name must match the derived
`<host>-key.<domain>.` identity. The server must authorize that
identity for the host's A record.

```text
key "relic-key.home." {
    algorithm hmac-sha256;
    secret "<base64-secret>";
};
```

## Wire and result contract

[The encoder](../dns/dnswir.mac) obtains the DNS ID through `RNGET`,
writes network-order fields, and builds a request of at most 512 bytes.
It sends one SOA/IN zone entry, two update RRs, and a final TSIG RR
with a full 32-byte MAC. The request uses the UTC clock with a
300-second TSIG fudge.

[The transport](../dns/dnsnet.mac) uses the BQTCP/IP `UD:` QIO
interface with a bounded receive and checks the response source
endpoint. [The verifier](../dns/dnsver.mac) checks the response ID,
UPDATE reply header, final TSIG, key and algorithm, and full MAC
using the original request MAC. Acceptance requires zero TSIG error
and DNS NOERROR after MAC verification. Response time and fudge
are inputs to the MAC calculation. The task clears key and work
buffers on exit.

The [build model](../rsx11m.build.json) defines `signed_a_update`
and its dependent `registration_lookup` against a configured
target DNS server.
