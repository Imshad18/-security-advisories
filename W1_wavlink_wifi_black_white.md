# OS command injection in Wavlink WL-WN579X3-D wapi.cgi (wifi_black_white)

## Summary

The `wifi_black_white` endpoint of `/cgi-bin/wapi.cgi` passes the user supplied
`mac` value into a shell command without sanitising it. The function that is
meant to validate the MAC address format contains an inverted return value, so
malformed input is accepted instead of rejected. An authenticated attacker on the
local network can run arbitrary shell commands on the device as root.

## Vendor and product

| Field | Value |
|---|---|
| Vendor | Wavlink Technology Ltd. |
| Product | WAVLINK WL-WN579X3-D (AC1200 wireless repeater / router) |
| Affected firmware | `M79X3D_V240806` and `M79X3D_V250402` |
| Affected component | `/etc/ws_web/www/cgi-bin/wapi.cgi` |
| Vulnerability type | CWE-78, Improper Neutralization of Special Elements used in an OS Command |
| Attack vector | Network (device web interface, HTTP/HTTPS on ports 80/443) |
| Authentication | Required. See "Authentication requirement" below. |
| Privileges gained | root |
| Fixed firmware | `M79X3D_V260828`, released 28 August 2026 |
| Status | **Fixed by the vendor.** Confirmed in writing 4 September 2026. |

Both of the affected firmware versions were obtained from the vendor download
site and both contain the same defect.

## Patch status

**This issue is fixed. Users should update.**

| | |
|---|---|
| Fixed version | `M79X3D_V260828` |
| Release date | 28 August 2026 |
| Vendor confirmation | 4 September 2026, in writing |
| Vendor firmware downloads | https://docs.wavlink.xyz/Firmware/?category=Indoor+Repeater&model=WL-WN579X3-D |

The fix was verified independently by retesting the vendor's released image
rather than taken on trust. In `M79X3D_V260828` the MAC validator enforces
hexadecimal characters and colon separators in the correct positions, so the
inverted-return bug described below no longer accepts malformed input.

The retest was run with the known-vulnerable `M79X3D_V250402` image as a
simultaneous positive control on the same harness, in the same session. Without
that control, "no result on the new image" would be indistinguishable from a
broken test setup.

### Disclosure timeline

| Date | Event |
|---|---|
| 11 August 2026 | Vulnerability confirmed with a working proof of concept |
| 13 August 2026 | Vendor notified; advisory published |
| 1 September 2026 | Vendor confirms the issue is fixed and new firmware released |
| 4 September 2026 | Vendor confirms affected and fixed version strings in writing |
| 28 August 2026 | Fixed firmware `M79X3D_V260828` released publicly |

## Technical description

### The sink

The handler for `opt=wifi_black_white` (function `FUN_0040b148` in
`wapi.cgi`, identified in the vendor's own debug strings as
`pro_net_wifi_black_white_handler` in `prolist_wifi.c`) reads the request
parameters `function`, `enable`, `total` and `mac`. The `mac` parameter is a JSON
array, and each element carries a `mac` string.

For each element the handler builds a command with `sprintf` and passes it to
`system`:

```c
sprintf(buf, "wifi_black_white_list.sh wifi_add %s %s", list_type, mac);
system(buf);
```

`wifi_black_white_list.sh` is a shell script in `/bin` that configures the
hostapd MAC filter. The `mac` value is inserted into the command line with no
quoting and no escaping.

### The failed validation

Before reaching the `sprintf`, the handler applies three checks to each `mac`
value:

1. the entry count must be 20 or lower
2. `strlen(mac)` must equal `0x11` (17), the length of a formatted MAC address
3. `FUN_004172b0(mac)` must not return 1

`FUN_004172b0` is the MAC format validator. It returns 1 to reject and 0 to
accept. It walks the 17 characters and treats every third position (indices 2, 5,
8, 11, 14) as a separator position and the rest as hex digits:

```c
if (iVar1 % 3 == 2) {
    if (*(char *)(param_1 + iVar1) != ':') return 0;   /* returns ACCEPT */
} else {
    iVar3 = isxdigit(); if (iVar3 == 0) return 1;      /* returns REJECT */
}
```

The separator branch is inverted. When a separator position holds a character
that is not a colon, the function returns 0, which the caller reads as accepted,
and no further characters are examined. The hex digit branch is correct and
returns 1 on failure, which makes the mistake easy to miss on a quick reading.

The practical effect is that any 17 character string whose first two characters
are hex digits and whose third character is not a colon is accepted in full, with
the remaining 14 characters never checked at all. Those 14 characters can be any
byte, including shell metacharacters.

### Resulting primitive

A value such as `aa;echo>/tmp/pwn2` satisfies the length check, passes the broken
validator at index 2, and produces the command:

```
wifi_black_white_list.sh wifi_add white aa;echo>/tmp/pwn2
```

The semicolon terminates the intended command and the remainder is executed as a
separate command.

The 17 character length check still applies, so each request carries roughly 14
usable payload bytes after the `aa;` prefix. This limits a single request but not
the overall outcome, because the endpoint can be called repeatedly to append to a
file and then execute it.

### Privilege level

`uhttpd` is started by procd from `/etc/init.d/uhttpd` with no `user`, `uid` or
`gid` setting in `/etc/config/uhttpd`, so it runs as root and the CGI process
inherits that. The script being invoked also calls `hostapd_cli` and `uci`, which
require root. Injected commands therefore run as root.

## Authentication requirement

The endpoint checks for a valid session and returns `{"error": 10007}` without
one, so this is a post-authentication issue. Two points are relevant to severity
without overstating the case:

- The device ships with the default password `admin` (uci key
  `winstar.system.Password`), and the web interface does not force a password
  change during setup.
- Login is a single request. The `usrid` parameter is the uppercase hex MD5 of
  the string `"admin"` concatenated with the password, so authentication with
  default credentials is one HTTP request.

This is a post-authentication vulnerability and is described as such. It is not
claimed to be remotely exploitable without credentials.

## Steps to reproduce

Tested against the extracted firmware running under emulation. `TARGET` is the
device address.

Step 1, authenticate. With the default password the `usrid` value is
`F6FDFFE48C908DEB0F4C3BD36C032E72`:

```
curl -s -X POST \
  'http://TARGET/cgi-bin/wapi.cgi?a=1&opt=login&function=set&usrid=F6FDFFE48C908DEB0F4C3BD36C032E72'
```

Response:

```
{ "token": "26E2C31D2791DCFA2B5B99047975354D", "init_status": 0, "error": 0 }
```

Step 2, send the injected MAC value. The `mac` parameter is the URL encoded JSON
`[{"index":0,"mac":"aa;echo>/tmp/pwn2"}]`:

```
curl -s -X POST \
  -H 'Referer: http://TARGET/main.html' \
  -H 'Cookie: token=26E2C31D2791DCFA2B5B99047975354D' \
  'http://TARGET/cgi-bin/wapi.cgi?a=1&opt=wifi_black_white&function=set&enable=1&total=1&mac=%5B%7B%22index%22%3A0%2C%22mac%22%3A%22aa%3Becho%3E%2Ftmp%2Fpwn2%22%7D%5D'
```

Response:

```
{ "error": 0 }
```

The file `/tmp/pwn2` is created on the device, confirming that the text after the
semicolon was executed.

Two request details are required and are easy to get wrong:

- A `Referer` header is mandatory. The CGI copies it with `strcpy` and does not
  check for NULL, so a request without one crashes the process. The header must
  also contain the substrings `html` and `main`, which
  `http://TARGET/main.html` satisfies.
- A parameter must precede `opt` in the query string (`a=1` above). The parameter
  parser looks for `&opt=`, and only falls back to `opt=` when it appears at
  offset zero of `REQUEST_URI`, which never happens for a real request because
  the URI begins with the script path.

## Verification and its limits

All results above were produced by running the firmware's own `uhttpd` and
`wapi.cgi` binaries under `qemu-mipsel` user mode emulation with the extracted
root filesystem. The request path is the real one: a real HTTP request to the
real web server, which executes the real CGI binary, using a session obtained
through the real login endpoint.

This was not tested on physical hardware. The injected command was observed to
execute, and the vendor's own debug logging confirms the constructed command
string immediately before the `system` call:

```
[prolist_wifi.c]:[pro_net_wifi_black_white_handler]:[1717]:cmd wifi_black_white_list.sh wifi_add white aa;id>/tmp/pwned#
```

Negative controls behaved as the code predicts, which supports the analysis
rather than a harness artifact:

- a well formed MAC address is accepted and creates no file
- an 18 character value is rejected with `{"error": 10002}`
- a value with a colon at index 2, followed by invalid characters, is rejected
  with `{"error": 10002}`
- a request with no session returns `{"error": 10007}` and does not reach the
  handler

## Impact

An attacker who can reach the web interface and authenticate can execute
arbitrary commands as root. This allows changing device configuration, reading
stored credentials, installing persistent code, and using the device as a foothold
on the local network. Because the device is a wireless repeater or router, this is
a position from which other local traffic can be observed or redirected.

## Suggested remediation

1. Correct the inverted return in the separator branch of `FUN_004172b0` so that
   a separator position holding a character other than `:` returns the reject
   value rather than the accept value.
2. Do not build shell commands with `sprintf` and `system` from request data.
   Use an exec style call with an argument vector, or apply an allowlist of hex
   digits and colons to the value before use.

## Prior art

Searched 2026-08-10 and re-checked 2026-08-13. Published vulnerabilities for the
WN579X3 family target a different and older web stack, mainly revision `-C`
firmware `231124` and earlier, through `adm.cgi`, `firewall.cgi`,
`ExportAllSettings.sh` and UPnP, plus CVE-2020-13117 in the `key` parameter of the
old login endpoint. No published issue was found for `wapi.cgi`, for the
`wifi_black_white` endpoint, or for the `-D` revision firmware analysed here.

## Discovery

Found by static analysis of the firmware image followed by dynamic confirmation
under emulation.
