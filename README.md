# Security advisories

Vulnerability research by **Mohammad Shadab**.

Each advisory is published only after the affected vendor has been notified, and
each one records the fix status so that readers can tell whether they need to
act. Proof-of-concept exploit code is withheld.

## Advisories

| Advisory | Product | Type | Auth | Status |
|---|---|---|---|---|
| [OS command injection in `wapi.cgi` (`wifi_black_white`)](W1_wavlink_wifi_black_white.md) | WAVLINK WL-WN579X3-D | CWE-78, OS command injection, root | Required | **Fixed** in `M79X3D_V260828` |
| [Unauthenticated RCE in `upload.cgi` / `upload_settings.cgi`](https://github.com/Imshad18/CVE-request-wavlink-wl-wn579x3-d) | WAVLINK WL-WN579X3-D | CWE-121, stack buffer overflow to RCE, root | **None** | **Fixed** in `M79X3D_V261008` |

Both issues were reported to Wavlink, confirmed by the vendor, and fixed.
Updated firmware is available from the vendor:
https://docs.wavlink.xyz/Firmware/?category=Indoor+Repeater&model=WL-WN579X3-D

## Method

Findings are produced by static analysis of the firmware (Ghidra on the MIPS CGI
binaries) and then confirmed against an emulated instance of the real web server
before anything is reported. Nothing is published as a finding on the strength of
a traced call path alone.

Two practices that the write-ups document explicitly, because they are what makes
the results trustworthy:

- **Every fix is retested, with the old image as a simultaneous positive control**
  in the same session on the same harness. Without that control, "no crash on the
  new image" cannot be distinguished from a broken test setup.
- **Limits are stated rather than resolved in favour of a finding.** Where
  something was not demonstrated — ASLR behaviour on real hardware, or an
  untested firmware version — the advisory says so instead of assuming.

## Responsible disclosure

If you are a vendor and want to report an error in one of these advisories, or
coordinate on something not yet published, contact:

**shadabshkh008@gmail.com**

Vendor credit requests, corrections and fixed-version strings are all welcome and
will be reflected here.
