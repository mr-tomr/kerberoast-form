# Kerberoast-All via PC01 - Script Builder

### 🔗 [Open the live tool](https://mr-tomr.github.io/kerberoast-form-/)

A single-file, client-side web form that fills in and downloads the
[`kerberoast-all-via-pc01.sh`](scripts/kerberoast-all-via-pc01.sh) script.

Enter the lab values (PC01, DC, WinRM user/password, rubeus path, users JSON, wordlist),
then hit **Download .sh** and run it. No build step, no dependencies, no backend — one
HTML file with inline CSS/JS that runs entirely in the browser.

> Clicking `index.html` on github.com only shows the source. Use the live link above, or
> download the file and open it locally.

## What the script does

Refreshes a TGT via `Rubeus asktgt` over WinRM on PC01, enumerates every enabled
SPN-holding account — from a RustHound `*_users.json` dump when the path is readable,
else a live LDAP bind on the DC over the same WinRM channel — roasts each SPN
independently, cracks the `$krb5tgs$` hashes with `john` against rockyou, and verifies
each cracked credential with `nxc smb`. It ends with a cracked/uncracked report.

Requires (on the operator): `impacket-wmiexec`, `john`, `python3`; optional `nxc` for
verification.

## Fields

- **PC01 / DC / WinRM user+pass** — relay host, KRB target, and auth account.
- **Rubeus path, TGT path, powershell path** — absolute Windows paths on PC01.
- **Hash format / john --format / wordlist** — cracking parameters.
- **RustHound users JSON** — optional. If set and readable it is the SPN source;
  otherwise the script enumerates over LDAP itself (no dump or RSAT needed).
- **Work dir** — blank uses a throwaway `mktemp -d`; set one to keep potfiles.
- **Verify with nxc** — toggle the credential verification step.

Values are shell-quoted, so spaces and single quotes in the password survive. A
**Copy script** button and a **Load Example** preset are included.

## Hosting

GitHub Pages deploys `main` / root via `.github/workflows/pages.yml`. Since the file is
`index.html`, that URL loads it directly. To host it yourself, enable Pages under
**Settings → Pages** and point it at the root.

Authorised testing only.
