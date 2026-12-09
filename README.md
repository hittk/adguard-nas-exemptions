# adguard-nas-exemptions

A generated AdGuard Home list that cancels one blocklist for one client.

AdGuard Home applies blocklists to every client and has no per-client switch for a
single list. `generate.py` reads HaGeZi's Anti-Piracy list and writes an allow rule
for each domain, limited to one client IP:

    @@||example.org^$client=192.168.10.162

Domains that also appear on the listed security blocklists (malware, phishing,
threat intelligence) are left out, so those keep applying to the client.

## Use

Add the raw URL of `nas-antipiracy-allow.txt` in AdGuard Home under
Filters > DNS blocklists > Add blocklist > Add a custom list. It must go under
blocklists, not allowlists, because the rules carry their own `@@` and `$client`.

## Updates

The workflow rebuilds the list every Monday and on manual run
(Actions > Rebuild allowlist > Run workflow). It commits only when rules change.
A run that parses too few domains, or cannot fetch a security list, fails and
leaves the previous file in place.

## Settings

Environment variables for `generate.py`: `CLIENT`, `SOURCE_URL`, `SECURITY_IDS`
(HostlistsRegistry filter ids), `OUTPUT`, `MIN_RULES`.
