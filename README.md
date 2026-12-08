# Dns Zone Inventory Audit

Review proposed DNS changes offline before handing them to a DNS administrator. Accepts CSV inventories of A, AAAA and CNAME records. Flags invalid addresses, duplicate records, conflicting aliases and alias loops. No network queries or credentials required.

```sh
python3 audit.py example.csv
python3 -m unittest -v
```

Exit codes: 0 clean, 1 findings, 2 input error. This is an inventory checker, not a complete DNS zone parser; MX, TXT, wildcard owners and DNSSEC are outside scope. External alias targets are allowed and are not resolved.
