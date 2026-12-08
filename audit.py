import argparse
import csv
import ipaddress
import json
import re

def hostname(value):
    labels = value.rstrip(".").split(".")
    return len(value.rstrip(".")) <= 253 and all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", x) for x in labels)

def audit(rows):
    issues = []
    records = {}
    seen = set()
    for number, row in enumerate(rows, 2):
        name, kind, value = (str(row.get(k) or "").strip() for k in ("name","type","value"))
        name = name.lower().rstrip(".")
        kind = kind.upper()
        if not hostname(name):
            issues.append(f"row {number}: invalid owner")
            continue
        if kind in ("A","AAAA"):
            try:
                addr = ipaddress.ip_address(value)
                if addr.version != (4 if kind == "A" else 6):
                    raise ValueError()
                value = str(addr)
            except ValueError:
                issues.append(f"row {number}: invalid {kind} address")
                continue
        elif kind == "CNAME":
            value = value.lower().rstrip(".")
            if not hostname(value):
                issues.append(f"row {number}: invalid alias target")
                continue
        else:
            issues.append(f"row {number}: unsupported record type")
            continue
        key = (name,kind,value)
        if key in seen:
            issues.append(f"row {number}: duplicate record")
        seen.add(key)
        records.setdefault(name, {}).setdefault(kind,set()).add(value)
    aliases = {}
    for name, types in sorted(records.items()):
        if "CNAME" in types:
            if len(types)>1 or len(types["CNAME"])>1:
                issues.append(f"{name}: conflicting CNAME records")
            if len(types["CNAME"]) == 1:
                aliases[name] = next(iter(types["CNAME"]))
    cycles = set()
    for start in aliases:
        path = []
        node = start
        while node in aliases:
            if node in path:
                cycles.add(tuple(sorted(path[path.index(node):])))
                break
            path.append(node)
            node = aliases[node]
    issues.extend("alias cycle: "+", ".join(c) for c in sorted(cycles))
    return issues

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("inventory")
    args=parser.parse_args()
    try:
        with open(args.inventory, newline="", encoding="utf-8") as stream:
            reader=csv.DictReader(stream)
            if not {"name","type","value"}.issubset(reader.fieldnames or []):
                raise ValueError("Expected name,type,value columns")
            issues=audit(reader)
        print(json.dumps({"issues":issues},indent=2))
        return int(bool(issues))
    except (OSError, ValueError, csv.Error) as exc:
        parser.exit(2, f"Error: {exc}\n")

if __name__ == "__main__":
    raise SystemExit(main())
