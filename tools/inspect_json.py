import json, sys
from collections import Counter
for path in sys.argv[1:]:
    d = json.load(open(path))
    print("==", path, {k: (v if not isinstance(v, list) else len(v)) for k, v in d.items()})
    for g in d.get("testGroups", []):
        gk = {k: v for k, v in g.items() if k != "tests"}
        t = g["tests"][0] if g["tests"] else {}
        print("  group", gk, "ntests", len(g["tests"]))
        print("    test keys", {k: (len(v) if isinstance(v, str) else v) for k, v in t.items()})
