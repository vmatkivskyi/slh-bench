import json, sys
from collections import Counter
for path in sys.argv[1:]:
    d = json.load(open(path))
    print("==", path, d.get("mode"), d.get("revision"))
    for g in d["testGroups"]:
        if "SHA2-128" not in g["parameterSet"]: continue
        gk = {k: v for k, v in g.items() if k != "tests"}
        c = Counter()
        for t in g["tests"]:
            c["n"] += 1
            if "testPassed" in t: c["pass=%s" % t["testPassed"]] += 1
            if "hashAlg" in t: c["ha=%s" % t["hashAlg"]] += 1
            if "reason" in t: c["r=%s" % t["reason"]] += 1
        keys = sorted(set(k for t in g["tests"] for k in t))
        print(" ", gk, dict(c), keys)
