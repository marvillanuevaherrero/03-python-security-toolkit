"""Offline security utilities. No network traffic is generated."""
import argparse, hashlib, ipaddress, json
from collections import Counter
from pathlib import Path

def sha256(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda:f.read(65536),b""): h.update(chunk)
    return h.hexdigest()
def manifest(root):
    if not root.is_dir() or root.is_symlink(): raise ValueError("Expected ordinary directory")
    result={}
    for path in sorted(root.rglob("*")):
        if path.is_symlink(): raise ValueError(f"Symlink not supported: {path}")
        if path.is_file(): result[path.relative_to(root).as_posix()]=sha256(path)
    return result
def verify(root,baseline):
    now=manifest(root)
    return { "added":sorted(now.keys()-baseline.keys()),
             "removed":sorted(baseline.keys()-now.keys()),
             "changed":sorted(k for k in now.keys()&baseline.keys() if now[k]!=baseline[k])}
def read_events(path):
    rows=[]
    for n,line in enumerate(path.read_text().splitlines(),1):
        if not line.strip():continue
        try:
            value=json.loads(line)
            if not isinstance(value,dict) or not isinstance(value.get("event"),str):raise ValueError("event object required")
            rows.append(value)
        except (json.JSONDecodeError,ValueError) as e:
            raise ValueError(f"{path.name}:{n}: {e}") from e
    return rows
def normalize(kind,value):
    if kind=="ip":return str(ipaddress.ip_address(value))
    if kind=="domain":return value.lower().rstrip(".")
    if kind=="sha256":
        if len(value)!=64 or any(c not in "0123456789abcdefABCDEF" for c in value):raise ValueError("Invalid SHA-256")
        return value.lower()
    raise ValueError("Unknown indicator type")
def match(events,indicators):
    lookup={k:{normalize(k,v) for v in values} for k,values in indicators.items()}
    fields={"ip":"source_ip","domain":"domain","sha256":"sha256"}
    results=[]
    for index,event in enumerate(events,1):
        for kind,values in lookup.items():
            value=event.get(fields[kind])
            if value is not None and (normalized:=normalize(kind,value)) in values:
                results.append({"event_index":index,"type":kind,"indicator":normalized,"timestamp":event.get("timestamp")})
    return results
def auth_alerts(events,threshold):
    if threshold<1:raise ValueError("threshold must be positive")
    counts=Counter(normalize("ip",e["source_ip"]) for e in events if e["event"]=="auth_failure")
    return [{"source_ip":key,"failures":n,"threshold":threshold} for key,n in sorted(counts.items()) if n>=threshold]
def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="command",required=True)
    for name in ("manifest","verify","ioc","auth"):
        s=sub.add_parser(name);s.add_argument("input",type=Path);s.add_argument("--out",type=Path,required=True)
        if name in ("verify","ioc"):s.add_argument("reference",type=Path)
        if name=="auth":s.add_argument("--threshold",type=int,default=5)
    a=p.parse_args()
    if a.command=="manifest":result=manifest(a.input)
    elif a.command=="verify":result=verify(a.input,json.loads(a.reference.read_text()))
    elif a.command=="ioc":result=match(read_events(a.input),json.loads(a.reference.read_text()))
    else:result=auth_alerts(read_events(a.input),a.threshold)
    a.out.parent.mkdir(parents=True,exist_ok=True)
    a.out.write_text(json.dumps(result,indent=2)+"\n")
    print(f"Saved {a.out}")
if __name__=="__main__":main()
