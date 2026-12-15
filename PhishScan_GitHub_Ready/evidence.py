import hashlib
from pathlib import Path
from email_parser import parse_email,domain
from rules import assess,score

def sha256(data): return hashlib.sha256(data).hexdigest()
def analyze_file(path):
    path=Path(path); raw=path.read_bytes(); before=sha256(raw)
    try:
        h,u,b,d=parse_email(raw); flags=assess(h,u,b,d); n,level=score(flags)
        return dict(file=path.name,headers=h,urls=u,sender_domain=domain(h['From']) or '(unknown)',warnings=flags,score=n,risk=level,sha256_before=before,sha256_after=sha256(path.read_bytes()),defects=d)
    except Exception as exc:
        return dict(file=path.name,error=str(exc),sha256_before=before,sha256_after=sha256(path.read_bytes()))

def scan_folder(folder):
    folder=Path(folder)
    if not folder.is_dir(): raise ValueError('Choose an existing folder')
    results=[]
    for p in sorted(folder.iterdir()):
        if p.is_file() and p.suffix.lower()=='.eml':
            try: results.append(analyze_file(p))
            except OSError as e: results.append(dict(file=p.name,error=str(e)))
    return sorted(results,key=lambda r:r.get('score',-1),reverse=True)
