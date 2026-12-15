from pathlib import Path
import sqlite3,json,tempfile,os,sys,threading,logging
from logging.handlers import RotatingFileHandler
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from urllib.parse import urlsplit
from email import policy
from email.parser import BytesParser
from evidence import scan_folder,analyze_file
from rules import url_flags,score
from reporting import export
ROOT=Path(__file__).resolve().parent
OUTPUT=(Path(os.environ.get('LOCALAPPDATA', str(Path.home())))/'PhishScan'/'output') if getattr(sys,'frozen',False) else ROOT/'output'
OUTPUT.mkdir(parents=True,exist_ok=True)
logger=logging.getLogger('phishscan')
logger.setLevel(logging.INFO)
if not logger.handlers:
    handler=RotatingFileHandler(OUTPUT/'backend.log',maxBytes=1000000,backupCount=2,encoding='utf-8')
    handler.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(message)s'))
    logger.addHandler(handler)
logger.propagate=False
class SafeServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        logger.exception('Request failed')
DB=OUTPUT/'history.db'
SCAN_LOCK=threading.Lock()
def save(rows):
    DB.parent.mkdir(exist_ok=True)
    with sqlite3.connect(DB) as c:
        c.execute('CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, payload TEXT)'); c.execute('INSERT INTO scans(payload) VALUES (?)',(json.dumps(rows),))
def history():
    DB.parent.mkdir(exist_ok=True)
    with sqlite3.connect(DB) as c:
        c.execute('CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, payload TEXT)'); return [json.loads(x[0]) for x in c.execute('SELECT payload FROM scans ORDER BY id DESC LIMIT 20')]
class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        logger.info("HTTP %s", format % args)
    def send(self,data,kind='application/json',status=200):
        if not isinstance(data,bytes): data=json.dumps(data).encode()
        self.send_response(status); self.send_header('Content-Type',kind); self.send_header('Content-Length',str(len(data))); self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff'); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        path=urlsplit(self.path).path
        if path=='/': self.send((ROOT/'index.html').read_bytes(),'text/html; charset=utf-8')
        elif path=='/api/history': self.send(history())
        elif path.startswith('/output/') and path.split('/')[-1] in {'results.json','results.csv','findings.txt','risk_distribution.png','warning_signs.png','sender_domains.png'}:
            p=OUTPUT/path.split('/')[-1]; self.send(p.read_bytes(),'image/png' if p.suffix=='.png' else 'text/plain; charset=utf-8') if p.exists() else self.send({'error':'Run a scan first'},status=404)
        else: self.send({'error':'Not found'},status=404)
    def do_POST(self):
        try:
            if self.headers.get('Origin') not in (None,'http://127.0.0.1:5058','http://localhost:5058'): raise ValueError('Invalid origin')
            n=int(self.headers.get('Content-Length',0))
            if not 0<n<=20_000_000: raise ValueError('Invalid request size')
            raw=self.rfile.read(n); path=self.path
            if path=='/api/url':
                u=json.loads(raw)['url']; f=url_flags(u); s,l=score(f); self.send(dict(url=u,warnings=sorted(f),score=s,risk=l)); return
            if path=='/api/samples': rows=scan_folder(ROOT/'samples')
            elif path=='/api/scan':
                msg=BytesParser(policy=policy.default).parsebytes(('Content-Type: '+self.headers['Content-Type']+'\r\n\r\n').encode()+raw)
                rows=[]
                with tempfile.TemporaryDirectory() as tmp:
                    for i,part in enumerate(msg.iter_parts()):
                        name=Path((part.get_filename() or '').replace('\\','/')).name
                        if not name.lower().endswith('.eml'): continue
                        d=Path(tmp)/str(i); d.mkdir(); p=d/name; p.write_bytes(part.get_payload(decode=True) or b''); rows.append(analyze_file(p))
                if not rows: raise ValueError('Select EML files')
                rows.sort(key=lambda r:r.get('score',-1),reverse=True)
            else: self.send({'error':'Not found'},status=404); return
            with SCAN_LOCK:
                export(rows,OUTPUT); save(rows)
            self.send(rows)
        except Exception as e: self.send({'error':str(e)},status=400)
def serve():
    logger.info('Backend starting on port 5058'); SafeServer(('127.0.0.1',5058),Handler).serve_forever()
if __name__=='__main__': serve()
