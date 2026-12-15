from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
import re

class Links(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True); self.urls=[]; self.text=[]
    def handle_starttag(self, tag, attrs):
        self.urls.extend(v for k,v in attrs if k in ('href','src','action') and v and v.lower().startswith(('http://','https://')))
    def handle_data(self, data): self.text.append(data)

def domain(value):
    return parseaddr(value)[1].rpartition('@')[2].lower()

def parse_email(raw):
    msg=BytesParser(policy=policy.default).parsebytes(raw)
    headers={k:str(msg.get(k,'')) for k in ('From','To','Reply-To','Subject','Date','Message-ID','Authentication-Results')}
    headers['Received']=[str(x) for x in msg.get_all('Received',[])]
    urls=[]; texts=[]; defects=[str(type(d).__name__) for d in msg.defects]
    for part in msg.walk():
        if part.is_multipart() or part.get_content_disposition()=='attachment' or part.get_content_type() not in ('text/plain','text/html'): continue
        try: body=part.get_content()
        except (LookupError,UnicodeError,ValueError):
            body=(part.get_payload(decode=True) or b'').decode('utf-8','replace'); defects.append('Body decoding fallback')
        if part.get_content_type()=='text/html':
            p=Links(); p.feed(body); urls.extend(p.urls); body=' '.join(p.text)
        texts.append(body); urls.extend(x.rstrip('.,;!?)]') for x in re.findall(r'https?://[^\s<>"\']+',body,re.I))
    return headers, list(dict.fromkeys(urls)), '\n'.join(texts), defects
