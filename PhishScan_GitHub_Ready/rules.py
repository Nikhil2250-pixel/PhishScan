import re, ipaddress
from urllib.parse import urlsplit
from email_parser import domain
KEYWORDS={'urgent','verify','password','suspended','immediately','final notice','act now'}
SHORTENERS={'bit.ly','tinyurl.com','t.co','is.gd'}
WEIGHTS={'Sender / reply-to mismatch':30,'IP-address URL':30,'Urgent or credential keywords':20,'HTTP URL':10,'URL user information':25,'Shortened URL':15,'Punycode domain':20,'Missing sender':15,'Reported authentication failure':20,'Malformed URL':10,'Missing Received header':5,'Malformed email':10}
def url_flags(url):
    flags=set()
    try:
        p=urlsplit(url); host=p.hostname
        if p.scheme.lower() not in ('http','https') or not host: return {'Malformed URL'}
        if p.scheme.lower()=='http': flags.add('HTTP URL')
        if p.username is not None: flags.add('URL user information')
        try: ipaddress.ip_address(host); flags.add('IP-address URL')
        except ValueError: pass
        if host in SHORTENERS: flags.add('Shortened URL')
        if any(x.startswith('xn--') for x in host.split('.')): flags.add('Punycode domain')
    except ValueError: flags.add('Malformed URL')
    return flags

def score(flags):
    n=min(100,sum(WEIGHTS[x] for x in flags)); return n, 'High' if n>=60 else 'Moderate' if n>=30 else 'Low'

def assess(headers,urls,body,defects):
    flags=set(); sender=domain(headers['From']); reply=domain(headers['Reply-To'])
    if not sender: flags.add('Missing sender')
    if sender and reply and sender!=reply: flags.add('Sender / reply-to mismatch')
    if not headers['Received']: flags.add('Missing Received header')
    if defects: flags.add('Malformed email')
    if re.search(r'\b(?:spf|dkim|dmarc)\s*=\s*(?:fail|softfail)\b',headers['Authentication-Results'],re.I): flags.add('Reported authentication failure')
    if any(re.search(r'\b'+re.escape(k)+r'\b',headers['Subject']+' '+body,re.I) for k in KEYWORDS): flags.add('Urgent or credential keywords')
    for u in urls: flags.update(url_flags(u))
    return sorted(flags)
