import json
from pathlib import Path
from collections import Counter
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

def export(rows,folder):
    p=Path(folder); p.mkdir(parents=True,exist_ok=True)
    (p/'results.json').write_text(json.dumps(rows,indent=2),encoding='utf-8')
    pd.DataFrame(rows).to_csv(p/'results.csv',index=False)
    valid=[r for r in rows if 'score' in r]; df=pd.DataFrame(valid)
    levels=df['risk'].value_counts().to_dict() if valid else {}
    signs=Counter(w for r in valid for w in r['warnings']); domains=df['sender_domain'].value_counts().to_dict() if valid else {}
    for name,title,data,xlabel in [('risk_distribution','Risk score distribution',None,'Risk score'),('warning_signs','Warning sign frequency',signs,'Warning sign'),('sender_domains','Top sender domains',domains,'Sender domain')]:
        fig,ax=plt.subplots(figsize=(9,4.5),facecolor='#151515'); ax.set_facecolor('#151515'); ax.tick_params(colors='#c9c0ad'); ax.xaxis.label.set_color('#c9c0ad'); ax.yaxis.label.set_color('#c9c0ad'); ax.title.set_color('#f5f0e5'); [sp.set_color('#665a42') for sp in ax.spines.values()]
        if data is None: ax.hist([r['score'] for r in valid],bins=[0,20,40,60,80,101],edgecolor='#151515',color='#d4af37'); ax.set_xlabel(xlabel); ax.set_ylabel('Emails')
        elif data: ax.barh(list(data)[:10],list(data.values())[:10],color='#e8c77a' if name=='warning_signs' else '#d4af37'); ax.set_xlabel('Emails'); ax.set_ylabel(xlabel)
        else: ax.text(.5,.5,'No findings',ha='center',transform=ax.transAxes)
        ax.set_title(title); fig.tight_layout(); fig.savefig(p/(name+'.png'),dpi=130); plt.close(fig)
    lines=['PHISHSCAN | FORENSIC FINDINGS','Files processed: '+str(len(rows)), 'Risk levels: '+str(levels),'Warning frequencies: '+str(dict(signs)),'Sender domains: '+str(domains),'', 'Ranked findings:']
    for r in rows:
        integrity='MATCH' if r.get('sha256_before') and r.get('sha256_before')==r.get('sha256_after') else 'UNVERIFIED / CHANGED'
        lines.append(f"{r['file']}: {r.get('risk', 'ERROR')} {r.get('score','')} | SHA-256 {integrity} | {', '.join(r.get('warnings',[])) or r.get('error','No indicators')}")
    lines+=['','Scores are heuristic, not proof. Authentication headers are reported claims, not independently verified. URLs were not visited.']
    (p/'findings.txt').write_text('\n'.join(lines),encoding='utf-8')
