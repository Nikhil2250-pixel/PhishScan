from pathlib import Path
from evidence import scan_folder
from reporting import export
from backend import serve,save
import json
ROOT=Path(__file__).resolve().parent
if __name__=='__main__':
    rows=[]
    while True:
        try:
            choice=input('\nPHISHSCAN | 1 Load folder | 2 View email | 3 High risk | 4 Export | 5 Web dashboard | 6 Sample scan | 0 Exit\n> ').strip()
            if choice=='0': break
            if choice in ('1','6'):
                rows=scan_folder(ROOT/'samples' if choice=='6' else input('Folder path: ').strip('" ')); save(rows)
                for i,r in enumerate(rows,1): print(i,r['file'],r.get('risk','ERROR'),r.get('score',''))
            elif choice=='2':
                i=int(input('Email number: ')); print(json.dumps(rows[i-1],indent=2) if 1<=i<=len(rows) else 'Invalid number')
            elif choice=='3': print(json.dumps([r for r in rows if r.get('risk')=='High'],indent=2))
            elif choice=='4': export(rows,ROOT/'output'); print('Saved to output folder')
            elif choice=='5': serve()
            else: print('Invalid choice')
        except (ValueError,OSError,IndexError) as e: print('Error:',e)
        except (KeyboardInterrupt,EOFError): break
