import threading, webbrowser, tkinter as tk
from tkinter import messagebox
from backend import Handler, ThreadingHTTPServer, OUTPUT
import os

def main():
    root=tk.Tk(); root.title('PhishScan Gold'); root.geometry('460x240'); root.configure(bg='#101010')
    try: server=ThreadingHTTPServer(('127.0.0.1',5058),Handler)
    except OSError as e:
        messagebox.showerror('PhishScan','Cannot start backend. Close the previous PhishScan server and retry.\n'+str(e)); root.destroy(); return
    threading.Thread(target=server.serve_forever,daemon=True).start()
    url='http://127.0.0.1:5058'
    tk.Label(root,text='PhishScan Gold',font=('Segoe UI',24,'bold'),bg='#101010',fg='#d4af37').pack(pady=(20,8))
    tk.Label(root,text='Backend running • Keep this window open',bg='#101010',fg='white').pack()
    tk.Button(root,text='Open dashboard',command=lambda:webbrowser.open(url),bg='#d4af37',fg='black').pack(pady=12)
    tk.Button(root,text='Open reports folder',command=lambda:os.startfile(str(OUTPUT))).pack()
    def close():
        server.shutdown(); server.server_close(); root.destroy()
    root.protocol('WM_DELETE_WINDOW',close)
    tk.Button(root,text='Exit PhishScan',command=close).pack(pady=8)
    root.after(300,lambda:webbrowser.open(url)); root.mainloop()
if __name__=='__main__': main()
