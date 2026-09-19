import subprocess, json, sys
src=open('parse_scn.py').read().split("b=open(sys.argv[1]")[0]
g={}; exec(src,g); R,variant=g['R'],g['variant']
f=subprocess.run(['find','pck_out','-name','*.scn'],capture_output=True,text=True).stdout.strip()
b=open(f,'rb').read(); BASE=b.find(b'RSRC')
r=R(b); r.p=BASE+0x10d
r.st(); r.u32(); r.u32(); r.u32(); n=r.u32() & 0x7fffffff
d={}
for i in range(n):
    try: k=variant(r); v=variant(r)
    except Exception as e: print("berhenti di entri", i, e); break
    d[k]=v
names=d['names'][1]; variants=d['variants']; nodes=d['nodes'][1]; nc=d['node_count']
i=0; out=[]
for k in range(nc):
    parent,owner,typ,nameidx,inst,pc = nodes[i:i+6]; i+=6
    props={}
    for _ in range(pc):
        nm,vi = nodes[i], nodes[i+1]; i+=2
        props[names[nm]] = variants[vi]
    gc=nodes[i]; i+=1; i+=gc
    out.append(dict(idx=k, parent=parent,
                    name=names[nameidx & 0x7fffffff],
                    type=(names[typ] if 0<=typ<len(names) else typ),
                    props=props))
print("konsumsi", i, "dari", len(nodes), "->", "PAS" if i==len(nodes) else "TIDAK PAS")
json.dump(out, open('nodes.json','w'), indent=1, default=str)
for nd in out[:7]:
    print(f"  [{nd['idx']:2}] parent={nd['parent']:3} {str(nd['type']):<9} {nd['name']:<18} {nd['props']}")
