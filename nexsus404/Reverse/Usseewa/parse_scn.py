import struct, sys, json

class R:
    def __init__(s,b): s.b,s.p=b,0
    def u32(s):
        v=struct.unpack_from('<I',s.b,s.p)[0]; s.p+=4; return v
    def i32(s):
        v=struct.unpack_from('<i',s.b,s.p)[0]; s.p+=4; return v
    def u64(s):
        v=struct.unpack_from('<Q',s.b,s.p)[0]; s.p+=8; return v
    def i64(s):
        v=struct.unpack_from('<q',s.b,s.p)[0]; s.p+=8; return v
    def f32(s):
        v=struct.unpack_from('<f',s.b,s.p)[0]; s.p+=4; return v
    def f64(s):
        v=struct.unpack_from('<d',s.b,s.p)[0]; s.p+=8; return v
    def st(s):
        n=s.u32(); v=s.b[s.p:s.p+n].split(b'\0')[0].decode('utf8','replace'); s.p+=n; return v
    def pad(s,n):
        extra=4-(n%4)
        if extra<4: s.p+=extra

def variant(r):
    t=r.u32()
    if t==1: return None
    if t==2: return bool(r.u32())
    if t==3: return r.i32()
    if t==4: return r.f32()
    if t==5: return r.st()
    if t==10: return ['Vector2', r.f32(), r.f32()]
    if t==20: return ['Color', r.f32(), r.f32(), r.f32(), r.f32()]
    if t==22:
        nc=r.u32(); ab=bool(nc & 0x80000000); nc&=0x7fffffff
        sub=r.u32(); return ['NodePath', ab, [r.u32() for _ in range(nc+sub)]]
    if t==24:
        ty=r.u32()
        if ty==0: return None
        if ty==1: return ['ExtRes', r.u32()]
        if ty==2: return ['IntRes', r.u32()]
        if ty==3: return ['ExtResIdx', r.u32()]
        raise ValueError(f"object subtype {ty} @ {r.p-4:#x}")
    if t==26:
        n=r.u32() & 0x7fffffff; d={}
        for _ in range(n): k=variant(r); d[str(k)]=variant(r)
        return d
    if t==30:
        n=r.u32() & 0x7fffffff; return [variant(r) for _ in range(n)]
    if t==31:
        n=r.u32(); v=r.b[r.p:r.p+n]; r.p+=n; r.pad(n); return ['bytes', v.hex()]
    if t==32:
        n=r.u32(); return ['i32[]',[r.i32() for _ in range(n)]]
    if t==33:
        n=r.u32(); return ['f32[]',[r.f32() for _ in range(n)]]
    if t==34:
        n=r.u32(); return ['str[]',[r.st() for _ in range(n)]]
    if t==40: return r.i64()
    if t==41: return r.f64()
    if t==44: return r.st()
    if t==45: return ['Vector2i', r.i32(), r.i32()]
    if t==48:
        n=r.u32(); return ['i64[]',[r.i64() for _ in range(n)]]
    raise ValueError(f"variant {t} @ {r.p-4:#x}")

b=open(sys.argv[1],'rb').read()
BASE=b.find(b"RSRC")
r=R(b); r.p=BASE+4
be,real64,vmaj,vmin,vfmt = (r.u32() for _ in range(5))
rtype=r.st(); md=r.u64(); flags=r.u32()
if flags & 2: uid=r.u64()
if flags & 8: r.st()
for _ in range(11): r.u32()
strings=[r.st() for _ in range(r.u32())]
ne=r.u32()
for _ in range(ne):
    r.st(); r.st()
    if flags & 2: r.u64()
internal=[(r.st(), r.u64()) for _ in range(r.u32())]
r.p=BASE+internal[0][1]
rt=r.st(); pc=r.u32()
props={}
def gets(r):
    i=r.u32()
    if i & 0x80000000:
        n=i & 0x7fffffff; v=r.b[r.p:r.p+n].split(b'\0')[0].decode('utf8','replace'); r.p+=n; return v
    return strings[i]
for _ in range(pc):
    props[gets(r)]=variant(r)
json.dump(props, open('bundled.json','w'), indent=1, default=str)
bd=props['_bundled']
print("kunci _bundled:", list(bd.keys()))
