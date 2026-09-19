import struct
b=open('main.gdc.raw','rb').read()
ident_c, const_c, line_c, tok_c = struct.unpack_from('<4I', b, 0)
p=16
idents=[]
for _ in range(ident_c):
    ln=struct.unpack_from('<I',b,p)[0]; p+=4
    cs=[]
    for _ in range(ln):
        cs.append(struct.unpack('<I', bytes(x^0xb6 for x in b[p:p+4]))[0]); p+=4
    idents.append(''.join(map(chr,cs)))
def dv(p):
    t=struct.unpack_from('<I',b,p)[0]; p+=4; base=t&0xffff
    if base==1: return bool(struct.unpack_from('<i',b,p)[0]), p+4
    if base==2:
        if t&(1<<16): return struct.unpack_from('<q',b,p)[0], p+8
        return struct.unpack_from('<i',b,p)[0], p+4
    if base==3:
        if t&(1<<16): return struct.unpack_from('<d',b,p)[0], p+8
        return struct.unpack_from('<f',b,p)[0], p+4
    if base==4:
        n=struct.unpack_from('<I',b,p)[0]; p+=4
        s=b[p:p+n].decode('utf8','replace'); p+=(n+3)&~3
        return s,p
    return None,p
consts=[]
for _ in range(const_c):
    v,p = dv(p); consts.append(v)

T={}
names="""EMPTY ANNOTATION IDENTIFIER LITERAL LESS LESS_EQUAL GREATER GREATER_EQUAL EQUAL_EQUAL BANG_EQUAL
AND OR NOT AMP_AMP PIPE_PIPE BANG AMPERSAND PIPE TILDE CARET LESS_LESS GREATER_GREATER
PLUS MINUS STAR STAR_STAR SLASH PERCENT EQUAL PLUS_EQ MINUS_EQ STAR_EQ STARSTAR_EQ SLASH_EQ PERCENT_EQ
LL_EQ GG_EQ AMP_EQ PIPE_EQ CARET_EQ IF ELIF ELSE FOR WHILE BREAK CONTINUE PASS RETURN MATCH WHEN
AS ASSERT AWAIT BREAKPOINT CLASS CLASS_NAME CONST ENUM EXTENDS FUNC IN IS NAMESPACE PRELOAD SELF
SIGNAL STATIC SUPER TRAIT VAR VOID YIELD BRACKET_OPEN BRACKET_CLOSE BRACE_OPEN BRACE_CLOSE
PAREN_OPEN PAREN_CLOSE COMMA SEMICOLON PERIOD PERIOD_PERIOD PERIOD3 COLON DOLLAR ARROW UNDERSCORE
NEWLINE INDENT DEDENT CONST_PI CONST_TAU CONST_INF CONST_NAN VCS BACKTICK QUESTION ERROR EOF""".split()
for i,n in enumerate(names): T[i]=n
SYM={'LESS':'<','LESS_EQUAL':'<=','GREATER':'>','GREATER_EQUAL':'>=','EQUAL_EQUAL':'==','BANG_EQUAL':'!=',
 'AND':'and','OR':'or','NOT':'not','AMPERSAND':'&','PIPE':'|','TILDE':'~','CARET':'^','LESS_LESS':'<<',
 'GREATER_GREATER':'>>','PLUS':'+','MINUS':'-','STAR':'*','SLASH':'/','PERCENT':'%','EQUAL':'=',
 'PLUS_EQ':'+=','MINUS_EQ':'-=','STAR_EQ':'*=','BRACKET_OPEN':'[','BRACKET_CLOSE':']','BRACE_OPEN':'{',
 'BRACE_CLOSE':'}','PAREN_OPEN':'(','PAREN_CLOSE':')','COMMA':',','PERIOD':'.','COLON':':','DOLLAR':'$',
 'ARROW':'->','UNDERSCORE':'_','IF':'if','ELIF':'elif','ELSE':'else','FOR':'for','WHILE':'while',
 'BREAK':'break','CONTINUE':'continue','PASS':'pass','RETURN':'return','MATCH':'match','AS':'as',
 'EXTENDS':'extends','FUNC':'func','IN':'in','IS':'is','SELF':'self','VAR':'var','VOID':'void',
 'CONST':'const','STATIC':'static','CLASS_NAME':'class_name','AMP_AMP':'&&','PIPE_PIPE':'||','BANG':'!',
 'SEMICOLON':';','QUESTION':'?','AWAIT':'await','SIGNAL':'signal','ENUM':'enum','CLASS':'class'}
off = len(b) - tok_c*8
out=[]; indent=0; line=[]
for i in range(tok_c):
    a,_ln = struct.unpack_from('<2I', b, off+i*8)
    typ = (a & 0xff) & 0x7f
    idx = a >> 8
    nm = T.get(typ, f"T{typ}")
    if nm=='IDENTIFIER': line.append(idents[idx])
    elif nm=='LITERAL': line.append(repr(consts[idx]))
    elif nm=='ANNOTATION': line.append('@'+idents[idx])
    elif nm=='NEWLINE':
        out.append('    '*indent + ' '.join(line)); line=[]
    elif nm=='INDENT': indent+=1
    elif nm=='DEDENT': indent-=1
    elif nm=='EOF': break
    else: line.append(SYM.get(nm, f'<{nm}>'))
if line: out.append('    '*indent+' '.join(line))
open('main_decompiled.gd','w').write('\n'.join(out))
print('\n'.join(out))
