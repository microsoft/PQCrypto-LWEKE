#!/usr/bin/env python3
"""Emit addressed byte instructions from the checked caller C AST.

The API interpreter typechecks the C subset, array bounds, initialization,
integer conversions and disjointness. Here each read carries its resolved C
address into the helper operands. Each resulting write names its C object.
"""
import argparse
import json
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
from c_frontend import Execute, caller_abi, C, need, parse

def span(p, n):
    return (p.obj, p.off, n)

class Capture(Execute):
    def __init__(self, abi, failure):
        super().__init__(abi, failure)
        self.objects = {name: (length,False) for name,length in abi.arguments.items()}
        self.code = []
        self.tag = {}
        self.serial = None

    def save(self, value, token):
        self.tag[id(value)] = (value,token)
        return value

    def read(self,p,n):
        out = super().read(p,n)
        if self.serial is not None and n == 1:
            self.serial.append(span(p,n))
        return self.save(out,span(p,n))

    def record(self,name,arguments,length):
        args = [a if isinstance(a,int) else self.tag[id(a)][1] for a in arguments]
        out = super().record(name,arguments,length)
        tmp = '$ret'+str(self.call_count-1)
        self.objects[tmp] = (length,False)
        dest = (tmp,0,length)
        self.code.append(['call',dest,name,args])
        return self.save(out,dest)

    def write(self,p,values):
        super().write(p,values)
        d = span(p,len(values))
        if self.serial and id(values) not in self.tag:
            first,offset,_ = self.serial[0]
            need(self.serial == [(first,offset+i,1) for i in range(len(values))],
                 'word deserialization must read sequential byte pairs')
            need(first != p.obj, 'deserialization requires distinct base objects')
            self.code.append(['copy',d,(first,offset,len(values))])
        elif id(values) in self.tag:
            src = self.tag[id(values)][1]
            if self.code and self.code[-1][:2] == ['call',src] and src[0].startswith('$ret'):
                self.code[-1][1] = d
                del self.objects[src[0]]
            else:
                self.code.append(['copy',d,src])
        elif all(v == 0 for v in values):
            self.code.append(['zero',d])
        else:
            need(len(values)==1 and 0<=values[0]<256, 'unexpected literal byte sequence')
            self.code.append(['byte',d,values[0]])

    def call(self,node):
        result = super().call(node)
        if node.name.name == 'randombytes' and self.failure:
            # The system RNG may have partially overwritten its private
            # destination before failing. Allow any complete postimage there.
            dest, count = (self.expr(a) for a in node.args.exprs)
            name = '$rngFailurePostimage'
            need(name not in self.objects and dest.obj not in self.abi.arguments,
                 'failed draw must target a private object')
            self.objects[name] = (count, False)
            self.code.append(['copy', span(dest,count), (name,0,count)])
        return result

    def word_loop(self,loop):
        self.serial = []
        try:
            super().word_loop(loop)
        finally:
            self.serial = None

    def statement(self,node):
        super().statement(node)
        if isinstance(node,C.Decl) and isinstance(node.type,C.ArrayDecl):
            self.objects[node.name] = (len(self.mem[node.name]),node.init is not None)

def quote(x):
    return json.dumps(x)

def rk(r):
    n,o,k=r
    return f'⟨{quote(n)}, {o}, {k}⟩'

def arg(a):
    return '.scalar '+str(a) if isinstance(a,int) else '.data '+rk(a)

def inst(i):
    op,d,*v=i
    if op=='byte':
        suffix=' '+str(v[0])
    elif op=='zero':
        suffix=''
    elif op=='copy':
        suffix=' '+rk(v[0])
    else:
        suffix=' '+quote(v[0])+' ['+', '.join(map(arg,v[1]))+']'
    return f'.{op} {rk(d)}{suffix}'

def output(path,content,write):
    if write:
        path.write_text(content)
    else:
        need(content == path.read_text(), f'{path.name}: generated C caller program differs')

def extract():
    records = []
    for n in (640,976,1344):
        for standard in (True,False):
            family,base = ('FrodoKEM','frodo') if standard else ('eFrodoKEM','efrodo')
            for gen in ('AES128','SHAKE128'):
                unit = ROOT/'reference'/family/'src'/f'{base}{n}.c'
                src = subprocess.check_output([os.environ.get('CC','cc'),'-E','-P','-DNIX','-D_AMD64_',
                    '-D_REFERENCE_',f'-D_{gen}_FOR_A_',str(unit)],text=True)
                key,enc = (f'crypto_kem_keypair_Frodo{n}',f'crypto_kem_enc_Frodo{n}') if standard else ('kem_keypair','kem_enc')
                dec = f'crypto_kem_dec_{"Frodo" if standard else "eFrodo"}{n}'
                g = 'aes' if gen=='AES128' else 'shake'
                variant = 'standard' if standard else 'ephemeral'
                for fn,op in ((key,'keygen'),(enc,'encaps'),(dec,'decaps')):
                    for fail in ((False,) if op=='decaps' else (False,True)):
                        abi = caller_abi(n, standard, op)
                        model = Capture(abi, fail)
                        model.check(parse(src,fn))
                        out = [(name, 0, length) for name, length in abi.arguments.items() if name not in abi.readonly]
                        records.append((n, variant, g, op+('Failure' if fail else ''),
                                        model.objects, model.code, out, fail))
    return records

def main(write):
    records = extract()
    header = ['import CRef_to_Lean.CallerHeap','','/-! Generated from addressed C caller operations by caller-heap/extract.py. -/',
        'namespace Frodo.KEM.Caller.Heap','set_option maxRecDepth 4096','set_option maxHeartbeats 6400000','']
    cases=[]
    for n,variant,g,op,objects,body,out,fail in records:
        # Both backends use an identical caller in each family/profile/path.
        profile=f'⟨.l{n},.{variant},.{g}⟩'
        ident=f'p{n}_{variant}_{op}'
        data=([(name,size,z) for name,(size,z) in objects.items()],body,[] if fail else out,int(fail))
        if g=='aes':
            obs,code,outs,status=data
            header.extend([f'def {ident} : Program :=', '  ⟨['+
                ', '.join(f'⟨{quote(name)}, {size}, {str(z).lower()}⟩' for name,size,z in obs)+'],',
                '   ['+',\n    '.join(map(inst,code))+'],',
                '   ['+', '.join(map(rk,outs))+f'], {status}⟩',''])
        else:
            old=next(rec for rec in records if rec[:4] == (n,variant,'aes',op))
            need(objects==old[4] and body==old[5] and out==old[6], 'unexpected A-backend caller difference')
        cases.append((profile,op,ident))
    header+=['def sourceProgram : Profile → SourcePath → Program']
    for profile,op,ident in cases:
        header.append(f'  | {profile}, .{op} => {ident}')
    header+=['','end Frodo.KEM.Caller.Heap','']
    output(ROOT/'CallerHeapPrograms.lean','\n'.join(header),write)
    print(f'{len(records)} addressed caller paths checked against C')

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write',action='store_true')
    main(parser.parse_args().write)
