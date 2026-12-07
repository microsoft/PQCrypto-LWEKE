"""Restricted C frontend for the scalar caller instruction extractor.

The inputs are the public ABI, the helper ABI, and the selected C function
body. Each helper result is a fresh symbolic byte string. The frontend checks
C object accesses, initialized reads, helper arguments, and return paths.
The Lean proof assigns the mathematical meaning to the resulting operations.
"""
import re
from dataclasses import dataclass
from pycparser import c_ast as C, c_parser

TYPES = {'unsigned char':1, 'uint8_t':1, 'uint16_t':2, 'size_t':8, 'int':4, 'int8_t':1, 'uint32_t':4}

# A number is the required pointed-to element width. None denotes a scalar.
# memcpy has void-pointer parameters and is handled with explicit byte bounds.
POINTER_WIDTHS = {
    'clear_bytes': (1,None), 'randombytes': (1,None),
    'shake128': (1,None,1,None), 'shake256': (1,None,1,None),
    'frodo_sample_n': (2,None),
    'frodo_mul_add_as_plus_e': (2,2,2,1), 'frodo_mul_add_sa_plus_e': (2,2,2,1),
    'frodo_pack': (1,None,2,None,None), 'frodo_unpack': (2,None,1,None,None),
    'frodo_mul_add_sb_plus_e': (2,2,2,2), 'frodo_mul_bs': (2,2,2),
    'frodo_key_encode': (2,1), 'frodo_key_decode': (1,2),
    'frodo_add': (2,2,2), 'frodo_sub': (2,2,2),
    'ct_verify': (2,2,None), 'ct_select': (1,1,1,None,None),
}


def need(test, msg):
    if not test:
        raise ValueError(msg)


def parse(source, name):
    head = re.search(rf'(?m)^(?:static )?int {name}\([^;\n]*\)\s*\{{', source)
    need(head, f'missing body of {name}')
    # Top-level closing brace in GCC-preprocessed reference translation units.
    end = re.search(r'(?m)^\}', source[head.end():]); need(end, 'missing closing brace')
    body = source[head.start():head.end()+end.end()]
    body = re.sub(r'__attribute__\(\(aligned\(32\)\)\)', '', body)
    types = ('typedef unsigned char uint8_t; typedef signed char int8_t; typedef unsigned short uint16_t; '
             'typedef unsigned int uint32_t; typedef unsigned long size_t;\n')
    f = c_parser.CParser().parse(types+body).ext[-1]
    need(isinstance(f, C.FuncDef), 'expected function')
    return f


def type_width(decl):
    return TYPES[' '.join(decl.type.names)]


@dataclass(frozen=True)
class Ptr:
    obj: str
    off: int
    width: int


class Returned(Exception):
    pass


@dataclass(frozen=True)
class CallerABI:
    n: int
    sec: int
    arguments: dict
    readonly: frozenset


def caller_abi(n, standard, operation):
    """Byte counts and pointer modes at the C API boundary."""
    sec = {640: 16, 976: 24, 1344: 32}[n]
    d = 15 if n == 640 else 16
    pk = 16 + d*n
    sk = 2*sec + pk + 16*n
    ct = d*(n+8) + (2*sec if standard else 0)
    arguments, readonly = {
        'keygen': ({'pk': pk, 'sk': sk}, ()),
        'encaps': ({'ct': ct, 'ss': sec, 'pk': pk}, ('pk',)),
        'decaps': ({'ss': sec, 'ct': ct, 'sk': sk}, ('ct', 'sk')),
    }[operation]
    return CallerABI(n, sec, arguments, frozenset(readonly))


class Execute:
    def __init__(self, abi, failure):
        self.abi = abi
        self.failure = failure
        self.call_count = 0
        self.next_label = 256
        self.readonly = abi.readonly
        self.widths = {name: 1 for name in abi.arguments}
        self.mem = {name: self.fresh(length) if name in self.readonly else [None]*length
                    for name,length in abi.arguments.items()}
        self.env = {name: Ptr(name,0,1) for name in self.mem}
        self.public_writes = set()

    def fresh(self, length):
        first = self.next_label
        self.next_label += length
        return list(range(first, self.next_label))

    def record(self, name, arguments, length):
        self.call_count += 1
        return self.fresh(length)

    def read(self, p, n):
        need(isinstance(p, Ptr), 'non-pointer read')
        region = self.mem[p.obj]
        need(0 <= p.off <= p.off+n <= len(region), f'read bounds {p} +{n}')
        out = region[p.off:p.off+n]
        need(None not in out, f'uninitialized read of {p.obj}')
        return out

    def write(self, p, values):
        need(isinstance(p, Ptr) and p.obj not in self.readonly, f'illegal write {p}')
        dest = self.mem[p.obj]
        need(0 <= p.off <= p.off+len(values) <= len(dest), f'write bounds {p}')
        if values and p.obj in self.abi.arguments:
            self.public_writes.add(p.obj)
        dest[p.off:p.off+len(values)] = values

    def address(self, sub):
        need(isinstance(sub,C.ArrayRef), 'expected subscript')
        p, i = self.expr(sub.name), self.expr(sub.subscript)
        off = p.off+i*p.width
        need(0 <= off <= len(self.mem[p.obj]), 'out-of-object pointer')
        return Ptr(p.obj,off,p.width)

    def expr(self,e):
        if isinstance(e,C.ID): return self.env[e.name]
        if isinstance(e,C.Constant):
            need(e.type == 'int', 'unexpected literal'); return int(e.value,0)
        if isinstance(e,C.BinaryOp):
            a,b = self.expr(e.left),self.expr(e.right)
            if e.op == '!=': return a != b
            if e.op == '|' and isinstance(a,list) and isinstance(b,list):
                need(len(a)==len(b)==1, 'OR requires two int8 comparison masks')
                return self.record('mask_or', (a,b), 1)
            if e.op == '<<':
                need(isinstance(a,int) and 0 <= a and isinstance(b,int) and 0 <= b < 32
                     and a << b < 2**31, 'undefined signed shift')
                return a << b
            need(e.op in ('+','-','*','/'), f'unsupported arithmetic {e.op}')
            value = {'+':lambda:a+b,'-':lambda:a-b,'*':lambda:a*b,'/':lambda:a//b}[e.op]()
            need(0 <= value <= 2**31-1, 'unmodeled integer conversion'); return value
        if isinstance(e,C.UnaryOp):
            if e.op == '&': return self.address(e.expr)
            if e.op == 'sizeof': return type_width(e.expr.type)
        if isinstance(e,C.Cast) and isinstance(e.to_type.type,C.PtrDecl):
            p = self.expr(e.expr); width = type_width(e.to_type.type.type)
            need(width == 1 or (self.widths[p.obj] == width and p.off % width == 0),
                 'misaligned or incompatible pointed-to object')
            return Ptr(p.obj,p.off,width)
        if isinstance(e,C.FuncCall): return self.call(e)
        raise ValueError(f'unsupported expression: {e}')

    def call(self, node):
        name = node.name.name
        args = [self.expr(a) for a in node.args.exprs]
        W, s = self.write, self.abi
        n = s.n
        inputs = []
        def R(ptr,size):
            inputs.append((ptr,size))
            return self.read(ptr,size)
        if name != 'memcpy':
            signature = POINTER_WIDTHS[name]
            need(len(args)==len(signature),f'wrong argument count for {name}')
            for a,width in zip(args,signature):
                need((not isinstance(a,Ptr)) if width is None else (isinstance(a,Ptr) and a.width==width),
                     f'argument width mismatch for {name}')
        if name == 'memcpy':
            a,b,count = args
            need(a.obj != b.obj or a.off+count <= b.off or b.off+count <= a.off, 'overlapping memcpy')
            W(a,R(b,count)); return
        if name == 'clear_bytes':
            a,count = args; W(a,[0]*count); return
        if name == 'randombytes':
            dest,count = args; specargs = (count,)
        elif name in ('shake128','shake256'):
            dest,count,data,k = args; specargs = (R(data,k),count)
        elif name == 'frodo_sample_n':
            dest,k = args; count = 2*k; specargs = (R(dest,count),k)
        elif name in ('frodo_mul_add_as_plus_e','frodo_mul_add_sa_plus_e'):
            dest,a,b,seed = args; count = 16*n; specargs = (R(a,count),R(b,count),R(seed,16))
        elif name == 'frodo_pack':
            dest,count,a,k,d = args; specargs = (R(a,2*k),k,count,d)
        elif name == 'frodo_unpack':
            dest,k,a,length,d = args; count = 2*k; specargs = (R(a,length),length,k,d)
        elif name == 'frodo_mul_add_sb_plus_e':
            dest,b,sp,e = args; count = 128; specargs = (R(b,16*n),R(sp,16*n),R(e,count))
        elif name == 'frodo_mul_bs':
            dest,b,st = args; count = 128; specargs = (R(b,16*n),R(st,16*n))
        elif name == 'frodo_key_decode':
            dest,w = args; count = s.sec; specargs = (R(w,128),)
        elif name == 'ct_verify':
            a,b,k = args
            return self.record(name,(R(a,2*k),R(b,2*k),k),1)
        elif name == 'ct_select':
            dest,a,b,count,selector = args; specargs = (R(a,count),R(b,count),count,selector)
        elif name == 'frodo_key_encode':
            dest,msg = args; count = 128; specargs = (R(msg,s.sec),)
        elif name in ('frodo_add','frodo_sub'):
            dest,v,c = args; count = 128; specargs = (R(v,count),R(c,count))
        else: raise ValueError(f'unknown helper: {name}')
        if name == 'randombytes' and self.failure:
            need(dest.obj not in s.arguments and 0 <= dest.off <= dest.off+count <= len(self.mem[dest.obj]),
                 'failed draw must target a valid private buffer')
            self.record(name,specargs,0)
            return 1
        for inp,size in inputs:
            overlap = inp.obj == dest.obj and inp.off < dest.off+count and dest.off < inp.off+size
            same = inp.off == dest.off and size == count
            allowed = (name == 'frodo_sample_n' or
                       (name in ('frodo_add','frodo_sub') and inp == args[2]))
            need(not overlap or (same and allowed),f'unsupported helper overlap in {name}')
        W(dest,self.record(name,specargs,count))
        return 0

    def statement(self, node):
        if isinstance(node,C.Decl):
            t = node.type
            if isinstance(t,C.ArrayDecl):
                name = node.name; need(name not in self.env, 'shadowed name')
                width = type_width(t.type); size = self.expr(t.dim)*width
                need(node.init is None or (isinstance(node.init,C.InitList) and
                    [self.expr(v) for v in node.init.exprs] == [0]), 'unsupported initializer')
                self.widths[name] = width
                self.mem[name] = [None if node.init is None else 0]*size
                self.env[name] = Ptr(name,0,width)
            elif isinstance(t,C.TypeDecl):
                need(type_width(t)==1 and t.type.names==['int8_t'] and node.name not in self.env,
                     'unsupported scalar local')
                val = self.expr(node.init)
                need(isinstance(val,list) and len(val)==1,'invalid mask initialization')
                self.env[node.name] = val
            else:
                need(isinstance(t,C.PtrDecl) and node.name not in self.env, 'local declaration')
                p = self.expr(node.init); need(type_width(t.type)==p.width,'pointer type mismatch')
                self.env[node.name] = p
        elif isinstance(node,C.Assignment):
            need(node.op == '=', 'unsupported store')
            p = self.address(node.lvalue); val = self.expr(node.rvalue)
            need(p.width == 1 and 0 <= val < 256, 'unsupported store value'); self.write(p,[val])
        elif isinstance(node,C.Compound):
            for child in node.block_items or []: self.statement(child)
        elif isinstance(node,C.Return): raise Returned(self.expr(node.expr))
        elif isinstance(node,C.If):
            need(node.iffalse is None and isinstance(node.cond,C.BinaryOp) and node.cond.op == '!='
                and isinstance(node.cond.left,C.FuncCall) and node.cond.left.name.name == 'randombytes'
                and self.expr(node.cond.right) == 0, 'unexpected conditional path')
            if self.expr(node.cond): self.statement(node.iftrue)
        elif isinstance(node,C.For): self.word_loop(node)
        elif isinstance(node,C.FuncCall): self.call(node)
        else: raise ValueError(f'unsupported statement: {node}')

    def word_loop(self, loop):
        idx, = loop.init.decls
        need(idx.name=='i' and idx.type.type.names in (['int'],['size_t'])
             and self.expr(idx.init)==0, 'loop start')
        need(loop.cond.op=='<' and loop.cond.left.name=='i' and loop.next.op=='p++'
             and loop.next.expr.name=='i','loop range')
        bound = self.expr(loop.cond.right)
        assign, = loop.stmt.block_items if isinstance(loop.stmt,C.Compound) else [loop.stmt]
        need(isinstance(assign,C.Assignment) and assign.op=='=' and isinstance(assign.lvalue,C.ArrayRef)
             and isinstance(assign.lvalue.subscript,C.ID) and assign.lvalue.subscript.name=='i','word store')
        dest = self.env[assign.lvalue.name.name]
        need(dest.width==2 and dest.obj not in self.readonly, 'word write permission')
        def current_word(e):
            return (isinstance(e,C.ArrayRef) and isinstance(e.name,C.ID)
                    and e.name.name == assign.lvalue.name.name and isinstance(e.subscript,C.ID)
                    and e.subscript.name == 'i')
        value = assign.rvalue
        if current_word(value):
            self.read(dest,2*bound)
        elif isinstance(value,C.BinaryOp) and value.op=='&' and current_word(value.left):
            mask = self.expr(value.right)
            need(mask in (32767,65535), 'reduction mask is not a supported 2^D-1')
            result = self.record('frodo_reduce_q',(self.read(dest,2*bound),bound,mask.bit_length()),2*bound)
            self.write(dest,result)
        else:
            # Each accepted word expression is exactly low | (high << 8).
            # Source offsets are evaluated for *every* iteration, and the
            # resulting low and high byte labels occupy successive LE bytes.
            need(isinstance(value,C.Cast) and value.to_type.type.type.names==['uint16_t'],
                 'secret word load must narrow to uint16_t')
            expr = value.expr
            need(isinstance(expr,C.BinaryOp) and expr.op=='|' and isinstance(expr.right,C.BinaryOp)
                 and expr.right.op=='<<' and self.expr(expr.right.right)==8, 'invalid byte assembly')
            lo, hi = expr.left, expr.right.left
            if isinstance(hi,C.Cast):
                need(hi.to_type.type.type.names in (['uint32_t'],['uint16_t']), 'high byte widening')
                hi = hi.expr
            need(isinstance(lo,C.ArrayRef) and isinstance(hi,C.ArrayRef), 'invalid byte loads')
            content = []
            for i in range(bound):
                self.env['i'] = i
                for ref in (lo,hi):
                    ptr = self.address(ref)
                    need(ptr.width==1,'nonbyte secret input')
                    content.extend(self.read(ptr,1))
            self.env.pop('i',None)
            self.write(dest,content)

    def check(self, f):
        need(isinstance(f.decl.type.type, C.TypeDecl)
             and f.decl.type.type.type.names == ['int'], 'API return type')
        args = f.decl.type.args.params
        need([v.name for v in args] == list(self.abi.arguments),'API argument order')
        for arg in args:
            need(isinstance(arg.type,C.PtrDecl) and type_width(arg.type.type)==1,'API argument type')
            need(('const' in arg.type.type.quals) == (arg.name in self.readonly),'API const qualifier')
        try: self.statement(f.body)
        except Returned as ret: code = ret.args[0]
        else: raise ValueError('missing return')
        need(code == int(self.failure), 'unexpected return value')
        if self.failure:
            need(not self.public_writes, 'failed entropy draw modified a public buffer')
        else:
            for name in self.abi.arguments:
                if name not in self.readonly:
                    need(None not in self.mem[name], f'incomplete output buffer: {name}')
