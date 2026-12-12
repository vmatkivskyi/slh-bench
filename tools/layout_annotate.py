"""Layout experiment (README, "Same code, different binary"): copy of the sketch -> every function definition in
src/*.c and src/*.h gets the prefix SLH_HOT (empty, or section ".iram1.slh" with -DSLH_IRAM), and slh_dsa.c gets a
function of SLH_PAD bytes of c.nop that is called once from slh_ctx_setup, so -DSLH_PAD=N shifts the code behind it
by N bytes. Build with -fno-toplevel-reorder so that the pad stays in front of the rest of slh_dsa.c.
Edits the sketch directory in place: run it on a copy.
Usage: python3 -I tools/layout_annotate.py <copy_of_esp32/slh_verify_bench>"""
import re, sys, os, glob
d = sys.argv[1]
hot = ('#ifndef SLH_HOT\n#ifdef SLH_IRAM\n#define SLH_HOT __attribute__((section(".iram1.slh")))\n'
       '#else\n#define SLH_HOT\n#endif\n#endif\n')
n = 0
for f in sorted(glob.glob(os.path.join(d, 'src', '*.[ch]'))):
    lines = open(f).read().split('\n')
    out = []
    i = 0
    while i < len(lines):
        l = lines[i]
        if re.match(r'^(static |void |int |const |uint|size_t|bool|unsigned)', l) and '(' in l and \
           '=' not in l.split('(')[0] and not l.rstrip().endswith(';'):
            j = i
            while not (lines[j].rstrip().endswith('{') or lines[j].rstrip().endswith(';') or '{' in lines[j]):
                j += 1
            if '{' in lines[j] and not lines[j].rstrip().endswith(';') or lines[j].rstrip().endswith('{'):
                if not l.startswith('const slh_hash_backend'):
                    l = 'SLH_HOT ' + l
                    n += 1
        out.append(l)
        i += 1
    txt = '\n'.join(out)
    # put the macro after the include guard / first includes
    if f.endswith('.h'):
        txt = re.sub(r'(#define [A-Z_]+_H\n)', r'\1' + hot.replace('\\', '\\\\'), txt, count=1)
    else:
        txt = hot + txt
    if f.endswith('slh_dsa.c'):
        pad = ('#ifndef SLH_PAD\n#define SLH_PAD 0\n#endif\n#define SLH_STR2(x) #x\n#define SLH_STR(x) SLH_STR2(x)\n'
               '/* layout experiment: SLH_PAD bytes of c.nop in front of the code of this file */\n'
               'SLH_HOT __attribute__((noinline)) void slh_layout_pad(void) {\n'
               '    __asm__ volatile(".rept " SLH_STR(SLH_PAD) " / 2\\n c.nop\\n .endr");\n}\n')
        # after the includes
        k = txt.rfind('#include')
        k = txt.index('\n', k) + 1
        txt = txt[:k] + pad + txt[k:]
        txt = txt.replace('    memset(c, 0, sizeof *c);\n    c->p = p;', '    slh_layout_pad();\n    memset(c, 0, sizeof *c);\n    c->p = p;', 1)
        assert 'slh_layout_pad();' in txt
    open(f, 'w').write(txt)
print('annotated', n)
