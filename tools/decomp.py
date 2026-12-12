"""Split the hw-ll-1b -> hw-ll-2 saving into its parts from a -DSLH_LL_DECOMP run (valid cases only).
Usage: python3 tools/decomp.py results/esp32c3_supermini_decomp_O2.txt [results/esp32c3_supermini_decomp_noloop_O2.txt]
reads = hw-ll-1b - hw-ll-r4 (per one-block call); code path = hw-ll-r4 - hw-ll-c16 and sw-1b - sw-1b-c (per chain
continuation); skipped writes = hw-ll-c16 - hw-ll-2 (per continuation). With a second file (-DSLH_FILL_NOLOOP), also
what writing the bit length without the 8-iteration loop saves per thash one-block call."""
import sys
def load(fn):
    rows={}
    for l in open(fn):
        if not l.startswith('RESULT') or 'case=valid ' not in l: continue
        d=dict(kv.split('=',1) for kv in l.split()[1:]); rows[(d['set'],d['backend'])]=d
    return rows
A=load(sys.argv[1]); B=load(sys.argv[2]) if len(sys.argv)>2 else None
for s in ['128s','128f','128-24']:
    for name,R in [('loop',A)]+([('noloop',B)] if B else []):
        g=lambda b: float(R[(s,b)]['avg_cycles'])
        ob=int(R[(s,'hw-ll-2')]['one_block_calls']); oc=int(R[(s,'hw-ll-2')]['cont_calls'])
        p=(g('hw-ll-r4')-g('hw-ll-c16'))/oc; sp=(g('sw-1b')-g('sw-1b-c'))/oc
        print(f"{s:6} {name:7} hw-ll-1b={g('hw-ll-1b')/160e3:6.2f}ms hw-ll-2={g('hw-ll-2')/160e3:6.2f}ms  code path/cont: hw {p:6.1f} sw {sp:6.1f}  reads/call {(g('hw-ll-1b')-g('hw-ll-r4'))/ob:5.1f}  writes/cont {(g('hw-ll-c16')-g('hw-ll-2'))/oc:5.1f}")
    if B:
        for b in ['hw-ll-1b','hw-ll-2','sw-1b']:
            d=float(A[(s,b)]['avg_cycles'])-float(B[(s,b)]['avg_cycles'])
            n=int(A[(s,b)]['one_block_calls'])-int(A[(s,b)]['cont_calls'])
            print(f"   noloop saves {b}: {d:.0f} cycles = {d/n:.1f} per thash one-block call ({100*d/float(A[(s,b)]['avg_cycles']):.1f}%)")
