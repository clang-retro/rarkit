# BLAKE2sp reference built from Python's hashlib BLAKE2s tree parameters.
import hashlib, sys
def blake2sp(data):
    leaves=[]
    for i in range(8):
        chunk=b''.join(data[k:k+64] for k in range(64*i,len(data),512))
        h=hashlib.blake2s(fanout=8,depth=2,node_offset=i,node_depth=0,inner_size=32,last_node=(i==7))
        h.update(chunk); leaves.append(h.digest())
    r=hashlib.blake2s(fanout=8,depth=2,node_offset=0,node_depth=1,inner_size=32,last_node=True)
    r.update(b''.join(leaves)); return r.hexdigest()
for n in [0,1,63,64,65,511,512,513,1000,4096,100000]:
    d=bytes((i*7+3)&255 for i in range(n))
    print(n, blake2sp(d))
