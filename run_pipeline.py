import argparse
from src.pipeline import read,prepare,process
from src.storage import merge
if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('--input',required=True); p.add_argument('--workers',type=int,default=1); p.add_argument('--limit',type=int,default=2000); a=p.parse_args(); items,errors=prepare(read(a.input,a.limit)); merge(process(items,a.workers)); print(len(items),'processed',errors)
