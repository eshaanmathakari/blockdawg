"""One private retrospective read and a timed seed-availability check. No monitoring."""
from pathlib import Path
import argparse,datetime,json,time
from fetch import Tape
from feed import screen,SOURCE
from reporting import WARNING,write

def main():
    p=argparse.ArgumentParser(description=__doc__)
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--live',type=Path);mode.add_argument('--replay',type=Path)
    p.add_argument('--out',type=Path,required=True)
    p.add_argument('--timing',type=Path)
    a=p.parse_args()
    if a.out.exists() or a.timing and (a.timing.exists() or not a.live):p.error('use fresh output; time live mode only')
    clock=time.monotonic()
    t=Tape(a.live or a.replay,bool(a.live))
    initial=t.calls
    feed=t.ask('Llama')
    record=next(r for r in t.cache.values() if r.get('value')==feed)
    cutoff=int(datetime.datetime.fromisoformat(record['at']).timestamp())
    eligible=screen(feed,cutoff)
    selected=eligible[0] if eligible else None
    status='NO_VERIFIED_SEED' if selected else 'NO_ELIGIBLE_ENTRY'
    result=dict(notice=WARNING,asOf=record['at'],source=SOURCE,minimumUsd=1000000,sourceRows=len(feed['rows']),
                count=len(eligible),candidates=eligible)
    dry=dict(notice=WARNING,status=status,selected=selected,feedFields=feed['fields'],calls=t.calls,
             traceProduced=False,source=SOURCE,asOf=record['at'])
    a.out.mkdir(parents=True)
    write(a.out/'candidates.json',result)
    write(a.out/'dry-run.json',dry)
    title=selected['project'] if selected else 'No match'
    (a.out/'dry-run.md').write_text('# Private intake check\n\n'+WARNING+'\n\n'+status+' · '+title+
        '\n\n'+str(len(eligible))+' candidates in the saved [DefiLlama snapshot]('+SOURCE+'). '
        'Selected by latest incident date, ties in source order. No verified seed supplied to this run. '
        'No trace or terminal estimate produced. Elapsed intake time does not measure time to trace.\n')
    elapsed=time.monotonic()-clock
    if a.timing:
        write(a.timing,dict(seconds=round(elapsed,6),through='dry-run.md',status=status,
                            cached=record['at'] if t.calls==initial else None))
    print(len(feed['rows']),len(eligible),status,selected,feed['fields'])
if __name__=='__main__':main()
