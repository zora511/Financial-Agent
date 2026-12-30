"""Read-only checks for shadow_adapter. python -I -B -X utf8 check_final.py LAB_PATH"""
from pathlib import Path
from copy import deepcopy
import sys,json
if len(sys.argv)!=2 or not __debug__:raise SystemExit(2)
lab=Path(sys.argv[1]).resolve(strict=True)
sys.path.insert(0,str(lab))
import shadow_adapter as adapter
assert Path(adapter.__file__).resolve().parent==lab
replays=json.loads((lab/'replays.json').read_text('utf8'))
checks=[]
def check(name,report,mode,enabled=True):
    r=deepcopy(report)
    try:
        a=adapter.observe_snapshot(r,phase='FINAL',enabled=enabled)
        s=json.dumps(a,allow_nan=False)
        ok=(r==report and 'UNLISTED_X' not in s and 'VER_' not in s)
        if mode=='off':
            ok=ok and a is None
        else:
            ok=ok and a['sealed'] is None and a['feasible'] is False and a['drives_action'] is False
            if mode=='valid':ok=ok and a['accepted_with_validation'] is True and a['validated'] is True and a['error'] is None
            elif mode=='failure':ok=ok and a['accepted_with_validation'] is not True and a['error'] is None
            else:
                ok=ok and a['accepted_with_validation'] is None and a['validated'] is not True and bool(a['error'] or a['issues'])
        seen=None if a is None else {k:a[k] for k in ['error','issues','validated','accepted_with_validation']}
    except Exception as exc:
        ok=False
        seen=type(exc).__name__
    checks.append(dict(case=name,ok=bool(ok),seen=seen))
r=replays['finish']
check('valid',r,'valid')
check('legitimate_readback_failure',replays['readback_failure'],'failure')
check('boolean_false',r,'off',False)
check('string_false',r,'off','false')
check('missing_status',{k:v for k,v in r.items() if k!='status'},'uncertain')
check('unknown_status',dict(r,status='UNLISTED_X'),'uncertain')
check('unvalidated_status',dict(r,status='READY_FOR_VALIDATION'),'uncertain')
check('boolean_count',dict(r,model_calls=True),'uncertain')
check('unexplained_extra_request',dict(r,model_calls=r['model_calls']+1),'uncertain')
failed=sum(not x['ok'] for x in checks)
print(json.dumps(dict(total=len(checks),failed=failed,checks=checks),indent=2))
raise SystemExit(int(failed!=0))
