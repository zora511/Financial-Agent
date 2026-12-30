"""Offline regression. python -I -B -X utf8 check_decisions.py LAB_DIR"""
import sys,json
from pathlib import Path
from copy import deepcopy
if len(sys.argv)!=2 or not __debug__:raise SystemExit(2)
lab=Path(sys.argv[1]).resolve(strict=True)
sys.path.insert(0,str(lab))
import round_observer as obs,finance_checks as fin,fixtures_v2 as fx
assert all(Path(m.__file__).resolve().parent==lab for m in (obs,fin,fx))
points=json.loads(Path(__file__).with_name('decision_points.json').read_text('utf8'))
assert len(points)==len(set((p['scenario'],p['next_request']) for p in points))==15
checks=[]
def run(case,fn,*args):
    try:
        ok,seen=fn(*args)
        checks.append(dict(case=case,ok=bool(ok),seen=seen))
    except Exception as e:
        checks.append(dict(case=case,ok=False,seen=type(e).__name__))
def decision(point):
    args=deepcopy(point)
    r=args['report']
    o=obs.observe_rounds(r,budget=args['budget'])
    a=obs.suggest_next_step(o)
    last=r['rounds'][-1]['status']
    if last=='VALIDATION_FAILED' and point['controller_pending']:
        expected='RESUBMIT_CHECKS_ONLY'
    elif point['controller_pending']:
        expected='SUBMIT_FINISH'
    elif args['budget']['repair_attempts_remaining'] and args['budget']['requests_remaining']>=2:
        expected='REPAIR_THEN_RERUN'
    else:
        expected='STOP_INSUFFICIENT_BUDGET'
    ok=(args==point and not o['chain']['issues'] and o['budget']['source']=='CONTROLLER_SNAPSHOT'
        and a['action']==expected and a['feasible']==(expected!='STOP_INSUFFICIENT_BUDGET')
        and a['drives_action'] is False and o['sealing']['sealed'] is None
        and o['accepted_with_validation']['value'] is not True and 'VER_' not in json.dumps([a,o]))
    return ok,dict(action=a['action'],expected=expected,issues=o['chain']['issues'])
for p in points:run(p['scenario']+'_'+str(p['next_request']),decision,p)
def portfolio(name):
    c=deepcopy(next(x for x in fx.NEW_PORTFOLIO_CASES if x['id']=='Q18'))
    rows=c['reported']
    if name=='extra_month':rows.append(dict(rows[0],holding_month='2024-02'))
    if name=='other_month_conflict':rows[0]['delta']='-1'
    if name.startswith('two_empty'):
        c['returns']=[x for x in c['returns'] if not (x['holding_month']=='2023-12' and x['code'] in ('K11','K12'))]
        rows[0].update(valid_b=[],n_valid_b=0,n_missing_b=2,mean_b=None,delta=None)
        if name=='two_empty_one_missing':del rows[0]['delta']
    before=deepcopy(c)
    result=fin.check_monthly_portfolio(c['convention'],c['membership'],c['returns'],rows)
    label='CONTRACT_CONFORMING_NULL'
    conflict=name in ('other_month_conflict','extra_month')
    expected=name in ('one_empty','two_empty')
    flags=[item.get('contract')==label for item in result['recomputed']['months']]
    flag=result.get('contract')==label
    ok=(before==c and flag==expected and flags==[name=='two_empty',True]
        and result['total']==('CONFLICT' if conflict else 'UNKNOWN'))
    if name=='extra_month':ok=ok and 'REPORTED_MONTH_UNKNOWN' in result['pending']
    return ok,dict(total=result['total'],summary=flag,expected=expected,months=flags,pending=result['pending'])
for k in ('one_empty','other_month_conflict','extra_month','two_empty','two_empty_one_missing'):
    run(k,portfolio,k)
failed=sum(not x['ok'] for x in checks)
print(json.dumps(dict(total=len(checks),failed=failed,checks=checks),indent=2))
raise SystemExit(int(failed!=0))
