"""Read-only acceptance tests for the lab. Use -I -B -X utf8 and pass the lab path."""
from pathlib import Path
from copy import deepcopy
import json,sys
if len(sys.argv)!=2 or not __debug__:raise SystemExit(2)
lab=Path(sys.argv[1]).resolve(strict=True)
sys.path.insert(0,str(lab))
import round_observer as obs,finance_checks as fin,fixtures as fx,fixtures_v2 as v
assert all(Path(m.__file__).resolve().parent==lab for m in (obs,fin,fx,v))
trace=json.loads(Path(__file__).with_name('replays.json').read_text('utf8'))
checks=[]
def test(name,func):
    try:
        ok,seen=func()
        checks.append(dict(case=name,ok=bool(ok),seen=seen))
    except Exception as e:
        checks.append(dict(case=name,ok=False,seen=type(e).__name__))
def event(name,r,expect):
    def check():
        inputs=deepcopy(r)
        observation=obs.observe_rounds(inputs)
        advice=obs.suggest_next_step(observation)
        actual=observation['accepted_with_validation']['value']
        ok=(actual is True if expect else actual is not True)
        ok=ok and inputs==r and advice['feasible'] is False and advice['drives_action'] is False
        ok=ok and observation['sealing']['sealed'] is None
        return ok,dict(accepted=actual,issues=observation['chain']['issues'],advice=advice['action'])
    test(name,check)
assert len(trace)==10
for name,r in trace.items():event(name,r,r['status']=='STRUCTURE_VALIDATED')
r=deepcopy(trace['structure_repair'])
r['validation_history'][-1]['attempt_id']=r['validation_history'][0]['attempt_id']
event('wrong_current_attempt',r,False)
r=deepcopy(trace['checks_only'])
r['validation_history'][0]['attempt_id']='UNRELATED'
event('different_ids_without_reexecution',r,False)
r=deepcopy(trace['structure_repair'])
r['rounds'].pop(2)
for i,e in enumerate(r['rounds'],1):e['index']=i
r['validation_history'][-1].update(model_call=3,attempt_id='VER_1')
r['validation_history'][0]['repair_triggered']=False
r.update(latest_valid_attempt_id='VER_1',model_calls=3,execution_count=1,repair_count=0)
event('invalid_structure_not_repaired',r,False)
for field,value in [('model_calls',1),('execution_count',0),('repair_count',2),('status','MODEL_BUDGET_EXHAUSTED')]:
    r=deepcopy(trace['finish']);r[field]=value
    event('contradict_'+field,r,False)
def portfolio(name):
    c=deepcopy(next(x for x in v.NEW_PORTFOLIO_CASES if x['id']=='Q18'))
    row=c['reported'][-1]
    if name=='omitted_keys':
        del row['mean_b'],row['delta']
    if name=='wrong_zero':row['delta']='0'
    if name=='incomplete_members':row.pop('valid_b')
    result=fin.check_monthly_portfolio(c['convention'],c['membership'],c['returns'],c['reported'])
    month=result['recomputed']['months'][-1]
    label='CONTRACT_CONFORMING_NULL'
    pair=(result.get('contract')==label,month.get('contract')==label)
    ok=pair==((True,True) if name=='explicit_null' else (False,False))
    if name=='wrong_zero':ok=ok and result['total']=='CONFLICT'
    return ok,dict(total=result['total'],summary=pair[0],month=pair[1])
for k in ['explicit_null','omitted_keys','wrong_zero','incomplete_members']:
    test(k,lambda:portfolio(k))
def asset(key):
    c=deepcopy(fx.ASSET_CASES[0])
    c['convention'][key]=[]
    result=fin.check_asset_return_rate(c['convention'],c['table'],c['reported'])
    return result['total']=='UNKNOWN',result['total']
for k in ['missing_policy','completeness']:test(k,lambda:asset(k))
failed=sum(not x['ok'] for x in checks)
print(json.dumps(dict(total=len(checks),failed=failed,checks=checks),ensure_ascii=True,indent=2))
raise SystemExit(int(failed!=0))
