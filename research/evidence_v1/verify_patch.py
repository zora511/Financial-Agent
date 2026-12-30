r"""Synthetic regression checks for the project-external lab. No file writes or external calls.
D:\Anaconda\python.exe -I -B -X utf8 verify_patch.py PATH_TO_LAB
Run only on a reviewed lab copy. Output contains fixed test names and verdicts.
"""
from pathlib import Path
import copy, json, sys
if len(sys.argv)!=2 or not __debug__:raise SystemExit(2)
root=Path(sys.argv[1]).resolve(strict=True)
sys.path.insert(0,str(root))
import fixtures as fx,fixtures_v2 as v,round_observer as obs,finance_checks as fin
assert all(Path(m.__file__).resolve().parent==root for m in (fx,v,obs,fin))
rows=[]
def record(name,test):
    try:
        passed,seen=test()
        rows.append(dict(case=name,ok=bool(passed),observed=seen))
    except Exception as e:
        rows.append(dict(case=name,ok=False,observed='EXCEPTION_'+type(e).__name__))
def fixture(name):
    return copy.deepcopy(next(x['report'] for x in fx.ALL_ROUND_CASES if x['id']==name))
def event(name,report,rule):
    def check():
        data=copy.deepcopy(report)
        o=obs.observe_rounds(data)
        a=obs.suggest_next_step(o)
        accepted=o['accepted_with_validation']['value']
        ok=rule(a,accepted) and data==report and a['drives_action'] is False and o['sealing']['sealed'] is None
        return ok,dict(action=a['action'],feasible=a['feasible'],accepted=accepted)
    record(name,check)
stop=lambda a,v:a['feasible'] is False and v is not True
no_approval=lambda a,v:v is not True and a['feasible'] is False
event('normal_accept',fixture('C1'),lambda a,v:v is True and not a['feasible'])
event('normal_checks',fixture('P2'),lambda a,v:a['action']=='RESUBMIT_CHECKS_ONLY' and a['feasible'])
event('normal_finish',fixture('P1'),lambda a,v:a['action']=='SUBMIT_FINISH' and a['feasible'])
r=fixture('P1')
r.update(rounds=[dict(index=1,action='execute',status='BACKEND_ERROR',ok=False)],latest_valid_attempt_id=None,
         repair_attempts_remaining=2,model_calls_remaining=3)
event('backend_fatal',r,stop)
for key in ['status','call_count','execution_count','repair_count','unknown_event']:
    r=fixture('P1')
    if key=='status':r['status']=[]
    if key=='call_count':r['model_calls']=0
    if key=='execution_count':r['execution_count']=0
    if key=='repair_count':r['repair_count']=2
    if key=='unknown_event':r['rounds'].append(dict(index=2,action='other',status='SUCCESS'))
    event('live_'+key,r,stop)
for key in ['call_index','new_code','invalid_location','bool_index']:
    r=fixture('P2')
    h=r['validation_history'][0]
    if key=='call_index':h['model_call']=77
    if key=='new_code':r['rounds'][-1]['error_codes']=['UNLISTED']
    if key=='invalid_location':h['locations']=['checks.md not-a-location']
    if key=='bool_index':h['validation_index']=True
    event('checks_'+key,r,stop)
for key in ['fatal_status','stale','wrong_call','extra_history','missing_entry','duplicate_terminal','revoked','contradict_codes']:
    r=fixture('C1')
    h=r['validation_history'][0]
    if key=='fatal_status':r['status']='MODEL_ERROR'
    if key=='stale':h['attempt_id']='PRIOR_ATTEMPT'
    if key=='wrong_call':h['model_call']=1
    if key=='extra_history':r['validation_history'].append(dict(h,validation_index=2,model_call=3))
    if key=='missing_entry':r['validation_history']=[]
    if key=='contradict_codes':h['error_codes']=['EMPTY_ARTIFACT']
    if key=='duplicate_terminal':
        r['rounds'].insert(0,dict(action='model',status='authentication_error'))
        r['model_calls']=3
        h['model_call']=3
    if key=='revoked':
        r['rounds'].insert(1,dict(action='execute',status='RUNTIME_ERROR',ok=False))
        r.update(model_calls=3,execution_count=2,repair_count=1)
        h['model_call']=3
    for i,row in enumerate(r['rounds'],1):row['index']=i
    event('accepted_'+key,r,no_approval)
def finance(name,func,args,goal):
    def check():
        data=copy.deepcopy(args)
        d=func(*data)
        raw=json.dumps(d,allow_nan=False)
        echo='SYNTHETIC_PATH_MARKER' in raw
        ok=not echo and args==data and d['total'] in goal and d['sources']['executor_observed']=='NOT_AVAILABLE'
        return ok,dict(total=d['total'],method=d['method'],numeric=d['numeric'],echo=echo)
    record(name,check)
bad={'UNKNOWN','CONFLICT'}
for key in ['normal','unit_list','declared_unit_list','invalid_asof','unicode_month','huge_exponent','invalid_rule_echo','invalid_basis_echo','invalid_unit_echo','missing_denominator']:
    c=copy.deepcopy(fx.ASSET_CASES[0]); cv,t,r=c['convention'],c['table'],c['reported']
    if key=='unit_list':cv['ratio_unit']=[]
    if key=='declared_unit_list':r['ratio_unit']={}
    if key=='invalid_asof':cv['as_of']='2024-02-31'
    if key=='unicode_month':cv['as_of']='2024-²²-31'
    if key=='huge_exponent':r['value']='1e1000000'
    if key=='invalid_rule_echo':cv['rule_version']='C:/SYNTHETIC_PATH_MARKER'
    if key=='invalid_basis_echo':r['declared_basis']='C:/SYNTHETIC_PATH_MARKER'
    if key=='invalid_unit_echo':r['ratio_unit']='C:/SYNTHETIC_PATH_MARKER'
    if key=='missing_denominator':del r['denominator_value']
    finance('asset_'+key,fin.check_asset_return_rate,[cv,t,r],{'PASS'} if key=='normal' else bad)
for key in ['normal','valid_absent','valid_repeat','valid_wrong','bad_calendar','invalid_unit','subprecision_exact','subprecision_wrong','zero_without_sample']:
    c=copy.deepcopy(v.NEW_PORTFOLIO_CASES[0 if key!='zero_without_sample' else 4])
    cv,m,ret,rep=[c[k] for k in ('convention','membership','returns','reported')]
    row=rep[0]
    if key=='valid_absent':row.pop('valid_a')
    if key=='valid_repeat':row['valid_a'].append(row['valid_a'][0])
    if key=='valid_wrong':row['valid_a'][0]='DIFFERENT'
    if key=='bad_calendar':cv['holding_months']=[[]]
    if key=='invalid_unit':row['ratio_unit']=[]
    if key.startswith('subprecision'):
        cv['tolerance']='0.00000001'
        for x in ret:
            if x['holding_month']==row['holding_month'] and x['code'] in row['members_a']:x['return']='3.0000004'
        if key.endswith('exact'):row.update(mean_a='3.0000004',delta='1.0000004')
    goal={'PASS'} if key in ('normal','subprecision_exact') else {'CONFLICT'} if key in ('subprecision_wrong','valid_wrong','zero_without_sample') else bad
    finance('portfolio_'+key,fin.check_monthly_portfolio,[cv,m,ret,rep],goal)
print(json.dumps({'cases':len(rows),'failed':sum(not x['ok'] for x in rows),'details':rows},ensure_ascii=True,indent=2))
raise SystemExit(int(any(not x['ok'] for x in rows)))
