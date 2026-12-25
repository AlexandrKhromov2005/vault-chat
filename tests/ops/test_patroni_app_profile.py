import copy
import unittest

from scripts.vps import patroni_app_profile as m, patroni_four_profile as p


def fixture():
    apps=[];jobs=[]
    for d in p.domain_profiles():
        def ref(name,key):return {'name':name,'valueFrom':{'secretKeyRef':{'name':d.domain+'-db','key':key}}}
        def obj(kind,name,c):
            return {'apiVersion':'apps/v1' if kind=='Deployment' else 'batch/v1','kind':kind,
                    'metadata':{'name':name,'namespace':p.APP_NAMESPACE},
                    'spec':{'template':{'metadata':{'labels':{'app':name}},'spec':{'automountServiceAccountToken':False,'containers':[c]}}}}
        def url(role,variable):return 'postgres://'+role+':$('+variable+')@'+d.domain+'-postgres:5432/'+d.database+'?sslmode=disable'
        apps.append(obj('Deployment',d.domain,{'name':d.domain,'env':[ref('RUNTIME_DB_PASSWORD','runtime-password'),
                    {'name':d.domain.upper()+'_DATABASE_URL','value':url(d.runtime,'RUNTIME_DB_PASSWORD')}]}))
        cp='CALLS_' if d.domain=='calls' else 'MIGRATION_'
        runtime='CALLS_RUNTIME_DB_PASSWORD' if d.domain=='calls' else 'MIGRATION_RUNTIME_PASSWORD'
        env=[ref('OWNER_PASSWORD','owner-password'),{'name':cp+'DATABASE_URL','value':url(d.owner,'OWNER_PASSWORD')},ref(runtime,'runtime-password')]
        if d.domain!='calls':env.append({'name':'MIGRATION_SERVICE','value':d.domain})
        jobs.append(obj('Job',d.domain+'-migrate',{'name':d.domain+'-migrate','command':['/usr/local/bin/'+('calls-migrate' if d.domain=='calls' else 'migrate')],'env':env}))
    return apps,jobs


class CutoverPlan(unittest.TestCase):
    def test_exact_four_domains_and_preprovisioned_jobs(self):
        apps,jobs=fixture();original=copy.deepcopy((apps,jobs))
        plan=m.build_cutover_plan(apps,jobs)
        self.assertEqual((apps,jobs),original)
        self.assertEqual(len(plan['deployments']),4)
        self.assertEqual(len(plan['migration_jobs']),4)
        for d,dp,j in zip(p.domain_profiles(),plan['deployments'],plan['migration_jobs']):
            patch=dp['strategic_merge_patch']['spec']['template']['spec']['containers'][0]
            self.assertIn(d.primary_fqdn,patch['env'][0]['value'])
            env=j['spec']['template']['spec']['containers'][0]['env']
            self.assertIn({'name':'CALLS_RUNTIME_ROLE_MODE' if d.domain=='calls' else 'MIGRATION_RUNTIME_MODE','value':'preprovisioned'},env)
            self.assertTrue(any(d.primary_fqdn in e.get('value','') for e in env))
            self.assertFalse(any(e.get('valueFrom',{}).get('secretKeyRef',{}).get('key')=='runtime-password' for e in env))
    def test_fail_closed_wrong_role_namespace_label_and_mode(self):
        for case in range(7):
            a,j=fixture();c=a[0]['spec']['template']['spec']['containers'][0]
            jc=j[0]['spec']['template']['spec']['containers'][0]
            if case==0:c['env'][1]['value']=c['env'][1]['value'].replace('auth_app','auth')
            elif case==1:a[0]['metadata']['namespace']='other'
            elif case==2:a[0]['spec']['template']['metadata']['labels']['app']='chat'
            elif case==3:c['env'].append({'name':'OWNER','valueFrom':{'secretKeyRef':{'name':'auth-db','key':'owner-password'}}})
            elif case==4:jc['env'].append({'name':'MIGRATION_RUNTIME_MODE','value':'managed'})
            elif case==5:jc['command']=['/bin/sh']
            else:j.append(copy.deepcopy(j[0]))
            with self.subTest(case=case),self.assertRaises(m.PatroniAppProfileError):m.build_cutover_plan(a,j)
