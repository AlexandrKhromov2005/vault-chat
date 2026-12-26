import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
from scripts.vps import siem_backup_operator as op,siem_operator_transport as t

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.p=Path(self.tmp.name)/'kubeconfig';self.p.write_text('synthetic config');self.p.chmod(0o600)
    def access(self):return op.KubectlAccess(str(self.p),'explicit-context','kubectl')
    def test_explicit_config_and_context(self):
        a=self.access();self.assertEqual(a.prefix,['kubectl','--kubeconfig',str(self.p),'--context','explicit-context'])
        self.p.write_text('modified');
        with self.assertRaises(op.OperatorError):a._check_config()
        with self.assertRaises(op.OperatorError):op.KubectlAccess(str(self.p),'')
        self.p.chmod(0o644)
        with self.assertRaises(ValueError):self.access()
    def test_fixed_exec_scope(self):
        a=self.access();root=t.receipt.REPOSITORY_ROOT;args=['sh','-ec',t.PREPARE_SCRIPT,'repo',root,root+'/20261226T120000Z']
        with patch.object(a,'_run') as run:
            a.exec(t.POD,t.CONTAINER,args,timeout=30);run.assert_called_once()
        with patch.object(a,'_run') as run:
            for changed in [args[:2]+['different shell']+args[3:],args[:-1]+['/tmp'],['cat','secret']]:
                with self.assertRaises(op.OperatorError):a.exec(t.POD,t.CONTAINER,changed,timeout=30)
            with self.assertRaises(op.OperatorError):a.exec('other',t.CONTAINER,args,timeout=30)
            run.assert_not_called()
        with self.assertRaises(op.OperatorError):a.stream(t.POD,t.CONTAINER,['tar','-C','/tmp','-czf','-','repository'])
    def test_get_scope(self):
        a=self.access()
        with patch.object(a,'_run') as run:
            with self.assertRaises(op.OperatorError):a.get('secret','another','vault-siem')
            with self.assertRaises(op.OperatorError):a.get('pod','something','other-namespace')
            run.assert_not_called()

if __name__=='__main__':unittest.main()
