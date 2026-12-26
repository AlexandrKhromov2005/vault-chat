import base64
import hashlib
import unittest
from unittest import mock
from scripts.vps import cnpg_stage_install as stage, cnpg_active_profile as active

PROFILE = active.parse_stage_only_profile(postgres_image=stage.POSTGRES_IMAGE, operator_image=stage.OPERATOR_IMAGE)

class StageInstallTests(unittest.TestCase):
    def test_fresh_stage_creates_monitor_namespace_before_install(self):
        obj=object.__new__(stage.FreshRestoreStageInstaller)
        obj.preflight=mock.Mock(return_value='tight-network')
        obj.k=mock.Mock(return_value='')
        obj.create=mock.Mock()
        obj._install=mock.Mock()
        result=obj.stage()
        self.assertEqual(result['members'],12)
        obj.create.assert_called_once_with({'apiVersion':'v1','kind':'Namespace','metadata':{'name':'vault-chat-monitoring'}})
        obj._install.assert_called_once_with('tight-network')
        obj.k.return_value='namespace/vault-chat-monitoring'
        with self.assertRaises(stage.StageInstallError):obj.stage()
    def test_operator_manifest_requires_exact_artifact_and_pins_both_before_apply(self):
        raw = ('image: ' + stage.OPERATOR_TAG + '\n        imagePullPolicy: Always\nvalue: ' + stage.OPERATOR_TAG + '\n').encode()
        with self.assertRaises(stage.StageInstallError):
            stage.pinned_operator_yaml(raw, PROFILE)
        with mock.patch.object(stage, 'OPERATOR_YAML_BYTES', len(raw)), mock.patch.object(
                stage, 'OPERATOR_YAML_SHA256', hashlib.sha256(raw).hexdigest()):
            result = stage.pinned_operator_yaml(raw, PROFILE)
        self.assertEqual(result.count(stage.OPERATOR_IMAGE), 2)
        self.assertNotIn(stage.OPERATOR_TAG+'\n', result)
        self.assertIn('imagePullPolicy: IfNotPresent', result)
        self.assertNotIn('imagePullPolicy: Always', result)
        invalid = raw.replace(b'imagePullPolicy: Always', b'imagePullPolicy: Never')
        with mock.patch.object(stage, 'OPERATOR_YAML_BYTES', len(invalid)), mock.patch.object(
                stage, 'OPERATOR_YAML_SHA256', hashlib.sha256(invalid).hexdigest()):
            with self.assertRaises(stage.StageInstallError):
                stage.pinned_operator_yaml(invalid, PROFILE)

    def test_source_domain_credentials_exact_and_distinct(self):
        d = stage.DOMAINS[0]
        owner, runtime = [base64.b64encode(x).decode() for x in (b'a'*24,b'b'*24)]
        original = {'kind':'Secret','metadata':{'namespace':stage.NAMESPACE,'name':d.domain+'-db'},
                    'data':{'owner-password':owner,'runtime-password':runtime,'other':'must not copy'}}
        result=stage.domain_secret_objects(d, original)
        self.assertEqual([x['data']['password'] for x in result],[owner,runtime])
        self.assertEqual([x['metadata']['name'] for x in result],[d.owner_secret_name,d.runtime_secret_name])
        self.assertTrue(all(set(x['data'])=={'username','password'} for x in result))
        original['data']['runtime-password']=owner
        with self.assertRaises(stage.StageInstallError):
            stage.domain_secret_objects(d, original)

    def test_credentials_bad_identity_or_invalid_base64_rejected_without_value(self):
        d=stage.DOMAINS[0]
        original={'kind':'Secret','metadata':{'namespace':'foreign','name':d.domain+'-db'},'data':{}}
        with self.assertRaises(stage.StageInstallError):
            stage.domain_secret_objects(d,original)
        original['metadata']['namespace']=stage.NAMESPACE
        original['data']={'owner-password':'synthetic SECRET!!','runtime-password':'other'}
        with self.assertRaises(stage.StageInstallError) as err:
            stage.domain_secret_objects(d,original)
        self.assertNotIn('SECRET',str(err.exception))
