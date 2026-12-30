import json
import unittest
from unittest import mock
from scripts.vps import cnpg_activation_entry as entry

class EntryTests(unittest.TestCase):
    def test_exact_selector_only_no_credential_changes(self):
        old=b'OTHER=secret-value\nVAULT_IMAGE_TAG=old\n'
        self.assertEqual(entry.updated_env(old,'candidate-1'),b'OTHER=secret-value\nVAULT_IMAGE_TAG=candidate-1\n')
        for bad in (b'OTHER=x\n',b'VAULT_IMAGE_TAG=a\nVAULT_IMAGE_TAG=b\n'):
            with self.assertRaises(entry.EntryError):entry.updated_env(bad,'candidate')
        with self.assertRaises(entry.EntryError):entry.updated_env(old,'bad;tag')
    def test_all_imported_image_revisions_must_match(self):
        c=mock.Mock();c.IMAGES=('auth','calls');sha='a'*40
        def observed(args,capture):
            ref=args[-1]
            return json.dumps({'status':{'repoTags':[ref]},'info':{'imageSpec':{'config':{'Labels':{
                'org.opencontainers.image.revision':sha if 'auth' in ref else 'b'*40}}}}})
        c.run.side_effect=observed
        with self.assertRaises(entry.EntryError):entry.verify_image_revisions(c,'candidate',sha)
        c.check_images.assert_called_once_with('candidate')
