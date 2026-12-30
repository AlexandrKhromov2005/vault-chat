import unittest
from scripts.vps import combined_image_inventory as i,combined_backup_manifest as m

class ImageInventory(unittest.TestCase):
    def test_scaled_zero_workload_and_cronjob(self):
        deploy={'kind':'Deployment','spec':{'replicas':0,'template':{'spec':{'containers':[{'image':'vault-chat/gateway:x'}]}}}}
        job={'kind':'CronJob','spec':{'jobTemplate':{'spec':{'template':{'spec':{'containers':[{'image':'cron:x'}],'initContainers':[{'image':'init:x'}]}}}}}}
        self.assertEqual(i.workload_refs([deploy,job]),{'vault-chat/gateway:x','cron:x','init:x'})
    def test_selector_ambiguity_and_missing_image(self):
        self.assertEqual(i.app_tag('VAULT_IMAGE_TAG=one\nOTHER=ignored\n'),'one')
        for x in ('','VAULT_IMAGE_TAG=one\nVAULT_IMAGE_TAG=two','VAULT_IMAGE_TAG=one two'):
            with self.assertRaises(i.InventoryError):i.app_tag(x)
        pins=('pg:exact','cnpg:exact');refs={*pins,m.PIN,i.siem_staging.OPENSEARCH_IMAGE,i.siem_staging.COLLECTOR_IMAGE,*('vault-chat/'+s+':one' for s in i.APP_NAMES)}
        self.assertTrue(i.validate(refs,pins,'one'))
        for missing in ('vault-chat/gateway:one',i.siem_staging.OPENSEARCH_IMAGE,i.siem_staging.COLLECTOR_IMAGE):
            with self.assertRaises(i.InventoryError):i.validate(refs-{missing},pins,'one')
        with self.assertRaises(i.InventoryError):i.validate(refs,pins,'other')
        with self.assertRaises(i.InventoryError):i.validate(refs,pins,'one','preview')
