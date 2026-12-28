import json,stat,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from scripts.vps import nats_ha_base_capture as m,nats_quiesce as q


class BaseSelectionTests(unittest.TestCase):
    def test_environment_duplicate_or_missing_selector_refused(self):
        good=b'VAULT_IMAGE_TAG=fixture\nBACKUP_AGE_RECIPIENT=age1fixture\n'
        with patch.object(m.entry,'secure_read',return_value=good):
            self.assertEqual(m._env(Path('/fixture'))[1:],('fixture','age1fixture'))
        for raw in (good+b'VAULT_IMAGE_TAG=other\n',good.replace(b'age1fixture',b'wrong'),good.replace(b'fixture\n',b'a/b\n',1)):
            with patch.object(m.entry,'secure_read',return_value=raw),self.assertRaises(q.QuiesceError):m._env(Path('/fixture'))

    def test_configuration_inventory_never_includes_active_ha_marker(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'secrets').mkdir();(root/'.env.push').touch();(root/'.env.preview').touch()
            with patch.object(m,'_regular_owned'),patch.object(m,'_directory_owned'),patch.object(m,'_secret_inventory'):
                files=m._config_paths(root);self.assertIn('.env.cnpg',files);self.assertIn('deployments/docker-compose.push.yml',files)
                self.assertIn('deployments/docker-compose.preview-media.yml',files);self.assertNotIn('.env.nats_ha',files)
                (root/'.env.nats_ha').symlink_to(root/'missing')
                with self.assertRaisesRegex(q.QuiesceError,'active HA marker'):m._config_paths(root)

    def test_secret_permissions_match_generated_service_layout_not_unrestricted_owners(self):
        root=Path('/fixture/secrets')
        def info(mode,kind=stat.S_IFREG,owner=(0,0),links=1):
            return SimpleNamespace(st_mode=kind|mode,st_uid=owner[0],st_gid=owner[1],st_nlink=links)
        allowed=[('rpc/nats/tls.key',False,0o400,(65532,65532)),('rpc/auth/ca.pem',False,0o644,(65532,65532)),
                 ('auth_jwt_public.pem',False,0o444,(65532,65532)),('tls/privkey.pem',False,0o600,(0,0)),
                 ('rpc',True,0o755,(65532,65532)),('rpc/nats',True,0o700,(65532,65532)),
                 ('nats-routes/ca/ca.key',False,0o600,(0,0)),('rpc-ca/ca.pem',False,0o644,(0,0))]
        denied=[('rpc/nats/tls.key',False,0o644,(65532,65532)),('rpc/nats/tls.key',False,0o400,(65532,99)),
                ('rpc/nats/ca.pem',False,0o664,(65532,65532)),('rpc/nats',True,0o775,(65532,65532)),
                ('nats-routes/ca/ca.key',False,0o600,(65532,65532)),('other.key',False,0o600,(65532,65532)),
                ('turn_secret',False,0o644,(0,0))]
        for rows,valid in ((allowed,True),(denied,False)):
            for name,directory,mode,owner in rows:
                path=root/name;owners,private=m._secret_policy(path.relative_to(root).parts,directory=directory)
                check=m._directory_owned if directory else m._regular_owned
                with self.subTest(name=name,mode=mode,owner=owner),patch.object(m,'_metadata',return_value=info(mode,stat.S_IFDIR if directory else stat.S_IFREG,owner)):
                    if valid:check(path,owners=owners,private=private)
                    else:
                        with self.assertRaises(q.QuiesceError):check(path,owners=owners,private=private)
        with patch.object(m,'_metadata',return_value=info(0o400,owner=(65532,65532),links=2)),self.assertRaises(q.QuiesceError):
            m._regular_owned(root/'rpc/nats/tls.key',private=True,owners=(m.ROOT_OWNER,m.SERVICE_OWNER))

    def test_image_selection_includes_stopped_apps_and_reviewed_broker(self):
        profile=SimpleNamespace(postgres_image='ghcr.io/cnpg/pg@sha256:'+'a'*64,operator_image='ghcr.io/cnpg/operator@sha256:'+'b'*64)
        pin=m.broker.NATS_IMAGE
        selected=[f'vault-chat/{app}:fixture' for app in m.receipt.APPLICATION_IMAGES]
        repo,digest=pin.rsplit('@',1);repo=repo.split(':',1)[0]
        local=[*profile.__dict__.values(),*['docker.io/'+x for x in selected],'docker.io/library/'+repo+'@'+digest,'docker.io/library/redis:8']
        def listing(refs):
            return ('REF TYPE DIGEST SIZE PLATFORMS LABELS\n'+'\n'.join(f"{r} application/vnd.oci.image.index.v1+json {r.rsplit('@',1)[1] if '@' in r else 'sha256:'+'1'*64} 1MiB linux/amd64 -" for r in refs)+'\n').encode()
        def item(kind,image):
            spec={'containers':[{'image':image}]}
            return {'kind':kind,'spec':spec if kind=='Pod' else {'template':{'spec':spec}}}
        class Transport:
            binary='k3s'
            def _cluster(self,end):pass
            def read_list(self,kind,namespace,*,timeout):
                rows={'pods':[item('Pod',pin)],'deployments':[item('Deployment',selected[0])],'statefulsets':[item('StatefulSet','redis:8')]}[kind]
                return json.dumps({'kind':'List','items':rows})
        with patch.object(m.k,'bounded_output',return_value=listing(local)):
            actual=m._images(Transport(),profile,'fixture',60);self.assertTrue(set(selected)<=set(actual));self.assertIn(pin,actual)
        self.assertTrue(m._local_image_exists(m._image_rows(listing(local)),pin))
        self.assertFalse(m._local_image_exists({repo+'@'+digest:'sha256:'+'2'*64},pin))
        self.assertFalse(m._local_image_exists({repo+':2.15.4-alpine':digest},pin))
        self.assertFalse(m._local_image_exists({'unrelated@'+digest:digest},pin))
        with patch.object(m.k,'bounded_output',return_value=listing([x for x in local if 'nats@' not in x])):
            with self.assertRaises(q.QuiesceError):m._images(Transport(),profile,'fixture',60)
