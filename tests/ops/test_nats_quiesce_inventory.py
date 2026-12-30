"""Pure synthetic tests for the source-only NATS quiesce inventory parser."""
from copy import deepcopy
import json
from pathlib import Path
import sys

import unittest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.vps import nats_quiesce as q
from scripts.vps import nats_quiesce_inventory as inventory


def deployment_object(name, replicas, *, containers=None, uid=None, generation=2):
    container_names = list(containers or [name])
    return {
        'apiVersion': 'apps/v1',
        'kind': 'Deployment',
        'metadata': {
            'name': name,
            'namespace': q.NAMESPACE,
            'uid': uid or f'uid-deployment-{name}',
            'generation': generation,
        },
        'spec': {
            'replicas': replicas,
            'selector': {'matchLabels': {'app': name}},
            'template': {
                'metadata': {'labels': {'app': name}},
                'spec': {
                    'containers': [
                        {'name': container, 'image': f'example.invalid/{name}:{container}'}
                        for container in container_names
                    ],
                },
            },
        },
        'status': {
            'observedGeneration': generation,
            'replicas': replicas,
            'updatedReplicas': replicas,
            'readyReplicas': replicas,
            'availableReplicas': replicas,
            'conditions': [
                {'type': 'Available', 'status': 'True'},
                {'type': 'Progressing', 'status': 'True'},
            ],
        },
    }


def replicaset_object(app, replicas, *, name=None, uid=None, deployment_name=None,
                      containers=None, selector=None, labels=None):
    rs_name = name or f'{app}-rs-1'
    rs_uid = uid or f'uid-rs-{app}-1'
    owner_name = deployment_name or app
    selected_labels = labels or {'app': app, 'pod-template-hash': f'hash-{app}'}
    selected_selector = selector or {'matchLabels': dict(selected_labels)}
    container_names = list(containers or [app])
    return {
        'apiVersion': 'apps/v1',
        'kind': 'ReplicaSet',
        'metadata': {
            'name': rs_name,
            'namespace': q.NAMESPACE,
            'uid': rs_uid,
            'ownerReferences': [{
                'apiVersion': 'apps/v1',
                'kind': 'Deployment',
                'name': owner_name,
                'uid': f'uid-deployment-{owner_name}',
                'controller': True,
            }],
        },
        'spec': {
            'replicas': replicas,
            'selector': selected_selector,
            'template': {
                'metadata': {'labels': dict(selected_labels)},
                'spec': {
                    'containers': [
                        {'name': container, 'image': f'example.invalid/{app}:{container}'}
                        for container in container_names
                    ],
                },
            },
        },
        'status': {
            'replicas': replicas,
            'readyReplicas': replicas,
            'availableReplicas': replicas,
        },
    }


def pod_object(app, name, uid, *, rs_name=None, rs_uid=None, labels=None,
               containers=None, init_containers=()):
    owner_name = rs_name or f'{app}-rs-1'
    owner_uid = rs_uid or f'uid-rs-{app}-1'
    pod_labels = labels
    if pod_labels is None:
        pod_labels = {'app': app, 'pod-template-hash': f'hash-{app}'}
    container_names = list(containers or [app])
    spec = {
        'containers': [
            {'name': container, 'image': f'example.invalid/{app}:{container}'}
            for container in container_names
        ],
    }
    if init_containers:
        spec['initContainers'] = [
            {'name': container, 'image': f'example.invalid/{app}:{container}'}
            for container in init_containers
        ]
    statuses = [{
        'name': container,
        'ready': True,
        'restartCount': 0,
        'image': f'example.invalid/{app}:{container}',
        'imageID': 'sha256:' + '0' * 64,
        'containerID': f'containerd://cid-{name}-{container}',
        'state': {'running': {'startedAt': '2026-12-26T00:00:00Z'}},
        'lastState': {},
    } for container in container_names]
    status = {
        'phase': 'Running',
        'conditions': [
            {'type': 'Initialized', 'status': 'True'},
            {'type': 'Ready', 'status': 'True'},
            {'type': 'ContainersReady', 'status': 'True'},
            {'type': 'PodScheduled', 'status': 'True'},
        ],
        'containerStatuses': statuses,
    }
    if init_containers:
        status['initContainerStatuses'] = [{
            'name': container,
            'ready': True,
            'restartCount': 0,
            'state': {'terminated': {'exitCode': 0, 'reason': 'Completed'}},
        } for container in init_containers]
    return {
        'apiVersion': 'v1',
        'kind': 'Pod',
        'metadata': {
            'name': name,
            'namespace': q.NAMESPACE,
            'uid': uid,
            'labels': pod_labels,
            'ownerReferences': [{
                'apiVersion': 'apps/v1',
                'kind': 'ReplicaSet',
                'name': owner_name,
                'uid': owner_uid,
                'controller': True,
            }],
        },
        'spec': spec,
        'status': status,
    }


def make_fixture(*, replicas=None, scaled_zero=(), container_names=None,
                 extra_deployments=(), extra_replicasets=(), extra_pods=()):
    counts = dict(inventory.EXPECTED_REPLICAS)
    if replicas:
        counts.update(replicas)
    for name in scaled_zero:
        counts[name] = 0
    names_by_app = container_names or {}
    deployments = []
    replicasets = []
    pods = []
    for name in q.FIXED_DEPLOYMENTS:
        containers = names_by_app.get(name, [name])
        count = counts[name]
        deployments.append(deployment_object(name, count, containers=containers))
        replicasets.append(replicaset_object(name, count, containers=containers))
        for index in range(1, count + 1):
            pods.append(pod_object(
                name, f'{name}-pod-{index}', f'uid-pod-{name}-{index}',
                containers=containers,
            ))
    deployments.extend(extra_deployments)
    replicasets.extend(extra_replicasets)
    pods.extend(extra_pods)
    return {
        'deployments': deployments,
        'replicasets': replicasets,
        'pods': pods,
    }


def raw_lists(fixture):
    def wrap(items):
        return json.dumps({
            'apiVersion': 'v1',
            'kind': 'List',
            'items': items,
        })
    return (
        wrap(fixture['deployments']),
        wrap(fixture['replicasets']),
        wrap(fixture['pods']),
    )


def parse_fixture(fixture, **kwargs):
    deployments, replicasets, pods = raw_lists(fixture)
    return inventory.parse_inventory(deployments, replicasets, pods, **kwargs)


def snapshot_fixture(fixture, **kwargs):
    deployments, replicasets, pods = raw_lists(fixture)
    return inventory.parse_inventory_snapshot(
        deployments, replicasets, pods, **kwargs,
    )


def find_deployment(fixture, name):
    return next(
        item for item in fixture['deployments']
        if item['metadata']['name'] == name
    )


def find_replicaset(fixture, app):
    return next(
        item for item in fixture['replicasets']
        if item['metadata']['name'] == f'{app}-rs-1'
    )


def find_pod(fixture, app):
    return next(
        item for item in fixture['pods']
        if item['metadata']['labels'].get('app') == app
    )


class InventoryPositiveTests(unittest.TestCase):
    def test_parses_exact_fixed_states_with_stable_pod_order(self):
        fixture = make_fixture()
        fixture['pods'].reverse()
        states = parse_fixture(fixture)
        self.assertIsInstance(states, list)
        self.assertEqual([state.name for state in states],
                         list(q.FIXED_DEPLOYMENTS))
        for index, name in enumerate(q.FIXED_DEPLOYMENTS):
            count = inventory.EXPECTED_REPLICAS[name]
            self.assertEqual(states[index], q.DeploymentState(
                namespace=q.NAMESPACE,
                name=name,
                uid=f'uid-deployment-{name}',
                replicas=count,
                pods=tuple(
                    q.PodIdentity(f'{name}-pod-{item}',
                                  f'uid-pod-{name}-{item}')
                    for item in range(1, count + 1)
                ),
                ready=True,
            ))
        deployments, replicasets, pods = raw_lists(fixture)
        self.assertEqual(
            inventory.parse_inventory(
                deployments.encode('utf-8'),
                replicasets.encode('utf-8'),
                pods.encode('utf-8'),
            ),
            states,
        )

    def test_snapshot_returns_container_metadata_bound_to_uid_chain(self):
        fixture = make_fixture(container_names={'chat': ['chat', 'metrics']})
        snapshot = snapshot_fixture(fixture)
        self.assertIsInstance(snapshot, inventory.InventorySnapshot)
        self.assertEqual(len(snapshot), 5)
        self.assertEqual(list(snapshot), list(snapshot.deployments))
        self.assertEqual(snapshot[0].name, 'gateway')
        self.assertEqual(len(snapshot.containers), 8)
        for record in snapshot.containers:
            self.assertIsInstance(record, inventory.ContainerIdentity)
            self.assertEqual(record.namespace, q.NAMESPACE)
            self.assertEqual(record.deployment_uid,
                             f'uid-deployment-{record.deployment_name}')
            state = next(
                item for item in snapshot.deployments
                if item.name == record.deployment_name
            )
            self.assertIn(q.PodIdentity(record.pod_name, record.pod_uid),
                          state.pods)
            self.assertTrue(record.container_id.startswith('containerd://'))
            self.assertIsNotNone(record.image_id)
        self.assertEqual(len({item.container_id for item in snapshot.containers}),
                         len(snapshot.containers))
        chat = [
            item.container_name for item in snapshot.containers
            if item.deployment_name == 'chat'
        ]
        self.assertEqual(chat, ['chat', 'metrics'])

    def test_opaque_pod_names_do_not_guess_deployment_identity(self):
        fixture = make_fixture()
        for pod in fixture['pods']:
            if pod['metadata']['labels']['app'] == 'gateway':
                pod['metadata']['name'] = (
                    'arbitrary-opaque-' + pod['metadata']['uid']
                )
        states = parse_fixture(fixture)
        gateway = next(state for state in states if state.name == 'gateway')
        self.assertEqual(gateway.uid, 'uid-deployment-gateway')
        self.assertEqual(gateway.replicas, 3)
        self.assertTrue(all(pod.name.startswith('arbitrary-opaque-')
                            for pod in gateway.pods))
        containers = snapshot_fixture(fixture).containers
        self.assertEqual(
            {item.deployment_name for item in containers
             if item.pod_name.startswith('arbitrary-opaque-')},
            {'gateway'},
        )

    def test_scaled_zero_requires_no_pods_and_returns_zero_state(self):
        for name in q.FIXED_DEPLOYMENTS:
            with self.subTest(scaled_zero=name):
                fixture = make_fixture(scaled_zero=(name,))
                states = parse_fixture(fixture)
                state = next(item for item in states if item.name == name)
                self.assertEqual(state.replicas, 0)
                self.assertEqual(state.pods, ())
                self.assertIs(state.ready, False)
                snapshot = snapshot_fixture(fixture)
                self.assertFalse(any(
                    item.deployment_name == name
                    for item in snapshot.containers
                ))
        all_zero = parse_fixture(
            make_fixture(scaled_zero=q.FIXED_DEPLOYMENTS),
        )
        self.assertTrue(all(
            state.replicas == 0 and state.pods == () and state.ready is False
            for state in all_zero
        ))

    def test_old_empty_owned_replicaset_is_allowed(self):
        fixture = make_fixture(extra_replicasets=[replicaset_object(
            'gateway', 0, name='gateway-rs-old', uid='uid-rs-gateway-old',
        )])
        states = parse_fixture(fixture)
        self.assertEqual([state.name for state in states],
                         list(q.FIXED_DEPLOYMENTS))
        self.assertEqual(
            next(state for state in states if state.name == 'gateway').replicas,
            3,
        )

    def test_expected_uid_binding_and_public_aliases(self):
        fixture = make_fixture()
        expected = {
            name: f'uid-deployment-{name}' for name in q.FIXED_DEPLOYMENTS
        }
        self.assertEqual(parse_fixture(fixture, expected_uids=expected),
                         parse_fixture(fixture))
        self.assertEqual(
            parse_fixture(fixture, expected_deployment_uids=expected),
            parse_fixture(fixture),
        )
        deployments, replicasets, pods = raw_lists(fixture)
        self.assertEqual(
            inventory.parse_kubernetes_inventory(
                deployments, replicasets, pods,
            ),
            parse_fixture(fixture),
        )
        self.assertEqual(
            inventory.parse_inventory_with_containers(
                deployments, replicasets, pods,
            ).deployments,
            snapshot_fixture(fixture).deployments,
        )

    def test_match_expression_selector_is_supported_without_overlap(self):
        fixture = make_fixture()
        media = find_deployment(fixture, 'media')
        media['spec']['selector'] = {
            'matchExpressions': [{
                'key': 'app',
                'operator': 'In',
                'values': ['media'],
            }],
        }
        states = parse_fixture(fixture)
        self.assertEqual(
            next(state for state in states if state.name == 'media').replicas,
            1,
        )

    def test_clean_terminated_init_container_is_accepted(self):
        fixture = make_fixture()
        chat_pod = find_pod(fixture, 'chat')
        chat_pod['spec']['initContainers'] = [{
            'name': 'init',
            'image': 'example.invalid/chat:init',
        }]
        chat_pod['status']['initContainerStatuses'] = [{
            'name': 'init',
            'ready': True,
            'restartCount': 0,
            'state': {'terminated': {'exitCode': 0, 'reason': 'Completed'}},
        }]
        chat = next(
            state for state in parse_fixture(fixture)
            if state.name == 'chat'
        )
        self.assertEqual(chat.replicas, 1)


class InventoryOwnershipTests(unittest.TestCase):
    def assert_rejected(self, fixture, *, codes=None, **kwargs):
        deployments, replicasets, pods = raw_lists(fixture)
        with self.assertRaises(q.QuiesceError) as caught:
            inventory.parse_inventory(
                deployments, replicasets, pods, **kwargs,
            )
        if codes is not None:
            self.assertIn(caught.exception.code, codes)
        return caught.exception

    def test_rejects_uid_spoof_duplicate_identity_and_bad_owner_chain(self):
        def mutate(path, value):
            def apply(fixture):
                target = fixture
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
            return apply

        def delete(path):
            def apply(fixture):
                target = fixture
                for key in path[:-1]:
                    target = target[key]
                del target[path[-1]]
            return apply

        variants = {
            'pod_unknown_rs_uid': mutate(
                ['pods', 0, 'metadata', 'ownerReferences', 0, 'uid'],
                'uid-rs-unknown',
            ),
            'pod_unknown_rs_name': mutate(
                ['pods', 0, 'metadata', 'ownerReferences', 0, 'name'],
                'gateway-rs-unknown',
            ),
            'pod_owner_controller_false': mutate(
                ['pods', 0, 'metadata', 'ownerReferences', 0, 'controller'],
                False,
            ),
            'pod_owner_controller_missing': delete(
                ['pods', 0, 'metadata', 'ownerReferences', 0, 'controller'],
            ),
            'pod_owner_wrong_kind': mutate(
                ['pods', 0, 'metadata', 'ownerReferences', 0, 'kind'],
                'Deployment',
            ),
            'rs_unknown_deployment_uid': mutate(
                ['replicasets', 0, 'metadata',
                 'ownerReferences', 0, 'uid'],
                'uid-deployment-unknown',
            ),
            'rs_owner_name_uid_mismatch': mutate(
                ['replicasets', 0, 'metadata',
                 'ownerReferences', 0, 'name'],
                'media',
            ),
            'rs_owner_controller_false': mutate(
                ['replicasets', 0, 'metadata',
                 'ownerReferences', 0, 'controller'],
                False,
            ),
            'rs_owner_wrong_kind': mutate(
                ['replicasets', 0, 'metadata',
                 'ownerReferences', 0, 'kind'],
                'StatefulSet',
            ),
            'duplicate_pod_uid': mutate(
                ['pods', 1, 'metadata', 'uid'],
                'uid-pod-gateway-1',
            ),
            'pod_uid_reuses_deployment_uid': mutate(
                ['pods', 0, 'metadata', 'uid'],
                'uid-deployment-gateway',
            ),
            'pod_uid_reuses_replicaset_uid': mutate(
                ['pods', 0, 'metadata', 'uid'],
                'uid-rs-gateway-1',
            ),
            'duplicate_rs_uid': mutate(
                ['replicasets', 1, 'metadata', 'uid'],
                'uid-rs-gateway-1',
            ),
            'duplicate_rs_name': mutate(
                ['replicasets', 1, 'metadata', 'name'],
                'gateway-rs-1',
            ),
            'duplicate_pod_name': mutate(
                ['pods', 1, 'metadata', 'name'],
                'gateway-pod-1',
            ),
            'duplicate_deployment_uid': mutate(
                ['deployments', 1, 'metadata', 'uid'],
                'uid-deployment-gateway',
            ),
        }

        def extra_owner(fixture):
            owners = fixture['pods'][0]['metadata']['ownerReferences']
            owners.append(deepcopy(owners[0]))

        variants['pod_has_extra_owner'] = extra_owner

        def duplicate_deployment(fixture):
            duplicate = deepcopy(fixture['deployments'][0])
            duplicate['metadata']['uid'] = 'uid-deployment-gateway-copy'
            fixture['deployments'].append(duplicate)

        variants['duplicate_deployment_name'] = duplicate_deployment

        for label, mutate_fixture in variants.items():
            with self.subTest(variant=label):
                fixture = make_fixture()
                mutate_fixture(fixture)
                self.assert_rejected(fixture, codes={
                    'invalid_inventory', 'unauthorized_workload',
                    'unexpected_replacement',
                })

    def test_rejects_foreign_extra_unknown_or_incomplete_workloads(self):
        variants = {}

        def foreign_deployment(fixture):
            fixture['deployments'][0]['metadata']['namespace'] = 'default'

        variants['foreign_deployment_namespace'] = foreign_deployment

        def foreign_rs(fixture):
            fixture['replicasets'][0]['metadata']['namespace'] = 'default'

        variants['foreign_replicaset_namespace'] = foreign_rs

        def foreign_pod(fixture):
            fixture['pods'][0]['metadata']['namespace'] = 'default'

        variants['foreign_pod_namespace'] = foreign_pod

        def extra_deployment(fixture):
            extra = deployment_object('redis', 1)
            fixture['deployments'].append(extra)

        variants['extra_unknown_deployment'] = extra_deployment

        def missing_deployment(fixture):
            fixture['deployments'].pop(0)

        variants['missing_fixed_deployment'] = missing_deployment

        def extra_unowned_rs(fixture):
            extra = replicaset_object(
                'gateway', 0, name='extra-rs', uid='uid-rs-extra',
                deployment_name='unknown',
            )
            fixture['replicasets'].append(extra)

        variants['extra_unowned_replicaset'] = extra_unowned_rs

        def missing_rs(fixture):
            fixture['replicasets'].pop(0)

        variants['missing_replicaset'] = missing_rs

        def extra_owned_pod(fixture):
            fixture['pods'].append(pod_object(
                'gateway', 'gateway-extra', 'uid-pod-gateway-extra',
            ))

        variants['extra_pod_changes_count'] = extra_owned_pod

        def unowned_pod_with_matching_labels(fixture):
            fixture['pods'].append(pod_object(
                'gateway', 'unowned', 'uid-unowned',
            ))
            del fixture['pods'][-1]['metadata']['ownerReferences']

        variants['unowned_pod_with_matching_labels'] = (
            unowned_pod_with_matching_labels
        )

        def unknown_owner_pod_with_matching_labels(fixture):
            fixture['pods'].append(pod_object(
                'gateway', 'unknown-owner', 'uid-unknown-owner',
                rs_name='gateway-rs-ghost', rs_uid='uid-rs-ghost',
            ))

        variants['unknown_owner_pod_matching_labels'] = (
            unknown_owner_pod_with_matching_labels
        )

        def terminating_deployment(fixture):
            fixture['deployments'][0]['metadata']['deletionTimestamp'] = (
                '2026-12-26T00:00:00Z'
            )

        variants['terminating_deployment'] = terminating_deployment

        def terminating_rs(fixture):
            fixture['replicasets'][0]['metadata']['deletionTimestamp'] = (
                '2026-12-26T00:00:00Z'
            )

        variants['terminating_replicaset'] = terminating_rs

        def terminating_pod(fixture):
            fixture['pods'][0]['metadata']['deletionTimestamp'] = (
                '2026-12-26T00:00:00Z'
            )

        variants['terminating_pod'] = terminating_pod

        for label, mutate_fixture in variants.items():
            with self.subTest(variant=label):
                fixture = make_fixture()
                mutate_fixture(fixture)
                self.assert_rejected(fixture, codes={
                    'invalid_inventory', 'unauthorized_workload',
                })

    def test_expected_uid_mismatch_or_malformed_binding_is_rejected(self):
        fixture = make_fixture()
        expected = {
            name: f'uid-deployment-{name}' for name in q.FIXED_DEPLOYMENTS
        }
        bad = dict(expected)
        bad['gateway'] = 'uid-deployment-spoofed'
        error = self.assert_rejected(
            fixture, expected_uids=bad, codes={'unexpected_replacement'},
        )
        self.assertEqual(error.code, 'unexpected_replacement')
        self.assert_rejected(
            fixture,
            expected_uids={**expected, 'redis': 'uid-redis'},
            codes={'unauthorized_workload'},
        )
        self.assert_rejected(
            fixture,
            expected_uids=['uid-deployment-gateway'],
            codes={'invalid_inventory'},
        )
        self.assert_rejected(
            fixture,
            expected_uids=expected,
            expected_deployment_uids=expected,
            codes={'invalid_inventory'},
        )

    def test_rejects_overlapping_contradictory_or_noncontained_selectors(self):
        variants = {}

        def overlapping_labels(fixture):
            chat = find_deployment(fixture, 'chat')
            chat['spec']['selector'] = {'matchLabels': {'app': 'gateway'}}
            chat['spec']['template']['metadata']['labels'] = {'app': 'gateway'}

        variants['overlapping_match_labels'] = overlapping_labels

        def overlapping_expression(fixture):
            chat = find_deployment(fixture, 'chat')
            chat['spec']['selector'] = {
                'matchExpressions': [{
                    'key': 'app', 'operator': 'In', 'values': ['gateway'],
                }],
            }
            chat['spec']['template']['metadata']['labels'] = {'app': 'gateway'}

        variants['overlapping_match_expression'] = overlapping_expression

        def contradictory_selector(fixture):
            media = find_deployment(fixture, 'media')
            media['spec']['selector'] = {
                'matchLabels': {'app': 'media'},
                'matchExpressions': [{
                    'key': 'app', 'operator': 'In', 'values': ['chat'],
                }],
            }

        variants['contradictory_selector'] = contradictory_selector

        def unknown_operator(fixture):
            media = find_deployment(fixture, 'media')
            media['spec']['selector'] = {
                'matchExpressions': [{
                    'key': 'app', 'operator': 'Near', 'values': ['media'],
                }],
            }

        variants['unknown_selector_operator'] = unknown_operator

        def empty_selector(fixture):
            media = find_deployment(fixture, 'media')
            media['spec']['selector'] = {}

        variants['empty_selector'] = empty_selector

        def rs_selector_not_contained(fixture):
            rs = find_replicaset(fixture, 'gateway')
            rs['spec']['selector'] = {'matchLabels': {'app': 'media'}}

        variants['rs_selector_not_contained_in_deployment'] = (
            rs_selector_not_contained
        )

        def pod_labels_wrong(fixture):
            pod = find_pod(fixture, 'gateway')
            pod['metadata']['labels']['app'] = 'chat'

        variants['pod_labels_do_not_match_rs_selector'] = pod_labels_wrong

        def pod_hash_wrong(fixture):
            pod = find_pod(fixture, 'gateway')
            pod['metadata']['labels']['pod-template-hash'] = 'wrong-hash'

        variants['pod_hash_does_not_match_rs_selector'] = pod_hash_wrong

        def pod_missing_labels(fixture):
            del find_pod(fixture, 'gateway')['metadata']['labels']

        variants['pod_missing_labels'] = pod_missing_labels

        for label, mutate_fixture in variants.items():
            with self.subTest(variant=label):
                fixture = make_fixture()
                mutate_fixture(fixture)
                self.assert_rejected(fixture, codes={
                    'invalid_inventory', 'unauthorized_workload',
                    'producer_not_ready',
                })


class InventoryReadinessTests(unittest.TestCase):
    def assert_rejected(self, fixture, *, codes=None):
        with self.assertRaises(q.QuiesceError) as caught:
            parse_fixture(fixture)
        if codes is not None:
            self.assertIn(caught.exception.code, codes)
        return caught.exception

    def test_rejects_stale_readiness_counts_and_bad_deployment_status(self):
        variants = {}

        def set_status(key, value):
            def apply(fixture):
                find_deployment(fixture, 'gateway')['status'][key] = value
            return apply

        def delete_status(key):
            def apply(fixture):
                del find_deployment(fixture, 'gateway')['status'][key]
            return apply

        variants['stale_observed_generation'] = set_status(
            'observedGeneration', 1,
        )
        variants['missing_observed_generation'] = delete_status(
            'observedGeneration',
        )
        for key in ('replicas', 'updatedReplicas', 'readyReplicas',
                    'availableReplicas'):
            variants[f'mismatch_{key}'] = set_status(key, 2)
            variants[f'missing_{key}'] = delete_status(key)
            variants[f'bool_{key}'] = set_status(key, True)
            variants[f'float_{key}'] = set_status(key, 3.0)
            variants[f'negative_{key}'] = set_status(key, -1)
        variants['unavailable_nonzero'] = set_status('unavailableReplicas', 1)
        variants['missing_status'] = lambda fixture: find_deployment(
            fixture, 'gateway',
        ).pop('status')
        variants['missing_generation'] = lambda fixture: find_deployment(
            fixture, 'gateway',
        )['metadata'].pop('generation')
        variants['paused_deployment'] = lambda fixture: find_deployment(
            fixture, 'gateway',
        )['spec'].__setitem__('paused', True)

        def available_false(fixture):
            status = find_deployment(fixture, 'gateway')['status']
            status['conditions'][0]['status'] = 'False'

        variants['available_false'] = available_false

        def progressing_false(fixture):
            status = find_deployment(fixture, 'gateway')['status']
            status['conditions'][1]['status'] = 'False'

        variants['progressing_false'] = progressing_false

        def replica_failure(fixture):
            status = find_deployment(fixture, 'gateway')['status']
            status['conditions'].append({
                'type': 'ReplicaFailure', 'status': 'True',
            })

        variants['replica_failure'] = replica_failure

        def duplicate_condition(fixture):
            status = find_deployment(fixture, 'gateway')['status']
            status['conditions'].append(deepcopy(status['conditions'][0]))

        variants['duplicate_condition'] = duplicate_condition

        for label, mutate_fixture in variants.items():
            with self.subTest(variant=label):
                fixture = make_fixture()
                mutate_fixture(fixture)
                self.assert_rejected(fixture, codes={
                    'invalid_inventory', 'producer_not_ready',
                })

    def test_rejects_wrong_fixed_replica_count_or_bad_scaled_zero(self):
        fixture = make_fixture(replicas={'gateway': 2})
        self.assert_rejected(fixture, codes={'invalid_inventory'})

        fixture = make_fixture(scaled_zero=('gateway',))
        find_deployment(fixture, 'gateway')['status']['replicas'] = 1
        self.assert_rejected(fixture, codes={'invalid_inventory'})

        fixture = make_fixture(scaled_zero=('gateway',))
        fixture['pods'].append(pod_object(
            'gateway', 'gateway-leftover', 'uid-pod-gateway-leftover',
        ))
        self.assert_rejected(fixture, codes={'invalid_inventory'})

        fixture = make_fixture(scaled_zero=('gateway',))
        find_replicaset(fixture, 'gateway')['spec']['replicas'] = 1
        find_replicaset(fixture, 'gateway')['status']['replicas'] = 1
        self.assert_rejected(fixture, codes={'invalid_inventory'})

    def test_rejects_partial_or_inconsistent_replicaset_state(self):
        fixture = make_fixture()
        find_replicaset(fixture, 'gateway')['spec']['replicas'] = 2
        self.assert_rejected(fixture, codes={'invalid_inventory'})

        fixture = make_fixture()
        find_replicaset(fixture, 'gateway')['status']['replicas'] = 2
        self.assert_rejected(fixture, codes={'invalid_inventory'})

        fixture = make_fixture()
        gateway_rs = find_replicaset(fixture, 'gateway')
        gateway_rs['spec']['selector'] = {
            'matchLabels': {'app': 'gateway', 'pod-template-hash': 'other'},
        }
        gateway_rs['spec']['template']['metadata']['labels'] = {
            'app': 'gateway', 'pod-template-hash': 'other',
        }
        self.assert_rejected(fixture, codes={'invalid_inventory'})

        fixture = make_fixture(extra_replicasets=[replicaset_object(
            'gateway', 1, name='gateway-rs-2', uid='uid-rs-gateway-2',
        )])
        self.assert_rejected(fixture, codes={'invalid_inventory'})

        fixture = make_fixture()
        old = replicaset_object(
            'gateway', 0, name='gateway-rs-old', uid='uid-rs-gateway-old',
        )
        fixture['replicasets'].append(old)
        fixture['pods'].append(pod_object(
            'gateway', 'gateway-old-pod', 'uid-pod-gateway-old',
            rs_name='gateway-rs-old', rs_uid='uid-rs-gateway-old',
        ))
        self.assert_rejected(fixture, codes={'invalid_inventory'})

    def test_rejects_pod_or_container_not_running_ready_or_terminated(self):
        variants = {}

        def set_pod_status(key, value):
            def apply(fixture):
                find_pod(fixture, 'gateway')['status'][key] = value
            return apply

        def delete_pod_status(key):
            def apply(fixture):
                del find_pod(fixture, 'gateway')['status'][key]
            return apply

        variants['phase_pending'] = set_pod_status('phase', 'Pending')
        variants['phase_failed'] = set_pod_status('phase', 'Failed')
        variants['missing_conditions'] = delete_pod_status('conditions')
        variants['empty_conditions'] = set_pod_status('conditions', [])

        def ready_false(fixture):
            conditions = find_pod(fixture, 'gateway')['status']['conditions']
            conditions[1]['status'] = 'False'

        variants['ready_false'] = ready_false

        def ready_unknown(fixture):
            conditions = find_pod(fixture, 'gateway')['status']['conditions']
            conditions[1]['status'] = 'Unknown'

        variants['ready_unknown'] = ready_unknown

        def ready_missing(fixture):
            pod = find_pod(fixture, 'gateway')
            pod['status']['conditions'] = [
                item for item in pod['status']['conditions']
                if item['type'] != 'Ready'
            ]

        variants['ready_condition_missing'] = ready_missing

        def ready_duplicate(fixture):
            pod = find_pod(fixture, 'gateway')
            pod['status']['conditions'].append(
                deepcopy(pod['status']['conditions'][1]),
            )

        variants['ready_condition_duplicate'] = ready_duplicate

        def initialized_false(fixture):
            conditions = find_pod(fixture, 'gateway')['status']['conditions']
            conditions[0]['status'] = 'False'

        variants['initialized_false'] = initialized_false

        def container_mutate(callback):
            def apply(fixture):
                status = find_pod(fixture, 'gateway')[
                    'status'
                ]['containerStatuses'][0]
                callback(status)
            return apply

        variants['container_ready_false'] = container_mutate(
            lambda item: item.__setitem__('ready', False),
        )
        variants['container_ready_none'] = container_mutate(
            lambda item: item.__setitem__('ready', None),
        )
        variants['container_state_missing'] = container_mutate(
            lambda item: item.pop('state'),
        )
        variants['container_waiting'] = container_mutate(
            lambda item: item.__setitem__(
                'state', {'waiting': {'reason': 'ContainerCreating'}},
            ),
        )
        variants['container_terminated'] = container_mutate(
            lambda item: item.__setitem__(
                'state', {'terminated': {'exitCode': 0}},
            ),
        )
        variants['container_last_state_wrong_type'] = container_mutate(
            lambda item: item.__setitem__('lastState', []),
        )
        variants['container_previous_termination'] = container_mutate(
            lambda item: item.__setitem__(
                'lastState', {'terminated': {'exitCode': 1}},
            ),
        )
        variants['container_id_missing'] = container_mutate(
            lambda item: item.pop('containerID'),
        )
        variants['container_id_empty'] = container_mutate(
            lambda item: item.__setitem__('containerID', ''),
        )
        variants['container_id_whitespace'] = container_mutate(
            lambda item: item.__setitem__('containerID', 'containerd://bad id'),
        )

        def duplicate_container_id(fixture):
            first = find_pod(fixture, 'gateway')[
                'status'
            ]['containerStatuses'][0]['containerID']
            second_pod = [
                pod for pod in fixture['pods']
                if pod['metadata']['name'] == 'gateway-pod-2'
            ][0]
            second_pod['status']['containerStatuses'][0][
                'containerID'
            ] = first

        variants['container_id_duplicate'] = duplicate_container_id

        def missing_container_status(fixture):
            pod = find_pod(fixture, 'gateway')
            pod['status']['containerStatuses'] = []

        variants['container_statuses_missing'] = missing_container_status

        def missing_pod_container_spec(fixture):
            pod = find_pod(fixture, 'gateway')
            pod['spec']['containers'] = []

        variants['pod_containers_empty'] = missing_pod_container_spec

        def duplicate_pod_container_spec(fixture):
            pod = find_pod(fixture, 'gateway')
            pod['spec']['containers'].append(
                deepcopy(pod['spec']['containers'][0]),
            )

        variants['pod_containers_duplicate'] = duplicate_pod_container_spec

        def container_spec_template_mismatch(fixture):
            pod = find_pod(fixture, 'gateway')
            pod['spec']['containers'][0]['name'] = 'unexpected'

        variants['pod_container_differs_from_template'] = (
            container_spec_template_mismatch
        )

        def ephemeral_container(fixture):
            pod = find_pod(fixture, 'gateway')
            pod['spec']['ephemeralContainers'] = [{'name': 'debug'}]

        variants['ephemeral_container'] = ephemeral_container

        def bad_init_exit(fixture):
            pod = find_pod(fixture, 'chat')
            pod['spec']['initContainers'] = [{'name': 'init'}]
            pod['status']['initContainerStatuses'] = [{
                'name': 'init',
                'state': {'terminated': {'exitCode': 1}},
            }]

        variants['init_container_failed'] = bad_init_exit

        def missing_init_status(fixture):
            pod = find_pod(fixture, 'chat')
            pod['spec']['initContainers'] = [{'name': 'init'}]

        variants['init_container_status_missing'] = missing_init_status

        for label, mutate_fixture in variants.items():
            with self.subTest(variant=label):
                fixture = make_fixture()
                mutate_fixture(fixture)
                self.assert_rejected(fixture, codes={
                    'invalid_inventory', 'producer_not_ready',
                })

    def test_prior_restart_is_accepted_only_with_distinct_coherent_current_identity(self):
        fixture = make_fixture()
        status = find_pod(fixture, 'gateway')['status']['containerStatuses'][0]
        status['restartCount'] = 1
        status['lastState'] = {'terminated': {
            'containerID': 'containerd://distinct-previous',
            'exitCode': 1,
            'startedAt': '2026-12-25T23:59:00Z',
            'finishedAt': '2026-12-26T00:00:00Z',
        }}
        snapshot = snapshot_fixture(fixture)
        current = next(x for x in snapshot.containers if x.container_id == status['containerID'])
        self.assertEqual(current.restart_count, 1)
        self.assertEqual(current.started_at, '2026-12-26T00:00:00Z')
        for change in (
            {'containerID': status['containerID']},
            {'finishedAt': '2026-12-26T00:00:01Z'},
            {'startedAt': '2026-12-26T00:01:00Z'},
        ):
            copy = deepcopy(fixture)
            find_pod(copy, 'gateway')['status']['containerStatuses'][0]['lastState']['terminated'].update(change)
            self.assert_rejected(copy, codes={'invalid_inventory'})

    def test_rejects_duplicate_container_status_and_template_mismatch(self):
        fixture = make_fixture(container_names={'chat': ['chat', 'metrics']})
        chat_pod = find_pod(fixture, 'chat')
        chat_pod['status']['containerStatuses'][1]['name'] = 'chat'
        self.assert_rejected(fixture, codes={'invalid_inventory'})

        fixture = make_fixture(container_names={'chat': ['chat', 'metrics']})
        chat_pod = find_pod(fixture, 'chat')
        chat_pod['status']['containerStatuses'].pop()
        self.assert_rejected(fixture, codes={'invalid_inventory'})

        fixture = make_fixture()
        gateway_rs = find_replicaset(fixture, 'gateway')
        gateway_rs['spec']['template']['spec']['containers'][0][
            'name'
        ] = 'other-container'
        self.assert_rejected(fixture, codes={'invalid_inventory'})


class InventoryInputValidationTests(unittest.TestCase):
    def assert_raw_rejected(self, deployments, replicasets, pods):
        with self.assertRaises(q.QuiesceError) as caught:
            inventory.parse_inventory(deployments, replicasets, pods)
        self.assertIn(caught.exception.code, {
            'invalid_inventory', 'unauthorized_workload',
        })
        return caught.exception

    def test_rejects_duplicate_json_fields_and_malformed_json(self):
        fixture = make_fixture()
        deployments, replicasets, pods = raw_lists(fixture)
        duplicated_uid = deployments.replace(
            '"uid": "uid-deployment-gateway"',
            '"uid": "uid-deployment-gateway", "uid": "uid-deployment-gateway"',
            1,
        )
        self.assertNotEqual(duplicated_uid, deployments)
        self.assert_raw_rejected(duplicated_uid, replicasets, pods)

        duplicated_items = deployments.replace(
            '"items":', '"items": [], "items":', 1,
        )
        self.assertNotEqual(duplicated_items, deployments)
        self.assert_raw_rejected(duplicated_items, replicasets, pods)

        duplicated_pod_ready = pods.replace(
            '"ready": true', '"ready": true, "ready": true', 1,
        )
        self.assertNotEqual(duplicated_pod_ready, pods)
        self.assert_raw_rejected(deployments, replicasets, duplicated_pod_ready)

        for bad in ('', '   ', '{', '[]', 'null', '{}', '{"items": 1}'):
            with self.subTest(raw=bad):
                self.assert_raw_rejected(bad, replicasets, pods)
        with self.assertRaises(q.QuiesceError):
            inventory.parse_inventory(
                b'\xff\xfe', replicasets, pods,
            )

    def test_rejects_wrong_headers_items_and_malformed_counts(self):
        fixture = make_fixture()
        deployments, replicasets, pods = raw_lists(fixture)

        wrong_header = json.loads(deployments)
        wrong_header['kind'] = 'Secret'
        self.assert_raw_rejected(json.dumps(wrong_header),
                                 replicasets, pods)

        wrong_api = json.loads(deployments)
        wrong_api['apiVersion'] = 'apps/v1'
        self.assert_raw_rejected(json.dumps(wrong_api), replicasets, pods)

        wrong_item_kind = json.loads(deployments)
        wrong_item_kind['items'][0]['kind'] = 'StatefulSet'
        self.assert_raw_rejected(json.dumps(wrong_item_kind),
                                 replicasets, pods)

        wrong_pod_api = json.loads(pods)
        wrong_pod_api['items'][0]['apiVersion'] = 'apps/v1'
        self.assert_raw_rejected(deployments, replicasets,
                                 json.dumps(wrong_pod_api))

        non_object_item = json.loads(replicasets)
        non_object_item['items'] = [1]
        self.assert_raw_rejected(deployments, json.dumps(non_object_item),
                                 pods)

        missing_items = json.loads(pods)
        del missing_items['items']
        self.assert_raw_rejected(deployments, replicasets,
                                 json.dumps(missing_items))

        nan_text = deployments.replace('"replicas": 3', '"replicas": NaN', 1)
        self.assertNotEqual(nan_text, deployments)
        self.assert_raw_rejected(nan_text, replicasets, pods)

    def test_rejects_oversize_or_too_deep_input(self):
        fixture = make_fixture()
        deployments, replicasets, pods = raw_lists(fixture)
        oversized = b' ' * (inventory.MAX_DEPLOYMENTS_BYTES + 1)
        self.assert_raw_rejected(oversized, replicasets, pods)

        nested = []
        for _ in range(40):
            nested = [nested]
        fixture['deployments'][0]['metadata']['extra'] = nested
        deployments, replicasets, pods = raw_lists(fixture)
        self.assert_raw_rejected(deployments, replicasets, pods)

        fixture = make_fixture()
        fixture['deployments'][0]['metadata']['annotation'] = 'x' * 65537
        deployments, replicasets, pods = raw_lists(fixture)
        self.assert_raw_rejected(deployments, replicasets, pods)


class SourceBoundaryTests(unittest.TestCase):
    def test_module_has_no_io_commands_cluster_or_marker_action(self):
        source = (
            ROOT / 'scripts' / 'vps' / 'nats_quiesce_inventory.py'
        ).read_text(encoding='utf-8')
        for forbidden in (
            'import os', 'import subprocess', 'import socket',
            'import requests', 'import logging', 'subprocess.',
            'os.system', 'os.popen', 'Popen', 'shell=True', 'open(',
            'print(', 'socket.', 'requests.', 'write_marker',
            'mark_marker', 'activate(', 'stop_deployment',
            'resume_deployment',
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, source)


if __name__ == '__main__':
    unittest.main()
