"""Focused source-only tests for the CNPG operational manifest helper."""
from __future__ import annotations

import ast
import copy
import json
from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.vps import cnpg_active_profile as active
from scripts.vps import cnpg_four_profile as profiles
from scripts.vps import cnpg_network_profile as network
from scripts.vps import cnpg_operational_profile as operational

POSTGRES = 'ghcr.io/cloudnative-pg/postgresql:16.16-system-trixie@sha256:' + 'a' * 64
OPERATOR = 'ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0@sha256:' + 'c' * 64
QUERY = 'sslmode=verify-full&sslrootcert=/etc/vault-db-ca/ca.crt'
NAMESPACE = 'vault-chat'
CA_MOUNT = {
    'name': 'vault-db-ca',
    'mountPath': '/etc/vault-db-ca',
    'readOnly': True,
}
MONITORING_PEER = {
    'namespaceSelector': {
        'matchLabels': {'kubernetes.io/metadata.name': 'vault-chat-monitoring'},
    },
    'podSelector': {'matchLabels': {'app': 'monitoring'}},
}
SERVICES = {'auth': 50051, 'chat': 50052, 'media': 50053, 'calls': 50054}


def active_profile():
    return active.parse_active_profile(json.dumps({
        'version': 1,
        'postgres_image': POSTGRES,
        'operator_image': OPERATOR,
        'storage_profile': 'four-independent-strict-sync-3',
        'nats_profile': 'standalone',
    }))


def stage_profile():
    return active.parse_stage_only_profile(
        postgres_image=POSTGRES,
        operator_image=OPERATOR,
    )


def _legacy_db_url(profile, *, owner):
    role = profile.owner if owner else profile.runtime
    variable = 'OWNER_PASSWORD' if owner else 'RUNTIME_DB_PASSWORD'
    return (
        f'postgres://{role}:$({variable})@{profile.domain}-postgres:5432/'
        f'{profile.database}?sslmode=disable'
    )


def _ca_volume(domain):
    return {
        'name': 'vault-db-ca',
        'configMap': {
            'name': domain + '-cnpg-db-ca',
            'defaultMode': 0o444,
            'items': [{'key': 'ca.crt', 'path': 'ca.crt'}],
        },
    }


def _monitoring_rule(port):
    return {
        'from': [copy.deepcopy(MONITORING_PEER)],
        'ports': [{'port': port}],
    }


def data_fixture():
    items = []
    for profile in profiles.domain_profiles():
        domain = profile.domain
        database_name = domain + '-postgres'
        items.append({
            'apiVersion': 'v1',
            'kind': 'Service',
            'metadata': {'name': database_name, 'namespace': NAMESPACE},
            'spec': {
                'selector': {'app': database_name},
                'ports': [{'port': 5432}],
            },
        })
        items.append({
            'apiVersion': 'apps/v1',
            'kind': 'StatefulSet',
            'metadata': {'name': database_name, 'namespace': NAMESPACE},
            'spec': {
                'serviceName': database_name,
                'replicas': 1,
                'selector': {'matchLabels': {'app': database_name}},
                'template': {
                    'metadata': {'labels': {'app': database_name}},
                    'spec': {
                        'automountServiceAccountToken': False,
                        'enableServiceLinks': False,
                        'containers': [
                            {
                                'name': 'postgres',
                                'image': 'postgres:16-alpine@sha256:' + 'd' * 64,
                                'args': [
                                    'postgres', '-c', 'shared_buffers=64MB',
                                    '-c', 'max_connections=40',
                                ],
                                'env': [
                                    {'name': 'POSTGRES_USER', 'value': domain},
                                    {'name': 'POSTGRES_DB', 'value': profile.database},
                                    {'name': 'PGDATA', 'value': '/var/lib/postgresql/data/pgdata'},
                                    {
                                        'name': 'POSTGRES_PASSWORD',
                                        'valueFrom': {'secretKeyRef': {
                                            'name': domain + '-db',
                                            'key': 'owner-password',
                                        }},
                                    },
                                ],
                                'ports': [{'containerPort': 5432}],
                                'volumeMounts': [{
                                    'name': 'data',
                                    'mountPath': '/var/lib/postgresql/data',
                                }],
                            },
                            {
                                'name': 'postgres-exporter',
                                'image': 'quay.io/prometheuscommunity/postgres-exporter@sha256:' + 'e' * 64,
                                'args': [
                                    '--datasource.uri=127.0.0.1:5432/postgres?sslmode=disable',
                                    '--datasource.user-file=/run/secrets/postgres-metrics/user',
                                    '--datasource.pass-file=/run/secrets/postgres-metrics/password',
                                ],
                                'ports': [{'containerPort': 9187}],
                                'volumeMounts': [{
                                    'name': 'postgres-metrics',
                                    'mountPath': '/run/secrets/postgres-metrics',
                                    'readOnly': True,
                                }],
                            },
                        ],
                        'volumes': [{
                            'name': 'postgres-metrics',
                            'secret': {
                                'secretName': database_name + '-metrics',
                                'defaultMode': 0o444,
                            },
                        }],
                    },
                },
                'volumeClaimTemplates': [{
                    'metadata': {'name': 'data'},
                    'spec': {
                        'accessModes': ['ReadWriteOnce'],
                        'resources': {'requests': {'storage': '1Gi'}},
                    },
                }],
            },
        })
        items.append({
            'apiVersion': 'v1',
            'kind': 'Service',
            'metadata': {
                'name': database_name + '-metrics',
                'namespace': NAMESPACE,
            },
            'spec': {
                'type': 'ClusterIP',
                'selector': {'app': database_name},
                'ports': [{'port': 9187}],
            },
        })
        items.append({
            'apiVersion': 'networking.k8s.io/v1',
            'kind': 'NetworkPolicy',
            'metadata': {
                'name': database_name + '-metrics',
                'namespace': NAMESPACE,
            },
            'spec': {
                'podSelector': {'matchLabels': {'app': database_name}},
                'policyTypes': ['Ingress'],
                'ingress': [_monitoring_rule(9187)],
            },
        })

    items.extend([
        {
            'apiVersion': 'v1',
            'kind': 'Service',
            'metadata': {'name': 'redis', 'namespace': NAMESPACE},
            'spec': {'selector': {'app': 'redis'}, 'ports': [{'port': 6379}]},
        },
        {
            'apiVersion': 'apps/v1',
            'kind': 'Deployment',
            'metadata': {'name': 'redis', 'namespace': NAMESPACE},
            'spec': {
                'replicas': 1,
                'template': {
                    'metadata': {'labels': {'app': 'redis'}},
                    'spec': {
                        'containers': [
                            {
                                'name': 'redis',
                                'image': 'redis:7-alpine@sha256:' + 'f' * 64,
                                'env': [{
                                    'name': 'REDIS_PASSWORD',
                                    'valueFrom': {'secretKeyRef': {
                                        'name': 'redis',
                                        'key': 'password',
                                    }},
                                }],
                            },
                            {
                                'name': 'redis-exporter',
                                'image': 'oliver006/redis_exporter@sha256:' + '1' * 64,
                                'env': [{
                                    'name': 'REDIS_PASSWORD',
                                    'valueFrom': {'secretKeyRef': {
                                        'name': 'redis-metrics',
                                        'key': 'password',
                                    }},
                                }],
                            },
                        ],
                        'volumes': [{'name': 'data', 'emptyDir': {}}],
                    },
                },
            },
        },
        {
            'apiVersion': 'v1',
            'kind': 'Service',
            'metadata': {'name': 'redis-metrics', 'namespace': NAMESPACE},
            'spec': {
                'type': 'ClusterIP',
                'selector': {'app': 'redis'},
                'ports': [{'port': 9121}],
            },
        },
        {
            'apiVersion': 'networking.k8s.io/v1',
            'kind': 'NetworkPolicy',
            'metadata': {'name': 'redis-metrics', 'namespace': NAMESPACE},
            'spec': {
                'podSelector': {'matchLabels': {'app': 'redis'}},
                'policyTypes': ['Ingress'],
                'ingress': [_monitoring_rule(9121)],
            },
        },
        {
            'apiVersion': 'v1',
            'kind': 'Service',
            'metadata': {'name': 'profile-cache', 'namespace': NAMESPACE},
            'spec': {
                'selector': {'app': 'profile-cache'},
                'ports': [{'port': 6379}],
            },
        },
        {
            'apiVersion': 'apps/v1',
            'kind': 'Deployment',
            'metadata': {'name': 'profile-cache', 'namespace': NAMESPACE},
            'spec': {
                'replicas': 1,
                'template': {
                    'metadata': {'labels': {'app': 'profile-cache'}},
                    'spec': {'containers': [{
                        'name': 'redis',
                        'image': 'redis:7-alpine@sha256:' + 'f' * 64,
                        'env': [{
                            'name': 'REDIS_PASSWORD',
                            'valueFrom': {'secretKeyRef': {
                                'name': 'profile-cache',
                                'key': 'password',
                            }},
                        }],
                    }]},
                },
            },
        },
        {
            'apiVersion': 'v1',
            'kind': 'Service',
            'metadata': {'name': 'minio', 'namespace': NAMESPACE},
            'spec': {'selector': {'app': 'minio'}, 'ports': [{'port': 9000}]},
        },
        {
            'apiVersion': 'apps/v1',
            'kind': 'StatefulSet',
            'metadata': {'name': 'minio', 'namespace': NAMESPACE},
            'spec': {
                'serviceName': 'minio',
                'replicas': 1,
                'selector': {'matchLabels': {'app': 'minio'}},
                'template': {
                    'metadata': {'labels': {'app': 'minio'}},
                    'spec': {'containers': [{
                        'name': 'minio',
                        'image': 'vault-chat/minio:test',
                        'env': [
                            {
                                'name': 'MINIO_ROOT_USER',
                                'valueFrom': {'secretKeyRef': {
                                    'name': 's3-root',
                                    'key': 'access-key',
                                }},
                            },
                            {
                                'name': 'MINIO_ROOT_PASSWORD',
                                'valueFrom': {'secretKeyRef': {
                                    'name': 's3-root',
                                    'key': 'secret-key',
                                }},
                            },
                        ],
                    }]},
                },
            },
        },
        {
            'apiVersion': 'v1',
            'kind': 'ConfigMap',
            'metadata': {'name': 'unrelated-data-config', 'namespace': NAMESPACE},
            'data': {'note': 'preserve-me'},
        },
    ])
    return items


def app_fixture():
    items = []
    for profile in profiles.domain_profiles():
        domain = profile.domain
        items.append({
            'apiVersion': 'v1',
            'kind': 'Service',
            'metadata': {'name': domain, 'namespace': NAMESPACE},
            'spec': {
                'selector': {'app': domain},
                'ports': [{'port': SERVICES[domain]}],
            },
        })
        extra_env = [
            {'name': domain.upper() + '_METRICS_ADDR', 'value': ':9100'},
        ]
        if domain == 'auth':
            extra_env.append({
                'name': 'AUTH_REDIS_PASSWORD',
                'valueFrom': {'secretKeyRef': {'name': 'redis', 'key': 'password'}},
            })
            extra_env.append({
                'name': 'AUTH_JWT_PRIVATE_KEY_PATH',
                'value': '/run/secrets/jwt/auth_jwt_private.pem',
            })
        elif domain == 'chat':
            extra_env.append({
                'name': 'CHAT_REDIS_PASSWORD',
                'valueFrom': {'secretKeyRef': {'name': 'redis', 'key': 'password'}},
            })
        elif domain == 'media':
            extra_env.extend([
                {
                    'name': 'MEDIA_S3_ACCESS_KEY',
                    'valueFrom': {'secretKeyRef': {
                        'name': 's3-media',
                        'key': 'access-key',
                    }},
                },
                {
                    'name': 'MEDIA_S3_SECRET_KEY',
                    'valueFrom': {'secretKeyRef': {
                        'name': 's3-media',
                        'key': 'secret-key',
                    }},
                },
            ])
        else:
            extra_env.append({
                'name': 'CALLS_REDIS_PASSWORD',
                'valueFrom': {'secretKeyRef': {'name': 'redis', 'key': 'password'}},
            })
            extra_env.append({
                'name': 'CALLS_TURN_URI',
                'value': 'turn:192.0.2.10:3478?transport=udp',
            })
        env = [
            {'name': 'RPC_TLS_MODE', 'value': 'mtls'},
            {'name': 'RPC_TLS_DIR', 'value': '/run/secrets/rpc'},
            *extra_env,
            {
                'name': 'RUNTIME_DB_PASSWORD',
                'valueFrom': {'secretKeyRef': {
                    'name': domain + '-db',
                    'key': 'runtime-password',
                }},
            },
            {
                'name': domain.upper() + '_DATABASE_URL',
                'value': _legacy_db_url(profile, owner=False),
            },
        ]
        mounts = [{
            'name': 'rpc',
            'mountPath': '/run/secrets/rpc',
            'readOnly': True,
        }]
        volumes = [{
            'name': 'rpc',
            'secret': {'secretName': 'rpc-' + domain, 'defaultMode': 0o440},
        }]
        if domain == 'auth':
            mounts.append({
                'name': 'jwt',
                'mountPath': '/run/secrets/jwt',
                'readOnly': True,
            })
            volumes.append({
                'name': 'jwt',
                'secret': {'secretName': 'auth-jwt', 'defaultMode': 0o440},
            })
        if domain == 'calls':
            mounts.append({
                'name': 'turn',
                'mountPath': '/run/secrets/turn',
                'readOnly': True,
            })
            volumes.append({
                'name': 'turn',
                'secret': {'secretName': 'turn', 'defaultMode': 0o440},
            })
        items.append({
            'apiVersion': 'apps/v1',
            'kind': 'Deployment',
            'metadata': {'name': domain, 'namespace': NAMESPACE},
            'spec': {
                'replicas': 1,
                'strategy': {'type': 'Recreate'},
                'selector': {'matchLabels': {'app': domain}},
                'template': {
                    'metadata': {'labels': {'app': domain}},
                    'spec': {
                        'terminationGracePeriodSeconds': 15,
                        'automountServiceAccountToken': False,
                        'enableServiceLinks': False,
                        'securityContext': {
                            'runAsNonRoot': True,
                            'runAsUser': 65532,
                            'runAsGroup': 65532,
                            'fsGroup': 65532,
                        },
                        'containers': [{
                            'name': domain,
                            'image': f'vault-chat/{domain}:test',
                            'imagePullPolicy': 'Never',
                            'env': env,
                            'ports': [{'containerPort': SERVICES[domain]}],
                            'resources': {
                                'requests': {'cpu': '25m', 'memory': '32Mi'},
                                'limits': {'memory': '256Mi'},
                            },
                            'volumeMounts': mounts,
                        }],
                        'volumes': volumes,
                    },
                },
            },
        })

    items.extend([
        {
            'apiVersion': 'v1',
            'kind': 'Service',
            'metadata': {'name': 'gateway', 'namespace': NAMESPACE},
            'spec': {
                'clusterIP': 'None',
                'selector': {'app': 'gateway'},
                'ports': [{'port': 8080}],
            },
        },
        {
            'apiVersion': 'apps/v1',
            'kind': 'Deployment',
            'metadata': {'name': 'gateway', 'namespace': NAMESPACE},
            'spec': {
                'replicas': 1,
                'strategy': {'type': 'Recreate'},
                'selector': {'matchLabels': {'app': 'gateway'}},
                'template': {
                    'metadata': {'labels': {'app': 'gateway'}},
                    'spec': {
                        'automountServiceAccountToken': False,
                        'enableServiceLinks': False,
                        'containers': [{
                            'name': 'gateway',
                            'image': 'vault-chat/gateway:test',
                            'env': [
                                {'name': 'GATEWAY_METRICS_ADDR', 'value': ':9100'},
                                {'name': 'GATEWAY_PROXY_PROTOCOL', 'value': 'v2'},
                            ],
                            'volumeMounts': [{
                                'name': 'tls',
                                'mountPath': '/run/secrets/tls',
                                'readOnly': True,
                            }],
                        }],
                        'volumes': [{
                            'name': 'tls',
                            'secret': {'secretName': 'gateway-tls', 'defaultMode': 0o440},
                        }],
                    },
                },
            },
        },
    ])

    for domain in profiles.DOMAINS:
        port = 50056 if domain == 'calls' else 9100
        items.append({
            'apiVersion': 'v1',
            'kind': 'Service',
            'metadata': {'name': domain + '-metrics', 'namespace': NAMESPACE},
            'spec': {
                'type': 'ClusterIP',
                'selector': {'app': domain},
                'ports': [{'port': port}],
            },
        })
    items.append({
        'apiVersion': 'v1',
        'kind': 'Service',
        'metadata': {'name': 'gateway-metrics', 'namespace': NAMESPACE},
        'spec': {
            'type': 'ClusterIP',
            'clusterIP': 'None',
            'selector': {'app': 'gateway'},
            'ports': [{'port': 9100}],
        },
    })

    for domain in profiles.DOMAINS:
        port = 50056 if domain == 'calls' else 9100
        items.append({
            'apiVersion': 'networking.k8s.io/v1',
            'kind': 'NetworkPolicy',
            'metadata': {'name': domain + '-metrics', 'namespace': NAMESPACE},
            'spec': {
                'podSelector': {'matchLabels': {'app': domain}},
                'policyTypes': ['Ingress'],
                'ingress': [_monitoring_rule(port)],
            },
        })
    items.append({
        'apiVersion': 'networking.k8s.io/v1',
        'kind': 'NetworkPolicy',
        'metadata': {'name': 'gateway-metrics', 'namespace': NAMESPACE},
        'spec': {
            'podSelector': {'matchLabels': {'app': 'gateway'}},
            'policyTypes': ['Ingress'],
            'ingress': [_monitoring_rule(9100)],
        },
    })
    for name, app_name, port in (
        ('minio-probe', 'minio', 9000),
        ('redis-probe', 'redis', 6379),
    ):
        items.append({
            'apiVersion': 'networking.k8s.io/v1',
            'kind': 'NetworkPolicy',
            'metadata': {'name': name, 'namespace': NAMESPACE},
            'spec': {
                'podSelector': {'matchLabels': {'app': app_name}},
                'policyTypes': ['Ingress'],
                'ingress': [_monitoring_rule(port)],
            },
        })
    for domain in profiles.DOMAINS:
        items.append({
            'apiVersion': 'networking.k8s.io/v1',
            'kind': 'NetworkPolicy',
            'metadata': {
                'name': domain + '-postgres-probe',
                'namespace': NAMESPACE,
            },
            'spec': {
                'podSelector': {'matchLabels': {'app': domain + '-postgres'}},
                'policyTypes': ['Ingress'],
                'ingress': [_monitoring_rule(5432)],
            },
        })

    items.extend([
        {
            'apiVersion': 'v1',
            'kind': 'Service',
            'metadata': {'name': 'nats', 'namespace': NAMESPACE},
            'spec': {'selector': {'app': 'nats'}, 'ports': [{'port': 4222}]},
        },
        {
            'apiVersion': 'v1',
            'kind': 'Service',
            'metadata': {'name': 'nats-metrics', 'namespace': NAMESPACE},
            'spec': {
                'type': 'ClusterIP',
                'selector': {'app': 'nats'},
                'ports': [{'port': 7777}],
            },
        },
        {
            'apiVersion': 'apps/v1',
            'kind': 'StatefulSet',
            'metadata': {'name': 'nats', 'namespace': NAMESPACE},
            'spec': {
                'serviceName': 'nats',
                'replicas': 1,
                'selector': {'matchLabels': {'app': 'nats'}},
                'template': {
                    'metadata': {'labels': {'app': 'nats'}},
                    'spec': {
                        'automountServiceAccountToken': False,
                        'enableServiceLinks': False,
                        'containers': [{
                            'name': 'nats',
                            'image': 'nats:2.15.3-alpine@sha256:' + '2' * 64,
                            'args': ['-c', '/etc/nats/nats.conf'],
                            'volumeMounts': [
                                {'name': 'config', 'mountPath': '/etc/nats', 'readOnly': True},
                                {'name': 'rpc', 'mountPath': '/run/secrets/nats', 'readOnly': True},
                            ],
                        }],
                        'volumes': [
                            {'name': 'config', 'configMap': {'name': 'nats-config'}},
                            {
                                'name': 'rpc',
                                'secret': {'secretName': 'rpc-nats', 'defaultMode': 0o440},
                            },
                        ],
                    },
                },
                'volumeClaimTemplates': [{
                    'metadata': {'name': 'data'},
                    'spec': {
                        'accessModes': ['ReadWriteOnce'],
                        'storageClassName': 'vault-retain',
                        'resources': {'requests': {'storage': '1Gi'}},
                    },
                }],
            },
        },
        {
            'apiVersion': 'networking.k8s.io/v1',
            'kind': 'NetworkPolicy',
            'metadata': {'name': 'nats-metrics', 'namespace': NAMESPACE},
            'spec': {
                'podSelector': {'matchLabels': {'app': 'nats'}},
                'policyTypes': ['Ingress'],
                'ingress': [_monitoring_rule(7777)],
            },
        },
        {
            'apiVersion': 'v1',
            'kind': 'ConfigMap',
            'metadata': {'name': 'nats-config', 'namespace': NAMESPACE},
            'data': {'nats.conf': 'server_name: vault-nats\n'},
        },
        {
            'apiVersion': 'v1',
            'kind': 'ConfigMap',
            'metadata': {'name': 'unrelated-app-config', 'namespace': NAMESPACE},
            'data': {'note': 'preserve-me'},
        },
    ])
    return items


def _migration_job(profile):
    domain = profile.domain
    if domain == 'calls':
        command = '/usr/local/bin/calls-migrate'
        url_name = 'CALLS_DATABASE_URL'
        runtime_password = 'CALLS_RUNTIME_DB_PASSWORD'
    else:
        command = '/usr/local/bin/migrate'
        url_name = 'MIGRATION_DATABASE_URL'
        runtime_password = 'MIGRATION_RUNTIME_PASSWORD'
    env = []
    if domain != 'calls':
        env.append({'name': 'MIGRATION_SERVICE', 'value': domain})
    env.extend([
        {
            'name': 'OWNER_PASSWORD',
            'valueFrom': {'secretKeyRef': {
                'name': domain + '-db',
                'key': 'owner-password',
            }},
        },
        {
            'name': url_name,
            'value': _legacy_db_url(profile, owner=True),
        },
        {
            'name': runtime_password,
            'valueFrom': {'secretKeyRef': {
                'name': domain + '-db',
                'key': 'runtime-password',
            }},
        },
    ])
    return {
        'apiVersion': 'batch/v1',
        'kind': 'Job',
        'metadata': {'name': domain + '-migrate', 'namespace': NAMESPACE},
        'spec': {
            'backoffLimit': 4,
            'activeDeadlineSeconds': 180,
            'template': {
                'metadata': {'labels': {'app': domain + '-migrate'}},
                'spec': {
                    'restartPolicy': 'OnFailure',
                    'automountServiceAccountToken': False,
                    'enableServiceLinks': False,
                    'securityContext': {
                        'runAsNonRoot': True,
                        'runAsUser': 65532,
                        'runAsGroup': 65532,
                        'fsGroup': 65532,
                    },
                    'containers': [{
                        'name': domain + '-migrate',
                        'image': f'vault-chat/{domain}:test',
                        'imagePullPolicy': 'Never',
                        'command': [command],
                        'env': env,
                        'resources': {
                            'requests': {'cpu': '10m', 'memory': '32Mi'},
                            'limits': {'memory': '128Mi'},
                        },
                    }],
                },
            },
        },
    }


def jobs_fixture():
    by_domain = {
        profile.domain: _migration_job(profile)
        for profile in profiles.domain_profiles()
    }
    return [
        by_domain['auth'],
        by_domain['chat'],
        by_domain['media'],
        {
            'apiVersion': 'batch/v1',
            'kind': 'Job',
            'metadata': {'name': 's3-init', 'namespace': NAMESPACE},
            'spec': {
                'backoffLimit': 4,
                'activeDeadlineSeconds': 180,
                'template': {
                    'metadata': {'labels': {'app': 's3-init'}},
                    'spec': {
                        'restartPolicy': 'OnFailure',
                        'automountServiceAccountToken': False,
                        'enableServiceLinks': False,
                        'containers': [{
                            'name': 's3-init',
                            'image': 'vault-chat/minio:test',
                            'command': ['/usr/local/bin/s3-init'],
                            'env': [
                                {'name': 'S3_ENDPOINT', 'value': 'http://minio:9000'},
                                {'name': 'S3_BUCKET', 'value': 'vault-chat-media'},
                                {
                                    'name': 'S3_ROOT_ACCESS_KEY',
                                    'valueFrom': {'secretKeyRef': {
                                        'name': 's3-root',
                                        'key': 'access-key',
                                    }},
                                },
                                {
                                    'name': 'S3_ROOT_SECRET_KEY',
                                    'valueFrom': {'secretKeyRef': {
                                        'name': 's3-root',
                                        'key': 'secret-key',
                                    }},
                                },
                                {
                                    'name': 'S3_ACCESS_KEY',
                                    'valueFrom': {'secretKeyRef': {
                                        'name': 's3-media',
                                        'key': 'access-key',
                                    }},
                                },
                                {
                                    'name': 'S3_SECRET_KEY',
                                    'valueFrom': {'secretKeyRef': {
                                        'name': 's3-media',
                                        'key': 'secret-key',
                                    }},
                                },
                                {
                                    'name': 'S3_METRICS_ACCESS_KEY',
                                    'valueFrom': {'secretKeyRef': {
                                        'name': 's3-metrics',
                                        'key': 'access-key',
                                    }},
                                },
                                {
                                    'name': 'S3_METRICS_SECRET_KEY',
                                    'valueFrom': {'secretKeyRef': {
                                        'name': 's3-metrics',
                                        'key': 'secret-key',
                                    }},
                                },
                            ],
                            'volumeMounts': [{
                                'name': 'tmp',
                                'mountPath': '/tmp',
                            }],
                        }],
                        'volumes': [{'name': 'tmp', 'emptyDir': {}}],
                    },
                },
            },
        },
        by_domain['calls'],
    ]


def fixture():
    return data_fixture(), app_fixture(), jobs_fixture()


def find_item(items, kind, name):
    matches = [
        item for item in items
        if item.get('kind') == kind
        and item.get('metadata', {}).get('name') == name
    ]
    if len(matches) != 1:
        raise AssertionError(f'expected one {kind}/{name}, got {len(matches)}')
    return matches[0]


class TemplateAnchorTests(unittest.TestCase):
    def test_fixture_uses_real_manifest_identities_and_old_urls(self):
        for profile in profiles.domain_profiles():
            domain = profile.domain
            if domain == 'calls':
                app_path = ROOT / 'deployments/k8s/vps/app/calls.yaml'
                job_path = ROOT / 'deployments/k8s/vps/jobs/calls-migrate.yaml'
                db_path = ROOT / 'deployments/k8s/vps/data/calls-postgres.yaml'
            else:
                app_path = ROOT / 'deployments/k8s/app' / f'{domain}.yaml'
                job_path = ROOT / 'deployments/k8s/jobs/migrate.yaml'
                db_path = ROOT / 'deployments/k8s' / 'data' / f'{domain}-postgres.yaml'
            self.assertIn(
                _legacy_db_url(profile, owner=False),
                app_path.read_text(encoding='utf-8'),
                str(app_path),
            )
            self.assertIn(
                _legacy_db_url(profile, owner=True),
                job_path.read_text(encoding='utf-8'),
                str(job_path),
            )
            db_text = db_path.read_text(encoding='utf-8')
            self.assertIn(f'kind: StatefulSet', db_text)
            self.assertIn(f'name: {domain}-postgres', db_text)

        metrics_text = (
            ROOT / 'deployments/k8s/vps/data/postgres-metrics.yaml'
        ).read_text(encoding='utf-8')
        probes_text = (
            ROOT / 'deployments/k8s/vps/app/metrics-policies.yaml'
        ).read_text(encoding='utf-8')
        for domain in profiles.DOMAINS:
            self.assertIn(
                f'name: {domain}-postgres-metrics', metrics_text,
            )
            self.assertIn(
                f'name: {domain}-postgres-probe', probes_text,
            )
        nats_text = (
            ROOT / 'deployments/k8s/vps/push/nats.yaml'
        ).read_text(encoding='utf-8')
        self.assertIn('name: nats', nats_text)
        self.assertIn('replicas: 1', nats_text)
        self.assertIn(
            'nats-ha',
            (ROOT / 'deployments/k8s/vps/push-ha/nats.yaml').read_text(
                encoding='utf-8',
            ),
        )
        self.assertIn(
            'namespace: vault-siem',
            (ROOT / 'deployments/k8s/siem/opensearch.yaml').read_text(
                encoding='utf-8',
            ),
        )


class CompositionTests(unittest.TestCase):
    def setUp(self):
        self.profile = stage_profile()
        self.data, self.app, self.jobs = fixture()
        self.plan = operational.build_operational_plan(
            self.profile, self.data, self.app, self.jobs,
        )

    def test_profiles_active_or_stage_only_compose_without_activation(self):
        for profile, active_marker, stage_only in (
            (stage_profile(), False, True),
            (active_profile(), True, False),
        ):
            with self.subTest(source=profile.source):
                data, app, jobs = fixture()
                plan = operational.build_operational_plan(
                    profile, data, app, jobs,
                )
                self.assertEqual(plan['status'], operational.DRAFT_STATUS)
                self.assertFalse(plan['activation'])
                self.assertFalse(plan['operator_installed'])
                self.assertFalse(plan['cluster_mutated'])
                self.assertEqual(plan['profile'], profile.as_dict())
                self.assertEqual(plan['profile_source'], profile.source)
                self.assertEqual(plan['active_marker'], active_marker)
                self.assertEqual(plan['stage_only'], stage_only)
                self.assertTrue(any(
                    'cluster.py' in item
                    for item in plan['pending_integration']
                ))
                self.assertTrue(any(
                    'monitoring' in item
                    for item in plan['pending_integration']
                ))
                self.assertTrue(any(
                    'backup' in item
                    for item in plan['pending_integration']
                ))

    def test_legacy_filtering_removes_only_exact_singleton_db_objects(self):
        data_items = self.plan['data']['items']
        app_items = self.plan['app']['items']
        data_ids = {
            (item['kind'], item['metadata']['name'])
            for item in data_items
        }
        app_ids = {
            (item['kind'], item['metadata']['name'])
            for item in app_items
        }
        for profile in profiles.domain_profiles():
            domain = profile.domain
            database_name = domain + '-postgres'
            self.assertNotIn(('Service', database_name), data_ids)
            self.assertNotIn(('StatefulSet', database_name), data_ids)
            self.assertNotIn(('Service', database_name + '-metrics'), data_ids)
            self.assertNotIn(
                ('NetworkPolicy', database_name + '-metrics'), data_ids,
            )
            self.assertNotIn(
                ('NetworkPolicy', database_name + '-probe'), app_ids,
            )
            self.assertEqual(
                find_item(
                    app_items, 'ConfigMap', domain + '-cnpg-db-ca',
                )['metadata']['namespace'],
                NAMESPACE,
            )

        original_data = {
            (item['kind'], item['metadata']['name']): item
            for item in self.data
        }
        for item in data_items:
            self.assertEqual(
                item,
                original_data[(item['kind'], item['metadata']['name'])],
            )
        for identity in (
            ('Service', 'redis'),
            ('Deployment', 'redis'),
            ('Service', 'redis-metrics'),
            ('NetworkPolicy', 'redis-metrics'),
            ('Service', 'profile-cache'),
            ('Deployment', 'profile-cache'),
            ('Service', 'minio'),
            ('StatefulSet', 'minio'),
            ('ConfigMap', 'unrelated-data-config'),
        ):
            self.assertIn(identity, data_ids)
        for identity in (
            ('Deployment', 'gateway'),
            ('Service', 'gateway'),
            ('Service', 'auth-metrics'),
            ('NetworkPolicy', 'minio-probe'),
            ('NetworkPolicy', 'redis-probe'),
            ('Service', 'nats'),
            ('Service', 'nats-metrics'),
            ('StatefulSet', 'nats'),
            ('NetworkPolicy', 'nats-metrics'),
            ('ConfigMap', 'nats-config'),
            ('ConfigMap', 'unrelated-app-config'),
        ):
            self.assertIn(identity, app_ids)

        original_app = {
            (item['kind'], item['metadata']['name']): item
            for item in self.app
        }
        generated_names = {
            domain + '-cnpg-db-ca' for domain in profiles.DOMAINS
        } | {
            domain + '-cnpg-egress' for domain in profiles.DOMAINS
        }
        for item in app_items:
            name = item['metadata']['name']
            if item['kind'] == 'Deployment' and name in profiles.DOMAINS:
                continue
            if name in generated_names:
                continue
            self.assertEqual(
                item,
                original_app[(item['kind'], name)],
            )

    def test_adapted_deployments_use_exact_verify_full_urls_roles_and_ca(self):
        app_items = self.plan['app']['items']
        original_by_name = {
            item['metadata']['name']: item
            for item in self.app
            if item['kind'] == 'Deployment'
        }
        for profile in profiles.domain_profiles():
            domain = profile.domain
            deployment = find_item(app_items, 'Deployment', domain)
            self.assertNotIn(
                'strategic_merge_patch', json.dumps(deployment),
            )
            self.assertEqual(deployment['metadata']['namespace'], NAMESPACE)
            pod_spec = deployment['spec']['template']['spec']
            container, = pod_spec['containers']
            self.assertEqual(container['name'], domain)
            env = {item['name']: item for item in container['env']}
            url_name = domain.upper() + '_DATABASE_URL'
            expected_url = (
                f'postgres://{profile.runtime}:$(RUNTIME_DB_PASSWORD)@'
                f'{profile.primary_fqdn}:5432/{profile.database}?{QUERY}'
            )
            self.assertEqual(env[url_name], {
                'name': url_name,
                'value': expected_url,
            })
            self.assertEqual(env['RUNTIME_DB_PASSWORD'], {
                'name': 'RUNTIME_DB_PASSWORD',
                'valueFrom': {'secretKeyRef': {
                    'name': domain + '-db',
                    'key': 'runtime-password',
                }},
            })
            original = original_by_name[domain]
            original_pod = original['spec']['template']['spec']
            original_container, = original_pod['containers']
            original_env = {
                item['name']: item for item in original_container['env']
            }
            for name, item in original_env.items():
                if name == url_name:
                    continue
                self.assertEqual(env[name], item, name)
            self.assertEqual(
                container['volumeMounts'],
                [*original_container['volumeMounts'], CA_MOUNT],
            )
            self.assertEqual(
                pod_spec['volumes'],
                [*original_pod['volumes'], _ca_volume(domain)],
            )
            configmap = find_item(
                app_items, 'ConfigMap', domain + '-cnpg-db-ca',
            )
            self.assertEqual(configmap['metadata']['namespace'], NAMESPACE)
            self.assertNotIn('data', configmap)
            self.assertNotIn('binaryData', configmap)
            self.assertNotIn('stringData', configmap)
            self.assertNotIn(
                'secret', json.dumps(configmap).lower(),
            )
            self.assertIn(
                'pending-operator-public-ca-copy-validation-rotation',
                json.dumps(configmap),
            )

    def test_complete_jobs_are_preprovisioned_and_bucket_job_is_retained(self):
        job_items = self.plan['jobs']['items']
        original_jobs = {
            item['metadata']['name']: item
            for item in self.jobs
        }
        for profile in profiles.domain_profiles():
            domain = profile.domain
            job = find_item(job_items, 'Job', domain + '-migrate')
            self.assertNotIn('strategic_merge_patch', json.dumps(job))
            self.assertEqual(job['metadata']['namespace'], NAMESPACE)
            job_spec = job['spec']['template']['spec']
            container = job_spec['containers'][0]
            self.assertEqual(container['name'], domain + '-migrate')
            self.assertEqual(
                container['image'],
                original_jobs[domain + '-migrate']['spec']['template']['spec']['containers'][0]['image'],
            )
            env = {item['name']: item for item in container['env']}
            self.assertEqual(env['OWNER_PASSWORD'], {
                'name': 'OWNER_PASSWORD',
                'valueFrom': {'secretKeyRef': {
                    'name': domain + '-db',
                    'key': 'owner-password',
                }},
            })
            if domain == 'calls':
                url_name = 'CALLS_DATABASE_URL'
                runtime_password = 'CALLS_RUNTIME_DB_PASSWORD'
                mode = 'CALLS_RUNTIME_ROLE_MODE'
            else:
                url_name = 'MIGRATION_DATABASE_URL'
                runtime_password = 'MIGRATION_RUNTIME_PASSWORD'
                mode = 'MIGRATION_RUNTIME_MODE'
                self.assertEqual(
                    env['MIGRATION_SERVICE'],
                    {'name': 'MIGRATION_SERVICE', 'value': domain},
                )
            self.assertNotIn(runtime_password, env)
            self.assertFalse(any(
                item.get('valueFrom', {}).get('secretKeyRef', {}).get('key')
                == 'runtime-password'
                for item in container['env']
            ))
            expected_url = (
                f'postgres://{profile.owner}:$(OWNER_PASSWORD)@'
                f'{profile.primary_fqdn}:5432/{profile.database}?{QUERY}'
            )
            self.assertEqual(env[url_name], {
                'name': url_name,
                'value': expected_url,
            })
            self.assertEqual(env[mode], {
                'name': mode,
                'value': 'preprovisioned',
            })
            original = original_jobs[domain + '-migrate']
            original_pod = original['spec']['template']['spec']
            self.assertEqual(
                container['volumeMounts'],
                [*original_pod['containers'][0].get('volumeMounts', []), CA_MOUNT],
            )
            self.assertEqual(
                job_spec['volumes'],
                [*original_pod.get('volumes', []), _ca_volume(domain)],
            )
        self.assertEqual(
            find_item(job_items, 'Job', 's3-init'),
            original_jobs['s3-init'],
        )
        self.assertEqual(
            len([item for item in job_items if item['kind'] == 'Job']),
            5,
        )

    def test_app_egress_from_reviewed_source_is_appended_exactly(self):
        app_items = self.plan['app']['items']
        expected = network.build_app_egress()['items']
        self.assertEqual(app_items[-4:], expected)
        for item in expected:
            self.assertEqual(item['metadata']['namespace'], NAMESPACE)
            self.assertEqual(item['kind'], 'NetworkPolicy')
        for domain in profiles.DOMAINS:
            names = [
                item['metadata']['name']
                for item in app_items
                if item.get('kind') == 'NetworkPolicy'
                and item['metadata']['name'] == domain + '-cnpg-egress'
            ]
            self.assertEqual(len(names), 1)

    def test_standalone_nats_redis_minio_and_credentials_references_are_preserved(self):
        app_items = self.plan['app']['items']
        original_app = {
            (item['kind'], item['metadata']['name']): item
            for item in self.app
        }
        for identity in (
            ('Service', 'nats'),
            ('Service', 'nats-metrics'),
            ('StatefulSet', 'nats'),
            ('NetworkPolicy', 'nats-metrics'),
            ('ConfigMap', 'nats-config'),
            ('Deployment', 'gateway'),
            ('Service', 'gateway'),
        ):
            self.assertEqual(
                find_item(app_items, *identity),
                original_app[identity],
            )
        nats = find_item(app_items, 'StatefulSet', 'nats')
        self.assertEqual(nats['spec']['replicas'], 1)
        self.assertNotIn('nats-ha', json.dumps(self.plan).lower())
        auth = find_item(app_items, 'Deployment', 'auth')
        auth_env = {
            item['name']: item
            for item in auth['spec']['template']['spec']['containers'][0]['env']
        }
        self.assertEqual(auth_env['AUTH_REDIS_PASSWORD'], {
            'name': 'AUTH_REDIS_PASSWORD',
            'valueFrom': {'secretKeyRef': {'name': 'redis', 'key': 'password'}},
        })
        self.assertEqual(auth_env['AUTH_JWT_PRIVATE_KEY_PATH'], {
            'name': 'AUTH_JWT_PRIVATE_KEY_PATH',
            'value': '/run/secrets/jwt/auth_jwt_private.pem',
        })
        data_items = self.plan['data']['items']
        minio = find_item(data_items, 'StatefulSet', 'minio')
        minio_env = {
            item['name']: item
            for item in minio['spec']['template']['spec']['containers'][0]['env']
        }
        self.assertEqual(minio_env['MINIO_ROOT_PASSWORD'], {
            'name': 'MINIO_ROOT_PASSWORD',
            'valueFrom': {'secretKeyRef': {
                'name': 's3-root', 'key': 'secret-key',
            }},
        })
        redis = find_item(data_items, 'Deployment', 'redis')
        redis_containers = redis['spec']['template']['spec']['containers']
        self.assertEqual(
            redis_containers[0]['env'][0]['valueFrom']['secretKeyRef'],
            {'name': 'redis', 'key': 'password'},
        )
        self.assertEqual(
            redis_containers[1]['env'][0]['valueFrom']['secretKeyRef'],
            {'name': 'redis-metrics', 'key': 'password'},
        )

    def test_no_stale_legacy_urls_metrics_or_fallback_credentials_remain(self):
        serialized = json.dumps(self.plan, sort_keys=True)
        self.assertIsNone(operational.LEGACY_DB_TOKEN_RE.search(serialized))
        for forbidden in operational.FORBIDDEN_LEGACY_TEXT:
            self.assertNotIn(forbidden, serialized, forbidden)
        self.assertNotIn('strategic_merge_patch', serialized)
        expected_urls = {
            (
                f'postgres://{profile.runtime}:$(RUNTIME_DB_PASSWORD)@'
                f'{profile.primary_fqdn}:5432/{profile.database}?{QUERY}'
            )
            for profile in profiles.domain_profiles()
        } | {
            (
                f'postgres://{profile.owner}:$(OWNER_PASSWORD)@'
                f'{profile.primary_fqdn}:5432/{profile.database}?{QUERY}'
            )
            for profile in profiles.domain_profiles()
        }
        found_urls = re.findall(r'postgres://[^"\\]+', serialized)
        self.assertEqual(len(found_urls), 8)
        self.assertEqual(set(found_urls), expected_urls)
        for item in [
            *self.plan['data']['items'],
            *self.plan['app']['items'],
            *self.plan['jobs']['items'],
        ]:
            self.assertNotIn('"kind": "secret"', json.dumps(item).lower())

    def test_cnpg_output_is_exact_four_clusters_from_profile_image(self):
        cnpg = self.plan['cnpg']
        self.assertEqual(cnpg['apiVersion'], 'v1')
        self.assertEqual(cnpg['kind'], 'List')
        namespaces = [
            item for item in cnpg['items'] if item['kind'] == 'Namespace'
        ]
        clusters = [
            item for item in cnpg['items'] if item['kind'] == 'Cluster'
        ]
        self.assertEqual(len(namespaces), 4)
        self.assertEqual(len(clusters), 4)
        self.assertEqual(
            [item['metadata']['name'] for item in namespaces],
            [f'vault-cnpg-{domain}' for domain in profiles.DOMAINS],
        )
        for profile, cluster in zip(profiles.domain_profiles(), clusters):
            self.assertEqual(
                cluster['metadata']['name'], profile.base,
            )
            self.assertEqual(
                cluster['metadata']['namespace'], profile.namespace,
            )
            spec = cluster['spec']
            self.assertEqual(spec['instances'], 3)
            self.assertEqual(spec['imageName'], POSTGRES)
            self.assertEqual(spec['storage']['storageClass'], 'vault-retain')
            self.assertTrue(spec['postgresql']['synchronous']['dataDurability'] == 'required')
            self.assertEqual(spec['postgresql']['synchronous']['number'], 1)
            self.assertEqual(spec['postgresql']['synchronous']['method'], 'any')
            self.assertTrue(spec['postgresql']['synchronous']['failoverQuorum'])
            self.assertEqual(
                spec['bootstrap']['initdb']['database'], profile.database,
            )
            self.assertEqual(
                spec['bootstrap']['initdb']['owner'], profile.owner,
            )
            self.assertEqual(
                [role['name'] for role in spec['managed']['roles']],
                [profile.runtime],
            )


class FailClosedTests(unittest.TestCase):
    def assert_rejected_mutated(self, mutate=None, *, profile=None):
        data, app, jobs = fixture()
        if mutate is not None:
            mutate(data, app, jobs)
        with self.assertRaises(operational.CnpgOperationalProfileError):
            operational.build_operational_plan(
                profile if profile is not None else stage_profile(),
                data,
                app,
                jobs,
            )

    def test_wrong_namespace_and_duplicate_identity_fail_closed(self):
        self.assert_rejected_mutated(
            lambda data, app, jobs: data[0]['metadata'].__setitem__(
                'namespace', 'other',
            )
        )
        self.assert_rejected_mutated(
            lambda data, app, jobs: app[0]['metadata'].__setitem__(
                'namespace', 'other',
            )
        )
        self.assert_rejected_mutated(
            lambda data, app, jobs: jobs[0]['metadata'].__setitem__(
                'namespace', 'other',
            )
        )
        self.assert_rejected_mutated(
            lambda data, app, jobs: data.append(copy.deepcopy(data[0]))
        )
        self.assert_rejected_mutated(
            lambda data, app, jobs: app.append(copy.deepcopy(app[0]))
        )
        self.assert_rejected_mutated(
            lambda data, app, jobs: jobs.append(copy.deepcopy(jobs[0]))
        )
        self.assert_rejected_mutated(
            lambda data, app, jobs: app.append(copy.deepcopy(
                find_item(data, 'Service', 'redis'),
            ))
        )

    def test_wrong_or_malformed_legacy_resources_fail_closed(self):
        def wrong_kind(data, app, jobs):
            data.append({
                'apiVersion': 'apps/v1',
                'kind': 'Deployment',
                'metadata': {'name': 'auth-postgres', 'namespace': NAMESPACE},
                'spec': {},
            })

        def wrong_service_shape(data, app, jobs):
            find_item(data, 'Service', 'auth-postgres')['spec']['selector'] = {
                'app': 'wrong',
            }

        def wrong_metrics_shape(data, app, jobs):
            find_item(
                data, 'NetworkPolicy', 'auth-postgres-metrics',
            )['spec']['ingress'][0]['ports'] = [{'port': 5432}]

        def wrong_probe_shape(data, app, jobs):
            find_item(
                app, 'NetworkPolicy', 'auth-postgres-probe',
            )['spec']['podSelector'] = {'matchLabels': {'app': 'other'}}

        def wrong_metrics_kind(data, app, jobs):
            data.append({
                'apiVersion': 'apps/v1',
                'kind': 'Deployment',
                'metadata': {
                    'name': 'auth-postgres-metrics',
                    'namespace': NAMESPACE,
                },
                'spec': {},
            })

        for mutate in (
            wrong_kind,
            wrong_service_shape,
            wrong_metrics_shape,
            wrong_probe_shape,
            wrong_metrics_kind,
        ):
            with self.subTest(mutate=mutate.__name__):
                self.assert_rejected_mutated(mutate)

    def test_unknown_db_references_and_secret_data_fail_closed(self):
        def unknown_ref(data, app, jobs):
            data.append({
                'apiVersion': 'v1',
                'kind': 'ConfigMap',
                'metadata': {'name': 'unknown-db-ref', 'namespace': NAMESPACE},
                'data': {'host': 'auth-postgres'},
            })

        def unknown_sql(data, app, jobs):
            app.append({
                'apiVersion': 'apps/v1',
                'kind': 'Deployment',
                'metadata': {'name': 'unknown-sql', 'namespace': NAMESPACE},
                'spec': {'template': {'spec': {'containers': [{
                    'name': 'x',
                    'env': [{
                        'name': 'DATABASE_URL',
                        'value': (
                            'postgres://auth:$(OWNER_PASSWORD)@'
                            'auth-postgres:5432/auth_db?sslmode=require'
                        ),
                    }],
                }]}}},
            })

        def secret_resource(data, app, jobs):
            app.append({
                'apiVersion': 'v1',
                'kind': 'Secret',
                'metadata': {'name': 'raw-secret', 'namespace': NAMESPACE},
                'stringData': {'password': 'do-not-accept'},
            })

        def stale_metrics_secret(data, app, jobs):
            data.append({
                'apiVersion': 'v1',
                'kind': 'Service',
                'metadata': {
                    'name': 'auth-postgres-metrics-extra',
                    'namespace': NAMESPACE,
                },
                'spec': {},
            })

        for mutate in (
            unknown_ref,
            unknown_sql,
            secret_resource,
            stale_metrics_secret,
        ):
            with self.subTest(mutate=mutate.__name__):
                self.assert_rejected_mutated(mutate)

    def test_generated_ca_and_egress_conflicts_fail_closed(self):
        def ca_conflict(data, app, jobs):
            app.append({
                'apiVersion': 'v1',
                'kind': 'ConfigMap',
                'metadata': {
                    'name': 'auth-cnpg-db-ca',
                    'namespace': NAMESPACE,
                },
                'data': {'note': 'conflict'},
            })

        def egress_conflict(data, app, jobs):
            app.append({
                'apiVersion': 'networking.k8s.io/v1',
                'kind': 'NetworkPolicy',
                'metadata': {
                    'name': 'auth-cnpg-egress',
                    'namespace': NAMESPACE,
                },
                'spec': {
                    'podSelector': {},
                    'policyTypes': ['Egress'],
                    'egress': [],
                },
            })

        for mutate in (ca_conflict, egress_conflict):
            with self.subTest(mutate=mutate.__name__):
                self.assert_rejected_mutated(mutate)

    def test_adapter_rejections_and_invalid_profile_or_inputs_fail_closed(self):
        data, app, jobs = fixture()
        def remove_auth_deployment(data, app, jobs):
            app.remove(find_item(app, 'Deployment', 'auth'))

        self.assert_rejected_mutated(remove_auth_deployment)
        self.assert_rejected_mutated(
            lambda data, app, jobs: find_item(
                app, 'Deployment', 'auth',
            )['spec']['template']['spec']['containers'][0]['env'][-1].__setitem__(
                'value', 'postgres://auth_app:$(RUNTIME_DB_PASSWORD)@auth-postgres:5432/auth_db?sslmode=require',
            )
        )
        self.assert_rejected_mutated(
            lambda data, app, jobs: find_item(
                jobs, 'Job', 'auth-migrate',
            )['spec']['template']['spec']['containers'][0]['env'].pop()
        )
        with self.assertRaises(operational.CnpgOperationalProfileError):
            operational.build_operational_plan(
                stage_profile().as_dict(), data, app, jobs,
            )
        with self.assertRaises(operational.CnpgOperationalProfileError):
            operational.build_operational_plan(
                None, data, app, jobs,
            )
        bad_profile = stage_profile()
        object.__setattr__(bad_profile, 'postgres_image', 'postgres:16')
        self.assert_rejected_mutated(profile=bad_profile)
        with self.assertRaises(operational.CnpgOperationalProfileError):
            operational.build_operational_plan(
                stage_profile(), 'not-a-list', app, jobs,
            )
        too_many = [
            {
                'apiVersion': 'v1',
                'kind': 'ConfigMap',
                'metadata': {'name': f'extra-{index}', 'namespace': NAMESPACE},
            }
            for index in range(operational.MAX_OBJECTS + 1)
        ]
        with self.assertRaises(operational.CnpgOperationalProfileError):
            operational.build_operational_plan(
                stage_profile(), too_many, [], [],
            )

    def test_nats_ha_and_siem_resources_are_rejected_if_present(self):
        ha_statefulset = {
            'apiVersion': 'apps/v1',
            'kind': 'StatefulSet',
            'metadata': {'name': 'nats-ha-a', 'namespace': NAMESPACE},
            'spec': {
                'replicas': 1,
                'template': {'metadata': {'labels': {
                    'app': 'nats', 'broker': 'nats-ha',
                }}},
            },
        }
        ha_service = {
            'apiVersion': 'v1',
            'kind': 'Service',
            'metadata': {'name': 'nats-ha-peer', 'namespace': NAMESPACE},
            'spec': {'selector': {'app': 'nats', 'broker': 'nats-ha'}},
        }
        siem_collector = {
            'apiVersion': 'apps/v1',
            'kind': 'DaemonSet',
            'metadata': {
                'name': 'vault-siem-collector',
                'namespace': NAMESPACE,
            },
            'spec': {},
        }
        siem_opensearch = {
            'apiVersion': 'apps/v1',
            'kind': 'StatefulSet',
            'metadata': {'name': 'opensearch', 'namespace': NAMESPACE},
            'spec': {},
        }
        for extra in (ha_statefulset, ha_service, siem_collector, siem_opensearch):
            with self.subTest(name=extra['metadata']['name']):
                self.assert_rejected_mutated(
                    lambda data, app, jobs, extra=extra: app.append(
                        copy.deepcopy(extra)
                    )
                )

        def multi_replica_nats(data, app, jobs):
            find_item(app, 'StatefulSet', 'nats')['spec']['replicas'] = 2

        self.assert_rejected_mutated(multi_replica_nats)

    def test_legacy_list_shape_and_bounds_errors_are_bounded(self):
        data, app, jobs = fixture()
        with self.assertRaises(operational.CnpgOperationalProfileError):
            operational.build_operational_plan(
                stage_profile(),
                {'apiVersion': 'v1', 'kind': 'NotList', 'items': data},
                app,
                jobs,
            )
        with self.assertRaises(operational.CnpgOperationalProfileError):
            operational.build_operational_plan(
                stage_profile(),
                data,
                [dict(item) for item in app] + ['bad-object'],
                jobs,
            )


class DeterminismAndIsolationTests(unittest.TestCase):
    def test_inputs_are_not_mutated_and_determinism_is_stable(self):
        data, app, jobs = fixture()
        snapshot = copy.deepcopy((data, app, jobs))
        profile = stage_profile()
        first = operational.build_operational_plan(
            profile, data, app, jobs,
        )
        self.assertEqual((data, app, jobs), snapshot)
        second = operational.build_operational_plan(
            profile, data, app, jobs,
        )
        self.assertEqual(first, second)
        self.assertEqual(json.loads(json.dumps(first)), first)

        first['data']['items'][0]['metadata']['name'] = 'tampered-data'
        first['app']['items'][0]['metadata']['name'] = 'tampered-app'
        first['jobs']['items'][0]['metadata']['name'] = 'tampered-job'
        first['cnpg']['items'][0]['metadata']['name'] = 'tampered-cnpg'
        self.assertEqual((data, app, jobs), snapshot)
        third = operational.build_operational_plan(
            profile, data, app, jobs,
        )
        self.assertEqual(third, second)
        self.assertIsNot(third['data']['items'][0], data[0])
        self.assertIsNot(third['app']['items'][0], app[0])
        self.assertIsNot(third['jobs']['items'][0], jobs[0])

    def test_kubernetes_list_input_is_equivalent_to_sequence_input(self):
        data, app, jobs = fixture()
        as_lists = {
            'apiVersion': 'v1',
            'kind': 'List',
            'items': copy.deepcopy(data),
        }
        app_lists = {
            'apiVersion': 'v1',
            'kind': 'List',
            'items': copy.deepcopy(app),
        }
        job_lists = {
            'apiVersion': 'v1',
            'kind': 'List',
            'items': copy.deepcopy(jobs),
        }
        profile = active_profile()
        self.assertEqual(
            operational.build_operational_plan(
                profile, as_lists, app_lists, job_lists,
            ),
            operational.build_operational_plan(profile, data, app, jobs),
        )

    def test_aliases_and_module_are_source_only_and_never_activate(self):
        self.assertIs(
            operational.build_operational_profile,
            operational.build_operational_plan,
        )
        self.assertIs(
            operational.compose_operational_profile,
            operational.build_operational_plan,
        )
        self.assertIs(
            operational.compose_operational_manifests,
            operational.build_operational_plan,
        )
        self.assertIs(operational.build_plan, operational.build_operational_plan)
        self.assertFalse(operational.ACTIVATION_PERFORMED)
        self.assertFalse(operational.OPERATOR_INSTALLED)
        self.assertFalse(operational.CLUSTER_MUTATED)
        self.assertEqual(len(operational.DOMAINS), 4)

        source = Path(operational.__file__).read_text(encoding='utf-8')
        tree = ast.parse(source)
        imports = {
            alias.name.split('.')[0]
            for node in ast.walk(tree)
            if isinstance(node, ast.Import)
            for alias in node.names
        }
        imports.update(
            node.module.split('.')[0]
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.module
        )
        self.assertTrue(imports.isdisjoint({
            'subprocess', 'socket', 'urllib', 'requests', 'os', 'pathlib',
            'shutil', 'http', 'ssl', 'tempfile', 'sys', 'pickle',
        }), imports)
        self.assertFalse(any(
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in {'open', 'eval', 'exec', 'compile'}
            for node in ast.walk(tree)
        ))
        self.assertNotIn('if __name__', source)
        for name in (
            'apply', 'install_operator', 'write_file', 'kubectl',
            'activate', 'write_marker',
        ):
            self.assertFalse(hasattr(operational, name), name)
        text = " ".join(source.lower().split())
        for phrase in (
            'not safe to deploy standalone',
            'pending',
            'reads no files',
            'no secret data',
            'operator installation',
            'monitoring',
            'backup and restore',
            'siem remains unchanged',
            'nats remains standalone',
            'verify-full',
            'rotation',
        ):
            self.assertIn(phrase, text, phrase)

        data, app, jobs = fixture()
        plan = operational.build_operational_plan(
            stage_profile(), data, app, jobs,
        )
        serialized = json.dumps(plan)
        for forbidden in (
            '"kind": "Secret"',
            'PRIVATE KEY',
            'BEGIN CERTIFICATE',
            'stringData',
            'binaryData',
        ):
            self.assertNotIn(forbidden, serialized)


if __name__ == '__main__':
    unittest.main()
