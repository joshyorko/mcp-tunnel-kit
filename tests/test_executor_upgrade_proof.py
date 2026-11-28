import unittest
from copy import deepcopy
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))

from executor_upgrade_proof import require_preserved_owner_bindings


class UpgradeProof(unittest.TestCase):
    def setUp(self):
        account = dict(id='acc1', owner='organization:org', provider='private-devsy', method='apiKey')
        app = dict(id='app1', slug='devsy', owner='organization:org', activeDeployment='dpl1')
        self.before = dict(apps=[app], accounts=[account], profiles=[
            dict(id='p1', app='app1', subject='owner1', owner='organization:org', enabled=True,
                 status='ready', accounts={'bridge': 'acc1'})])
        self.after = dict(apps=[app], accounts=[account], links=[dict(app='app1', account='acc1')], appLinks=[])
        self.requirements = {('app1', 'bridge'): dict(
            scope='user', requirement='bridge', provider='private-devsy', cardinality='one',
            accounts=[dict(account=account, linked=True)])}

    def check(self):
        return require_preserved_owner_bindings(self.before, self.after, self.requirements, 'owner1')

    def test_retains_existing_exact_binding(self):
        self.assertEqual(self.check(), 1)

    def test_rejects_missing_active_deployment(self):
        del self.before['apps'][0]['activeDeployment']
        with self.assertRaises(ValueError):
            self.check()

    def test_rejects_empty_profile_inventory(self):
        self.before['profiles'] = []
        self.after['links'] = []
        self.requirements = {}
        with self.assertRaises(ValueError):
            self.check()

    def test_rejects_empty_profile_selection(self):
        self.before['profiles'][0]['accounts'] = {}
        self.after['links'] = []
        self.requirements = {}
        with self.assertRaises(ValueError):
            self.check()

    def test_account_id_alone_is_not_proof(self):
        self.after = deepcopy(self.after)
        self.after['accounts'][0]['owner'] = 'user:someone-else'
        with self.assertRaises(ValueError):
            self.check()

    def test_rejects_new_shared_binding(self):
        self.after['appLinks'].append(dict(app='app1', requirement='bridge', account='acc1'))
        with self.assertRaises(ValueError):
            self.check()

    def test_rejects_ambiguous_legacy_selection(self):
        self.before['profiles'].append(dict(self.before['profiles'][0], id='p2'))
        with self.assertRaises(ValueError):
            self.check()

    def test_rejects_unverified_other_user(self):
        self.before['profiles'][0]['subject'] = 'unverified'
        with self.assertRaises(ValueError):
            self.check()

    def test_rejects_account_moved_to_different_requirement(self):
        self.requirements[('app1', 'other-bridge')] = self.requirements.pop(('app1', 'bridge'))
        with self.assertRaises(ValueError):
            self.check()
