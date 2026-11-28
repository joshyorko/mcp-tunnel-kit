import copy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import deploy_control_plane as deploy


class RedeployPinnedExecutor(unittest.TestCase):
    def setUp(self):
        self.pin = dict(deploy.PINNED_WORKING_EXECUTOR)
        self.current = {'authority': 'kamal', 'manifest': json.loads(
            (ROOT / 'config/deploy-images.json').read_text()), 'identity': 'saved'}
        self.before = dict(authority='kamal', identity='saved', inventory={
            name: dict(image='sha256:working', container_id=name, health='healthy')
            for name in ('executor', 'schema-proxy', 'tunnel')
        })
        self.after = copy.deepcopy(self.before)
        self.after['inventory']['executor']['container_id'] = 'new-executor'

    def attempt(self, valid_image=True, after=None):
        responses = {
            'current': [self.current],
            'executor-image-check': [{'image_id': 'sha256:working' if valid_image else 'wrong'}],
            'executor-snapshot-without-cas': [self.before, after or self.after],
            'wait': [{}],
        }
        with patch.object(deploy, 'remote', side_effect=lambda action, data=None: responses[action].pop(0)), \
             patch.object(deploy, 'configuration', return_value='generated.yml'), \
             patch.object(deploy, 'smoke', return_value={'catalog': 'PASS'}) as smoke, \
             patch.object(deploy, 'kamal') as kamal:
            try:
                return deploy.redeploy_pinned_executor('/fixture')
            finally:
                self.kamal_calls = kamal.call_args_list
                self.smoke_calls = smoke.call_count

    def test_only_executor_is_replaced(self):
        result = self.attempt()
        self.assertEqual(result['version'], '2.0.0-beta.12')
        self.assertEqual([call.args for call in self.kamal_calls],
                         [('generated.yml', 'reboot', 'executor')])
        self.assertEqual(self.smoke_calls, 2)

    def test_wrong_live_image_refuses_before_restart(self):
        with self.assertRaisesRegex(ValueError, 'not the working pinned image'):
            self.attempt(valid_image=False)
        self.assertEqual(self.kamal_calls, [])

    def test_unrelated_accessory_change_does_not_report_success(self):
        self.after['inventory']['tunnel']['container_id'] = 'different'
        with self.assertRaisesRegex(RuntimeError, 'verification'):
            self.attempt()

    def test_preserves_live_identity_even_if_deploy_receipt_predates_app_registration(self):
        self.current['identity'] = 'older'
        self.assertTrue(self.attempt()['identity_preserved'])

    def test_live_identity_change_does_not_report_success(self):
        self.after['identity'] = 'different'
        with self.assertRaisesRegex(RuntimeError, 'verification'):
            self.attempt()
