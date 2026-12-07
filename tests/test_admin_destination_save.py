# SPDX-License-Identifier: Apache-2.0
"""Saving a destination must persist, and must not silently wipe it.

Reported twice from the live host: the edit form accepted a test_event_code,
said "Destination saved", and the list still showed "live data (no test
code)". The second failure mode is worse than the first - if the stored config
cannot be decrypted, the form renders empty identifiers and saving overwrites
the real config with nothing.
"""

import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography.fernet import Fernet

import passenger_wsgi
from tracker import auth


class FakeTenants:
    """Records what was saved and can pretend the write did nothing."""

    def __init__(self, existing_config, persist=True, decrypted=None):
        self.saved = None
        self.persist = persist
        self.existing_config = existing_config
        self.decrypted = decrypted if decrypted is not None else existing_config

    def get_destination(self, destination_id, tenant_id=None):
        return {
            "id": destination_id, "tenant_id": 1, "type": "meta",
            "name": "live", "active": True,
            "config": (self.saved if (self.saved and self.persist)
                       else self.decrypted),
            "created_at": None,
        }

    def list_destinations(self, tenant_id=None):
        """The redirect lands on the list, which renders every destination."""
        return [self.get_destination(1, tenant_id)]

    def save_destination(self, tenant_id, dest_type, name, config,
                         destination_id=None):
        self.saved = dict(config)
        return destination_id if self.persist else None

    def get_tenant(self, tenant_id):
        return {"id": 1, "slug": "herbsworld", "name": "HerbsWorld",
                "status": "active", "created_at": None}


class FakeAdmin:
    def __init__(self):
        self.audit_rows = []

    def find_user(self, user_id):
        return {"id": 1, "tenant_id": 1, "email": "a@b.c",
                "role": "tenant_admin", "active": True}

    def audit(self, tenant_id, actor, action, target_type=None, target_id=None,
              detail=None, ip_hash=None):
        self.audit_rows.append(action)


class SaveDestinationTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {
            "PYTRACKING_SESSION_SECRET": "s" * 40,
            "PYTRACKING_IP_SALT": "salt",
            "PYTRACKING_SECRET_KEY": Fernet.generate_key().decode(),
        })
        env.start()
        self.addCleanup(env.stop)
        self.app = passenger_wsgi.application
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def _save(self, tenants, fields):
        admin_store = FakeAdmin()
        stores = type("S", (), {"admin": admin_store, "tenants": tenants})()
        with patch("tracker.admin.get_stores", return_value=stores):
            with self.client.session_transaction() as sess:
                sess["uid"] = 1
                sess["csrf"] = "t"
            response = self.client.post(
                "/admin/destinations/1",
                data=dict(fields, csrf_token="t", tenant="1",
                          type="meta", name="live"),
                follow_redirects=True,
            )
        return response, admin_store

    def _fields(self, code="TEST62327"):
        return {"pixel_id": "1180740448241297", "api_version": "v20.0",
                "test_event_code": code, "access_token": ""}

    def test_code_is_persisted(self):
        tenants = FakeTenants({"pixel_id": "1180740448241297",
                               "access_token": "tok"})
        response, _ = self._save(tenants, self._fields())
        self.assertEqual(tenants.saved["test_event_code"], "TEST62327")
        self.assertIn("Destination saved", response.get_data(as_text=True))

    def test_existing_credential_is_kept_when_blank(self):
        tenants = FakeTenants({"pixel_id": "1180740448241297",
                               "access_token": "tok"})
        self._save(tenants, self._fields())
        self.assertEqual(tenants.saved["access_token"], "tok")

    def test_a_write_that_matches_no_row_is_reported(self):
        tenants = FakeTenants({"pixel_id": "1180448241297"}, persist=False)
        response, _ = self._save(tenants, self._fields())
        body = response.get_data(as_text=True)
        self.assertNotIn("Destination saved", body)
        self.assertIn("matched no row", body)

    def test_unreadable_config_blocks_saving_instead_of_wiping(self):
        """A different encryption key yields {}, which must not overwrite."""
        tenants = FakeTenants({"pixel_id": "1180740448241297"}, decrypted={})
        response, admin_store = self._save(
            tenants, {"pixel_id": "", "api_version": "", "test_event_code": "",
                      "access_token": ""})
        body = response.get_data(as_text=True)
        self.assertIsNone(tenants.saved, "nothing must be written")
        self.assertIn("Refusing to save", body)
        self.assertIn("destination.update_blocked", admin_store.audit_rows)

    def test_read_back_mismatch_is_reported(self):
        """The reported symptom: saved, but the list still shows the old value."""
        tenants = FakeTenants({"pixel_id": "1180740448241297"})
        # Save succeeds but the stored value comes back without the code.
        tenants.decrypted = {"pixel_id": "1180740448241297"}
        tenants.persist = False
        response, _ = self._save(tenants, self._fields())
        self.assertNotIn("Destination saved", response.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
