"""Offline safety tests for the ARENA GitHub integration; no GitHub calls are made."""
import os
import unittest
from cryptography.fernet import Fernet

os.environ.setdefault("ARENA_GITHUB_ENCRYPTION_KEY", Fernet.generate_key().decode("ascii"))

from github_integration.client import GitHubAPIError, github_request
from github_integration.config import cookie_samesite
from github_integration.routes import _link_has_next, _validate_owner_repo, router
from github_integration.security import decrypt_text, encrypt_text, make_pkce_pair


class GitHubIntegrationSafetyTests(unittest.TestCase):
    def test_pkce_pair_is_well_formed_and_distinct(self):
        verifier, challenge = make_pkce_pair()
        self.assertGreaterEqual(len(verifier), 43)
        self.assertGreaterEqual(len(challenge), 43)
        self.assertNotEqual(verifier, challenge)

    def test_encrypted_token_round_trip(self):
        token = "ghu_test_token_that_must_not_be_returned_to_the_browser"
        encrypted = encrypt_text(token)
        self.assertNotEqual(encrypted, token)
        self.assertEqual(decrypt_text(encrypted), token)

    def test_owner_and_repository_validation(self):
        _validate_owner_repo("valid-owner", "repo_name.v2")
        for owner, repo in [("../bad", "repo"), ("owner", "../repo"), ("owner/name", "repo"), ("owner", "repo/name")]:
            with self.subTest(owner=owner, repo=repo):
                with self.assertRaises(Exception):
                    _validate_owner_repo(owner, repo)

    def test_api_client_rejects_path_traversal_before_network(self):
        with self.assertRaises(ValueError):
            github_request("fake-token", "GET", "/repos/../user")

    def test_link_pagination_parser(self):
        self.assertTrue(_link_has_next('<https://api.github.com/user/repos?page=2>; rel="next", <https://api.github.com/user/repos?page=4>; rel="last"'))
        self.assertFalse(_link_has_next('<https://api.github.com/user/repos?page=1>; rel="last"'))
        self.assertFalse(_link_has_next(None))

    def test_cookie_policy_never_uses_none_without_secure(self):
        old_secure = os.environ.get("ARENA_GITHUB_COOKIE_SECURE")
        old_same = os.environ.get("ARENA_GITHUB_COOKIE_SAMESITE")
        try:
            os.environ["ARENA_GITHUB_COOKIE_SECURE"] = "false"
            os.environ["ARENA_GITHUB_COOKIE_SAMESITE"] = "none"
            self.assertEqual(cookie_samesite(), "lax")
        finally:
            if old_secure is None:
                os.environ.pop("ARENA_GITHUB_COOKIE_SECURE", None)
            else:
                os.environ["ARENA_GITHUB_COOKIE_SECURE"] = old_secure
            if old_same is None:
                os.environ.pop("ARENA_GITHUB_COOKIE_SAMESITE", None)
            else:
                os.environ["ARENA_GITHUB_COOKIE_SAMESITE"] = old_same

    def test_expected_routes_are_registered(self):
        paths = {route.path for route in router.routes}
        self.assertIn("/arena/github/connect", paths)
        self.assertIn("/arena/github/callback", paths)
        self.assertIn("/arena/github/repos", paths)
        self.assertIn("/arena/github/assess", paths)
        self.assertIn("/arena/github/assessments/{assessment_id}/fix-proposals/{proposal_id}/commit", paths)
        self.assertIn("/arena/github/assessments/{assessment_id}/fix-proposals/{proposal_id}/commit-status", paths)
        self.assertIn("/arena/github/assessments/{assessment_id}/fix-proposals/{proposal_id}/retry-after-inspection", paths)


if __name__ == "__main__":
    unittest.main()
