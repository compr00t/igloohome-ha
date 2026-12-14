"""Unit tests for AWS Cognito SRP6a, password auth, MFA, and token refresh."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any
import unittest

from tests.conftest_stubs import install_stubs_if_needed

install_stubs_if_needed()

from custom_components.igloohome_app.cognito import (  # noqa: E402
    _INFO_BITS,
    _SRP_G,
    _SRP_K,
    _SRP_N,
    CognitoAuthClient,
    CognitoTokens,
    IgloohomeAuthError,
    IgloohomeConnectionError,
    IgloohomeMfaRequired,
    _int_to_cognito_bytes,
    _sha256,
    decode_jwt_payload,
)


def _make_jwt(payload: dict[str, Any]) -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').decode().rstrip("=")
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    return f"{header}.{body}.sig"


class _FakeHttpResponse:
    def __init__(self, status: int, body: dict[str, Any]) -> None:
        self.status = status
        self._text = json.dumps(body)

    async def text(self) -> str:
        return self._text

    async def __aenter__(self) -> _FakeHttpResponse:
        return self

    async def __aexit__(self, *args: object) -> None:
        return None


class _FakeCognitoSession:
    """Simulates AWS Cognito JSON-RPC endpoints including real SRP6a verification."""

    def __init__(
        self,
        *,
        pool_name: str = "750tzw7eU",
        user_id: str = "cognito-user-uuid",
        email: str = "lockbox@example.com",
        password: str = "CorrectHorseBatteryStaple!",
        require_mfa: str | None = None,
        reject_srp_param: bool = False,
        srp_user_not_found: bool = False,
    ) -> None:
        self.pool_name = pool_name
        self.user_id = user_id
        self.email = email
        self.password = password
        self.require_mfa = require_mfa
        self.reject_srp_param = reject_srp_param
        self.srp_user_not_found = srp_user_not_found
        self.calls: list[tuple[str, dict[str, Any]]] = []

        self._salt_int = secrets.randbits(128)
        self._secret_block = secrets.token_bytes(64)
        user_pass_hash = _sha256(f"{pool_name}{user_id}:{password}".encode())
        x_val = int.from_bytes(
            _sha256(_int_to_cognito_bytes(self._salt_int) + user_pass_hash), "big"
        )
        self._verifier_v = pow(_SRP_G, x_val, _SRP_N)
        self._small_b = secrets.randbits(1024)
        self._large_b = (_SRP_K * self._verifier_v + pow(_SRP_G, self._small_b, _SRP_N)) % _SRP_N
        self._last_large_a: int = 0

    def _issue_tokens(self, include_refresh: bool = True) -> dict[str, Any]:
        exp = int(time.time()) + 3600
        res: dict[str, Any] = {
            "AccessToken": _make_jwt(
                {"sub": self.user_id, "username": self.user_id, "exp": exp}
            ),
            "IdToken": _make_jwt(
                {
                    "sub": self.user_id,
                    "cognito:username": self.user_id,
                    "email": self.email,
                    "exp": exp,
                }
            ),
            "ExpiresIn": 3600,
            "TokenType": "Bearer",
        }
        if include_refresh:
            res["RefreshToken"] = "refresh-tok-abc"
        return {"AuthenticationResult": res}

    def post(
        self,
        url: str,
        *,
        headers: dict[str, str],
        data: str,
        timeout: Any = None,
    ) -> _FakeHttpResponse:
        target = headers["X-Amz-Target"].split(".")[-1]
        payload = json.loads(data)
        self.calls.append((target, payload))

        if target == "InitiateAuth":
            flow = payload["AuthFlow"]
            params = payload["AuthParameters"]

            if flow == "USER_SRP_AUTH":
                if self.reject_srp_param:
                    return _FakeHttpResponse(
                        400,
                        {
                            "__type": "InvalidParameterException",
                            "message": "SRP disabled in test",
                        },
                    )
                if self.srp_user_not_found:
                    return _FakeHttpResponse(
                        400,
                        {
                            "__type": "UserNotFoundException",
                            "message": "User does not exist.",
                        },
                    )
                self._last_large_a = int(params["SRP_A"], 16)
                return _FakeHttpResponse(
                    200,
                    {
                        "ChallengeName": "PASSWORD_VERIFIER",
                        "ChallengeParameters": {
                            "USER_ID_FOR_SRP": self.user_id,
                            "USERNAME": self.user_id,
                            "SALT": format(self._salt_int, "x"),
                            "SRP_B": format(self._large_b, "x"),
                            "SECRET_BLOCK": base64.b64encode(self._secret_block).decode(),
                        },
                    },
                )

            if flow == "USER_PASSWORD_AUTH":
                if params["USERNAME"] == self.email and params["PASSWORD"] == self.password:
                    return _FakeHttpResponse(200, self._issue_tokens())
                return _FakeHttpResponse(
                    400,
                    {
                        "__type": "NotAuthorizedException",
                        "message": "Incorrect username or password.",
                    },
                )

            if flow == "REFRESH_TOKEN_AUTH":
                if params.get("REFRESH_TOKEN") == "refresh-tok-abc":
                    return _FakeHttpResponse(200, self._issue_tokens(include_refresh=False))
                return _FakeHttpResponse(
                    400,
                    {
                        "__type": "NotAuthorizedException",
                        "message": "Refresh Token has expired",
                    },
                )

        if target == "RespondToAuthChallenge":
            cname = payload["ChallengeName"]
            cresp = payload["ChallengeResponses"]
            if cname == "PASSWORD_VERIFIER":
                u_val = int.from_bytes(
                    _sha256(
                        _int_to_cognito_bytes(self._last_large_a)
                        + _int_to_cognito_bytes(self._large_b)
                    ),
                    "big",
                )
                s_srv = pow(
                    (self._last_large_a * pow(self._verifier_v, u_val, _SRP_N)) % _SRP_N,
                    self._small_b,
                    _SRP_N,
                )
                prk = hmac.new(
                    _int_to_cognito_bytes(u_val),
                    _int_to_cognito_bytes(s_srv),
                    hashlib.sha256,
                ).digest()
                hkdf_key = hmac.new(prk, _INFO_BITS + b"\x01", hashlib.sha256).digest()[:16]
                ts = cresp["TIMESTAMP"]
                msg = (
                    self.pool_name.encode()
                    + self.user_id.encode()
                    + self._secret_block
                    + ts.encode()
                )
                expected_sig = base64.b64encode(
                    hmac.new(hkdf_key, msg, hashlib.sha256).digest()
                ).decode()

                if cresp["PASSWORD_CLAIM_SIGNATURE"] != expected_sig:
                    return _FakeHttpResponse(
                        400,
                        {
                            "__type": "NotAuthorizedException",
                            "message": "Incorrect username or password.",
                        },
                    )

                if self.require_mfa:
                    return _FakeHttpResponse(
                        200,
                        {
                            "ChallengeName": self.require_mfa,
                            "Session": "mfa-session-xyz",
                            "ChallengeParameters": {"USER_ID_FOR_SRP": self.user_id},
                        },
                    )
                return _FakeHttpResponse(200, self._issue_tokens())

            if cname in ("SMS_MFA", "SOFTWARE_TOKEN_MFA", "EMAIL_OTP"):
                code = (
                    cresp.get("SMS_MFA_CODE")
                    or cresp.get("SOFTWARE_TOKEN_MFA_CODE")
                    or cresp.get("EMAIL_OTP_CODE")
                )
                if code == "123456" and payload.get("Session") == "mfa-session-xyz":
                    return _FakeHttpResponse(200, self._issue_tokens())
                return _FakeHttpResponse(
                    400,
                    {
                        "__type": "CodeMismatchException",
                        "message": "Invalid code",
                    },
                )

        return _FakeHttpResponse(500, {"message": "Unhandled test call"})


class TestCognitoAuthClient(unittest.IsolatedAsyncioTestCase):
    """Test Cognito authentication flows."""

    async def test_srp_login_success_and_token_claims(self) -> None:
        session = _FakeCognitoSession()
        client = CognitoAuthClient(session)  # type: ignore[arg-type]

        tokens = await client.async_login(
            "lockbox@example.com", "CorrectHorseBatteryStaple!"
        )
        self.assertEqual(tokens.user_sub, "cognito-user-uuid")
        self.assertEqual(tokens.email, "lockbox@example.com")
        self.assertEqual(tokens.refresh_token, "refresh-tok-abc")
        self.assertFalse(tokens.is_expired())
        self.assertEqual(len(session.calls), 2)
        self.assertEqual(session.calls[0][1]["AuthFlow"], "USER_SRP_AUTH")

    async def test_wrong_password_surfaces_immediately_without_double_attempt(self) -> None:
        session = _FakeCognitoSession()
        client = CognitoAuthClient(session)  # type: ignore[arg-type]

        with self.assertRaises(IgloohomeAuthError):
            await client.async_login("lockbox@example.com", "WrongPassword")

        # Only 1 SRP handshake (InitiateAuth + RespondToAuthChallenge), NOT retried across clients
        self.assertEqual(len(session.calls), 2)

    async def test_fallback_to_user_password_auth_on_srp_rejection_or_migration(self) -> None:
        for kwargs in ({"reject_srp_param": True}, {"srp_user_not_found": True}):
            session = _FakeCognitoSession(**kwargs)
            client = CognitoAuthClient(session)  # type: ignore[arg-type]

            tokens = await client.async_login(
                "lockbox@example.com", "CorrectHorseBatteryStaple!"
            )
            self.assertEqual(tokens.user_sub, "cognito-user-uuid")
            flows = [c[1].get("AuthFlow") for c in session.calls if c[0] == "InitiateAuth"]
            self.assertEqual(flows, ["USER_SRP_AUTH", "USER_PASSWORD_AUTH"])

    async def test_mfa_challenge_and_completion(self) -> None:
        session = _FakeCognitoSession(require_mfa="SOFTWARE_TOKEN_MFA")
        client = CognitoAuthClient(session)  # type: ignore[arg-type]

        with self.assertRaises(IgloohomeMfaRequired) as ctx:
            await client.async_login(
                "lockbox@example.com", "CorrectHorseBatteryStaple!"
            )

        mfa = ctx.exception
        self.assertEqual(mfa.challenge_name, "SOFTWARE_TOKEN_MFA")

        with self.assertRaises(IgloohomeAuthError):
            await client.async_respond_to_mfa(
                challenge_name=mfa.challenge_name,
                session=mfa.session,
                challenge_parameters=mfa.challenge_parameters,
                code="000000",
                client_id=mfa.client_id,
            )

        tokens = await client.async_respond_to_mfa(
            challenge_name=mfa.challenge_name,
            session=mfa.session,
            challenge_parameters=mfa.challenge_parameters,
            code="123456",
            client_id=mfa.client_id,
            fallback_email="lockbox@example.com",
        )
        self.assertEqual(tokens.email, "lockbox@example.com")

    async def test_refresh_token_preserves_existing_refresh_token(self) -> None:
        session = _FakeCognitoSession()
        client = CognitoAuthClient(session)  # type: ignore[arg-type]

        refreshed = await client.async_refresh_tokens(
            "refresh-tok-abc",
            "4n9nf9rng64t6k2au4ujttf9f0",
            fallback_email="lockbox@example.com",
        )
        self.assertEqual(refreshed.refresh_token, "refresh-tok-abc")
        self.assertFalse(refreshed.is_expired())

    def test_decode_jwt_and_expiry_margin(self) -> None:
        self.assertEqual(decode_jwt_payload("invalid"), {})
        tok = CognitoTokens(
            access_token="a",
            id_token="b",
            refresh_token="c",
            expires_at=time.time() + 100,
            client_id="cid",
        )
        self.assertTrue(tok.is_expired(margin_seconds=300))
        self.assertFalse(tok.is_expired(margin_seconds=30))
        _ = IgloohomeConnectionError("check import")
