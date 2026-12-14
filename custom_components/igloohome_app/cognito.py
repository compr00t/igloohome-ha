"""Async AWS Cognito authentication client for igloohome consumer accounts."""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
from datetime import UTC, datetime
import hashlib
import hmac
import json
import logging
import secrets
import time
from typing import Any

from aiohttp import ClientError, ClientSession, ClientTimeout

from .const import (
    COGNITO_CLIENT_IDS,
    COGNITO_ENDPOINT,
    COGNITO_USER_POOL_ID,
    TOKEN_EXPIRY_MARGIN_SECONDS,
)

_LOGGER = logging.getLogger(__name__)

# AWS Cognito 3072-bit SRP group parameters (RFC 5054)
_SRP_N_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64"
    "ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B"
    "F12FFA06D98A0864D87602733EC86A64521F2B18177B200C"
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31"
    "43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF"
)
_SRP_N = int(_SRP_N_HEX, 16)
_SRP_G = 2
_INFO_BITS = b"Caldera Derived Key"

_WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_MONTHS = (
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
)

_COGNITO_TIMEOUT = ClientTimeout(total=20)
MFA_CHALLENGES = frozenset({"SMS_MFA", "SOFTWARE_TOKEN_MFA", "EMAIL_OTP"})


class IgloohomeError(Exception):
    """Base error for igloohome integration."""


class IgloohomeConnectionError(IgloohomeError):
    """Raised when network communication with Cognito or igloohome cloud fails."""


class IgloohomeAuthError(IgloohomeError):
    """Raised when credentials or tokens are rejected."""


class IgloohomeUserNotFoundError(IgloohomeAuthError):
    """Raised when Cognito reports UserNotFoundException (e.g. pre-migration user)."""


class IgloohomeMfaRequired(IgloohomeError):
    """Raised when AWS Cognito requires a second-factor verification code."""

    def __init__(
        self,
        challenge_name: str,
        session: str,
        challenge_parameters: dict[str, Any],
        client_id: str,
    ) -> None:
        """Initialize MFA challenge exception."""
        super().__init__(f"MFA challenge required: {challenge_name}")
        self.challenge_name = challenge_name
        self.session = session
        self.challenge_parameters = challenge_parameters
        self.client_id = client_id


def decode_jwt_payload(token: str) -> dict[str, Any]:
    """Decode a JWT payload dictionary without requiring external libraries."""
    if not token or "." not in token:
        return {}
    parts = token.split(".")
    if len(parts) < 2:
        return {}
    payload_b64 = parts[1]
    padding = "=" * ((4 - len(payload_b64) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode(payload_b64 + padding)
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except (ValueError, UnicodeDecodeError):
        return {}


def _int_to_cognito_bytes(value: int) -> bytes:
    """Convert non-negative int to signed two's-complement big-endian bytes (Java BigInteger)."""
    if value == 0:
        return b"\x00"
    hex_str = format(value, "x")
    if len(hex_str) % 2 == 1:
        hex_str = "0" + hex_str
    raw = bytes.fromhex(hex_str)
    if raw[0] >= 0x80:
        raw = b"\x00" + raw
    return raw


def _sha256(data: bytes) -> bytes:
    """Compute SHA-256 digest."""
    return hashlib.sha256(data).digest()


_SRP_K = int.from_bytes(
    _sha256(_int_to_cognito_bytes(_SRP_N) + _int_to_cognito_bytes(_SRP_G)),
    "big",
)


def format_cognito_timestamp(dt: datetime | None = None) -> str:
    """Format UTC timestamp in Cognito's exact 'EEE MMM d HH:mm:ss UTC yyyy' format."""
    now = (dt or datetime.now(UTC)).astimezone(UTC)
    weekday = _WEEKDAYS[now.weekday()]
    month = _MONTHS[now.month - 1]
    return f"{weekday} {month} {now.day} {now:%H:%M:%S} UTC {now.year}"


def _generate_srp_ephemeral() -> tuple[int, int]:
    """Generate ephemeral SRP6a (a, A) keypair off the event loop."""
    small_a = secrets.randbits(1024)
    large_a = pow(_SRP_G, small_a, _SRP_N)
    while large_a % _SRP_N == 0:
        small_a = secrets.randbits(1024)
        large_a = pow(_SRP_G, small_a, _SRP_N)
    return small_a, large_a


def compute_srp_claim_signature(
    *,
    pool_name: str,
    user_id_for_srp: str,
    password: str,
    salt_hex: str,
    srp_b_hex: str,
    secret_block_b64: str,
    small_a: int,
    large_a: int,
    timestamp: str,
) -> str:
    """Compute AWS Cognito PASSWORD_CLAIM_SIGNATURE for SRP6a."""
    large_b = int(srp_b_hex, 16)
    if large_b <= 0 or large_b % _SRP_N == 0:
        raise IgloohomeAuthError("Invalid SRP_B parameter received from Cognito")

    u_val = int.from_bytes(
        _sha256(_int_to_cognito_bytes(large_a) + _int_to_cognito_bytes(large_b)),
        "big",
    )
    if u_val == 0:
        raise IgloohomeAuthError("Invalid SRP u parameter derived during handshake")

    user_pass_hash = _sha256(f"{pool_name}{user_id_for_srp}:{password}".encode())
    salt_int = int(salt_hex, 16)
    x_val = int.from_bytes(
        _sha256(_int_to_cognito_bytes(salt_int) + user_pass_hash),
        "big",
    )

    g_mod_pow_xn = pow(_SRP_G, x_val, _SRP_N)
    int_val = (large_b - _SRP_K * g_mod_pow_xn) % _SRP_N
    s_val = pow(int_val, small_a + u_val * x_val, _SRP_N)

    # Cognito HKDF key derivation
    prk = hmac.new(
        _int_to_cognito_bytes(u_val),
        _int_to_cognito_bytes(s_val),
        hashlib.sha256,
    ).digest()
    hkdf_key = hmac.new(
        prk,
        _INFO_BITS + b"\x01",
        hashlib.sha256,
    ).digest()[:16]

    secret_block = base64.b64decode(secret_block_b64)
    msg = (
        pool_name.encode("utf-8")
        + user_id_for_srp.encode("utf-8")
        + secret_block
        + timestamp.encode("utf-8")
    )
    sig = hmac.new(hkdf_key, msg, hashlib.sha256).digest()
    return base64.b64encode(sig).decode("ascii")


@dataclass(slots=True)
class CognitoTokens:
    """Container for AWS Cognito session tokens."""

    access_token: str
    id_token: str
    refresh_token: str
    expires_at: float
    client_id: str
    user_sub: str = ""
    username: str = ""
    email: str = ""

    def is_expired(self, margin_seconds: int = TOKEN_EXPIRY_MARGIN_SECONDS) -> bool:
        """Return True if the access token is expired or within safety margin."""
        return time.time() + margin_seconds >= self.expires_at

    @classmethod
    def from_auth_result(
        cls,
        auth_result: dict[str, Any],
        client_id: str,
        fallback_refresh_token: str = "",
        fallback_email: str = "",
    ) -> CognitoTokens:
        """Build CognitoTokens from Cognito's AuthenticationResult payload."""
        access_token = auth_result.get("AccessToken", "")
        id_token = auth_result.get("IdToken", "")
        refresh_token = auth_result.get("RefreshToken") or fallback_refresh_token
        if not access_token:
            raise IgloohomeAuthError("Cognito response did not contain an AccessToken")

        access_claims = decode_jwt_payload(access_token)
        id_claims = decode_jwt_payload(id_token)

        exp = access_claims.get("exp")
        if isinstance(exp, (int, float)) and exp > 0:
            expires_at = float(exp)
        else:
            expires_in = int(auth_result.get("ExpiresIn", 3600))
            expires_at = time.time() + expires_in

        user_sub = str(id_claims.get("sub") or access_claims.get("sub") or "")
        username = str(
            id_claims.get("cognito:username")
            or access_claims.get("username")
            or fallback_email
        )
        email = str(id_claims.get("email") or fallback_email)

        return cls(
            access_token=access_token,
            id_token=id_token,
            refresh_token=refresh_token,
            expires_at=expires_at,
            client_id=client_id,
            user_sub=user_sub,
            username=username,
            email=email,
        )


class CognitoAuthClient:
    """Async client for authenticating against igloohome's AWS Cognito User Pool."""

    def __init__(
        self,
        session: ClientSession,
        *,
        user_pool_id: str = COGNITO_USER_POOL_ID,
        endpoint: str = COGNITO_ENDPOINT,
        client_ids: tuple[str, ...] = COGNITO_CLIENT_IDS,
    ) -> None:
        """Initialize the Cognito authentication client."""
        self._session = session
        self._user_pool_id = user_pool_id
        self._endpoint = endpoint
        self._client_ids = client_ids

    @property
    def _pool_name(self) -> str:
        """Return the short pool identifier after the AWS region underscore."""
        return self._user_pool_id.split("_", 1)[1]

    async def _cognito_request(self, target: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Send an AWS Cognito JSON 1.1 RPC request."""
        headers = {
            "Content-Type": "application/x-amz-json-1.1",
            "X-Amz-Target": f"AWSCognitoIdentityProviderService.{target}",
        }
        try:
            async with self._session.post(
                self._endpoint,
                headers=headers,
                data=json.dumps(payload),
                timeout=_COGNITO_TIMEOUT,
            ) as resp:
                raw_text = await resp.text()
                try:
                    data = json.loads(raw_text) if raw_text else {}
                except ValueError as err:
                    raise IgloohomeConnectionError(
                        f"Invalid JSON from Cognito (HTTP {resp.status})"
                    ) from err

                if resp.status >= 400:
                    err_type = str(data.get("__type", "")).split("#")[-1]
                    message = str(data.get("message") or data.get("Message") or err_type)
                    if err_type == "UserNotFoundException":
                        raise IgloohomeUserNotFoundError(message)
                    if err_type in {
                        "NotAuthorizedException",
                        "UserNotConfirmedException",
                        "PasswordResetRequiredException",
                        "CodeMismatchException",
                        "ExpiredCodeException",
                    }:
                        raise IgloohomeAuthError(message)
                    if err_type == "InvalidParameterException":
                        raise ValueError(message)
                    raise IgloohomeConnectionError(
                        f"Cognito error ({err_type or resp.status}): {message}"
                    )
                return data
        except (ClientError, TimeoutError) as err:
            raise IgloohomeConnectionError(
                f"Unable to reach AWS Cognito endpoint: {err}"
            ) from err

    async def async_login(
        self,
        username: str,
        password: str,
        *,
        preferred_client_id: str | None = None,
    ) -> CognitoTokens:
        """Authenticate with igloohome credentials via SRP6a (with password-auth fallback)."""
        clean_username = username.strip()
        candidates = (
            (preferred_client_id,)
            if preferred_client_id
            else self._client_ids
        )

        last_err: Exception | None = None
        for client_id in candidates:
            if not client_id:
                continue
            try:
                return await self._login_srp(clean_username, password, client_id)
            except (ValueError, IgloohomeUserNotFoundError) as srp_fallback_err:
                _LOGGER.debug(
                    "SRP flow fallback on client %s (%s); trying USER_PASSWORD_AUTH",
                    client_id,
                    srp_fallback_err,
                )
                try:
                    return await self._login_password(clean_username, password, client_id)
                except ValueError as pw_err:
                    last_err = pw_err
                    continue
            except IgloohomeAuthError:
                # Immediately surface invalid credentials without retrying another client
                raise
            except IgloohomeMfaRequired:
                raise

        raise IgloohomeAuthError(
            f"Authentication failed across available client configurations: {last_err}"
        )

    async def _login_srp(
        self,
        username: str,
        password: str,
        client_id: str,
    ) -> CognitoTokens:
        """Perform 2-step USER_SRP_AUTH handshake against Cognito."""
        small_a, large_a = await asyncio.to_thread(_generate_srp_ephemeral)

        init_resp = await self._cognito_request(
            "InitiateAuth",
            {
                "AuthFlow": "USER_SRP_AUTH",
                "ClientId": client_id,
                "AuthParameters": {
                    "USERNAME": username,
                    "SRP_A": format(large_a, "x"),
                },
            },
        )

        if "AuthenticationResult" in init_resp:
            return CognitoTokens.from_auth_result(
                init_resp["AuthenticationResult"],
                client_id=client_id,
                fallback_email=username,
            )

        challenge_name = init_resp.get("ChallengeName", "")
        challenge_params = init_resp.get("ChallengeParameters") or {}
        if challenge_name != "PASSWORD_VERIFIER":
            if challenge_name in MFA_CHALLENGES:
                raise IgloohomeMfaRequired(
                    challenge_name=challenge_name,
                    session=init_resp.get("Session", ""),
                    challenge_parameters=challenge_params,
                    client_id=client_id,
                )
            raise IgloohomeAuthError(f"Unsupported Cognito challenge: {challenge_name}")

        user_id_for_srp = challenge_params.get("USER_ID_FOR_SRP") or username
        resolved_username = challenge_params.get("USERNAME") or user_id_for_srp
        salt_hex = challenge_params.get("SALT", "")
        srp_b_hex = challenge_params.get("SRP_B", "")
        secret_block_b64 = challenge_params.get("SECRET_BLOCK", "")
        timestamp = format_cognito_timestamp()

        claim_sig = await asyncio.to_thread(
            lambda: compute_srp_claim_signature(
                pool_name=self._pool_name,
                user_id_for_srp=user_id_for_srp,
                password=password,
                salt_hex=salt_hex,
                srp_b_hex=srp_b_hex,
                secret_block_b64=secret_block_b64,
                small_a=small_a,
                large_a=large_a,
                timestamp=timestamp,
            )
        )

        verify_resp = await self._cognito_request(
            "RespondToAuthChallenge",
            {
                "ChallengeName": "PASSWORD_VERIFIER",
                "ClientId": client_id,
                "ChallengeResponses": {
                    "USERNAME": resolved_username,
                    "PASSWORD_CLAIM_SECRET_BLOCK": secret_block_b64,
                    "TIMESTAMP": timestamp,
                    "PASSWORD_CLAIM_SIGNATURE": claim_sig,
                },
            },
        )

        return self._finalize_auth_response(
            verify_resp,
            client_id=client_id,
            fallback_email=username,
        )

    async def _login_password(
        self,
        username: str,
        password: str,
        client_id: str,
    ) -> CognitoTokens:
        """Perform direct USER_PASSWORD_AUTH flow against Cognito."""
        resp = await self._cognito_request(
            "InitiateAuth",
            {
                "AuthFlow": "USER_PASSWORD_AUTH",
                "ClientId": client_id,
                "AuthParameters": {
                    "USERNAME": username,
                    "PASSWORD": password,
                },
            },
        )
        return self._finalize_auth_response(
            resp,
            client_id=client_id,
            fallback_email=username,
        )

    def _finalize_auth_response(
        self,
        resp: dict[str, Any],
        *,
        client_id: str,
        fallback_email: str,
    ) -> CognitoTokens:
        """Parse AuthenticationResult or raise IgloohomeMfaRequired."""
        if "AuthenticationResult" in resp:
            return CognitoTokens.from_auth_result(
                resp["AuthenticationResult"],
                client_id=client_id,
                fallback_email=fallback_email,
            )

        challenge_name = resp.get("ChallengeName", "")
        if challenge_name in MFA_CHALLENGES:
            raise IgloohomeMfaRequired(
                challenge_name=challenge_name,
                session=resp.get("Session", ""),
                challenge_parameters=resp.get("ChallengeParameters") or {},
                client_id=client_id,
            )

        raise IgloohomeAuthError(
            f"Unexpected Cognito authentication challenge: {challenge_name or 'unknown'}"
        )

    async def async_respond_to_mfa(
        self,
        *,
        challenge_name: str,
        session: str,
        challenge_parameters: dict[str, Any],
        code: str,
        client_id: str,
        fallback_email: str = "",
    ) -> CognitoTokens:
        """Complete an SMS, Authenticator App, or Email OTP MFA challenge."""
        answer_key_map = {
            "SMS_MFA": "SMS_MFA_CODE",
            "SOFTWARE_TOKEN_MFA": "SOFTWARE_TOKEN_MFA_CODE",
            "EMAIL_OTP": "EMAIL_OTP_CODE",
        }
        answer_key = answer_key_map.get(challenge_name, "SMS_MFA_CODE")
        resolved_username = (
            challenge_parameters.get("USER_ID_FOR_SRP")
            or challenge_parameters.get("USERNAME")
            or fallback_email
        )

        resp = await self._cognito_request(
            "RespondToAuthChallenge",
            {
                "ChallengeName": challenge_name,
                "ClientId": client_id,
                "Session": session,
                "ChallengeResponses": {
                    "USERNAME": resolved_username,
                    answer_key: code.strip(),
                },
            },
        )
        return self._finalize_auth_response(
            resp,
            client_id=client_id,
            fallback_email=fallback_email,
        )

    async def async_refresh_tokens(
        self,
        refresh_token: str,
        client_id: str,
        *,
        fallback_email: str = "",
    ) -> CognitoTokens:
        """Refresh access and ID tokens using a stored Cognito refresh token."""
        if not refresh_token:
            raise IgloohomeAuthError("Missing Cognito refresh token")

        resp = await self._cognito_request(
            "InitiateAuth",
            {
                "AuthFlow": "REFRESH_TOKEN_AUTH",
                "ClientId": client_id or self._client_ids[0],
                "AuthParameters": {
                    "REFRESH_TOKEN": refresh_token,
                },
            },
        )
        if "AuthenticationResult" not in resp:
            raise IgloohomeAuthError("Cognito refresh response missing AuthenticationResult")

        return CognitoTokens.from_auth_result(
            resp["AuthenticationResult"],
            client_id=client_id or self._client_ids[0],
            fallback_refresh_token=refresh_token,
            fallback_email=fallback_email,
        )
